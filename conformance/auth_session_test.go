package conformance_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// bothPCSCProfiles lists the PC/SC profiles exercised by fake-only tests of
// connection and reader behavior.
var bothPCSCProfiles = []struct {
	name    string
	profile fakeyk.PCSCProfile
}{
	{"macOS", fakeyk.PCSCProfileMacOS},
	{"pcsc-lite", fakeyk.PCSCProfileLinuxPCSCLite},
}

// probeObject is a data object that is readable without the PIN (the CHUID),
// used to probe management key authentication and per-card storage.
const probeObject uint32 = 0x5fc102

// allFirmwares returns fakeyk.Firmwares and fakeyk.Firmware542FIPS, which
// Firmwares omits because TestConformance selects OpenPGP, an application
// that 5.4.2 FIPS hardware does not support (see TestConformance542FIPS).
func allFirmwares() []*fakeyk.Firmware {
	return append(fakeyk.Firmwares(), fakeyk.Firmware542FIPS)
}

// TestConformance542FIPS runs conformanceTests against fakeyk.Firmware542FIPS
// on macOS, and its PC/SC-profile-sensitive tests on Linux pcsc-lite like
// TestConformanceLinuxPCSC. OtherApplication and PINStatus deselect PIV by
// selecting OpenPGP, which 5.4.2 FIPS hardware answers with SW 6A82, so they
// run as testManagementOtherApplication and testManagementPINStatus, which
// select the management application instead.
func TestConformance542FIPS(t *testing.T) {
	fw := fakeyk.Firmware542FIPS
	for _, tt := range conformanceTests {
		test := tt.test
		switch tt.name {
		case "OtherApplication":
			test = testManagementOtherApplication
		case "PINStatus":
			test = testManagementPINStatus
		case "Shared", "CardReset", "Idle":
			t.Run("pcsc-lite/"+tt.name, func(t *testing.T) {
				test(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileLinuxPCSCLite))
			})
		}
		t.Run(tt.name, func(t *testing.T) {
			test(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
		})
	}
}

// testManagementOtherApplication is testOtherApplication with the management
// application selected instead of OpenPGP: selecting it from a second
// connection deselects PIV on the first, which answers GET VERSION with
// SW 6D00, and a new connection finds the PIN no longer verified.
func testManagementOtherApplication(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	if _, err := yk2.SelectManagement(); err != nil {
		t.Fatalf("selecting the management application: %v", err)
	}
	if err := yk1.Ping(); !errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) {
		t.Errorf("with the management application selected, Ping() = %v, want SW 6D00", err)
	}
	yk1.Close(smartcard.LeaveCard)
	yk2.Close(smartcard.LeaveCard)
	if verified(t, tg.connect(t)) {
		t.Error("the PIN is verified after the management application was selected")
	}
}

// testManagementPINStatus is testPINStatus with the management application
// selected instead of OpenPGP to deselect PIV from a second connection.
func testManagementPINStatus(t *testing.T, tg target) {
	yk := tg.openShared(t)
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	setCredentials(t, yk)
	sign := makeSigner(t, yk, pivtest.SlotAuthentication, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)

	checkPINStatus(t, yk, "at first", false, 3)
	if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("signature without PIN: %v, want SW 6982", err)
	}
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with wrong PIN")
	}
	checkPINStatus(t, yk, "after wrong PIN", false, 2)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	checkPINStatus(t, yk, "after PIN", true, 0)
	if err := sign(); err != nil {
		t.Errorf("signature with PIN: %v", err)
	}
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}

	// Deselect PIV from a second connection.
	yk2 := tg.openShared(t)
	if _, err := yk2.SelectManagement(); err != nil {
		t.Fatalf("selecting the management application: %v", err)
	}
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if ok, retries, err := yk.PINStatus(); !errors.Is(err, pivtest.ErrNotSelected) {
		t.Errorf("with the management application selected, PINStatus() = %v, %d, %v, want ErrNotSelected", ok, retries, err)
	}
	if err := yk.SelectPIV(); err != nil {
		t.Fatal(err)
	}
	checkPINStatus(t, yk, "after re-selecting PIV", false, 3)
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyLogout checks VERIFY with P1=FF, which logs out of the PIN on
// firmware 5.0+ and is rejected with SW 6A80 by YubiKey 4.
func TestVerifyLogout(t *testing.T) {
	logoutAPDU := []byte{0x00, pivtest.InsVerify, 0xff, pivtest.KeyPIN}
	for _, fw := range allFirmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			tg := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS)
			supported := tg.atLeast(5, 0)
			wantSW := pivtest.SWIncorrectData
			if supported {
				wantSW = pivtest.SWOK
			}
			yk := tg.open(t)
			logout := func(what string) {
				t.Helper()
				if _, sw, err := yk.Transmit(logoutAPDU); err != nil || sw != wantSW {
					t.Fatalf("%s: VERIFY logout = SW %04x, %v, want %04x", what, sw, err, wantSW)
				}
			}

			if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
				t.Fatal(err)
			}
			checkPINStatus(t, yk, "after VerifyPIN", true, 0)
			logout("with the default PIN verified")
			if supported {
				checkPINStatus(t, yk, "after logout", false, 3)
			} else {
				checkPINStatus(t, yk, "after rejected logout", true, 0)
			}

			// A PIN-protected signature needs a new VERIFY after logout.
			setCredentials(t, yk)
			sign := makeSigner(t, yk, pivtest.SlotAuthentication, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
			if err := sign(); err != nil {
				t.Fatalf("signature with PIN: %v", err)
			}
			logout("with the test PIN verified")
			if !supported {
				if err := sign(); err != nil {
					t.Errorf("signature after rejected logout: %v", err)
				}
				return
			}
			if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
				t.Errorf("signature after logout: %v, want SW 6982", err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
			if err := sign(); err != nil {
				t.Errorf("signature after VERIFY following logout: %v", err)
			}
		})
	}
}

// TestCredentialErrorMatrix checks the error paths of CHANGE REFERENCE DATA
// and RESET RETRY COUNTER, including 5.7 FIPS PIN and PUK complexity rules.
func TestCredentialErrorMatrix(t *testing.T) {
	tests := []struct {
		name string
		test func(t *testing.T, tg target)
	}{
		{"ChangePIN", testChangePINErrors},
		{"ChangePUK", testChangePUKErrors},
		{"UnblockPIN", testUnblockPINErrors},
		{"Complexity", testPINComplexity},
	}
	for _, fw := range allFirmwares() {
		for _, tt := range tests {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				tt.test(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
			})
		}
	}
}

func testChangePINErrors(t *testing.T, tg target) {
	yk := tg.open(t)
	if err := yk.ChangePIN(pivtest.DefaultPIN, "12345"); !errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
		t.Errorf("ChangePIN to a 5-character PIN: %v, want SW 6A80", err)
	}
	checkPINStatus(t, yk, "after ChangePIN to a 5-character PIN", false, 3)

	for left := 2; left >= 0; left-- {
		mustAuthError(t, "ChangePIN with wrong PIN", yk.ChangePIN("654321", "65432100"), left)
		checkPINStatus(t, yk, "after ChangePIN with wrong PIN", false, left)
	}
	if sw, err := credentialSW(yk, pivtest.InsChangeReference, pivtest.KeyPIN, pivtest.DefaultPIN, "65432100"); err != nil || sw != pivtest.SWAuthMethodBlocked {
		t.Errorf("ChangePIN with right PIN while blocked: SW %04x, %v, want 6983", sw, err)
	}
	checkTriesLeft(t, tg, yk, "after blocking the PIN", pivtest.KeyPUK, 3)
}

func testChangePUKErrors(t *testing.T, tg target) {
	yk := tg.open(t)
	for left := 2; left >= 0; left-- {
		mustAuthError(t, "ChangePUK with wrong PUK", yk.ChangePUK("01234567", "87654321"), left)
		checkTriesLeft(t, tg, yk, "after ChangePUK with wrong PUK", pivtest.KeyPUK, left)
	}
	if sw, err := credentialSW(yk, pivtest.InsChangeReference, pivtest.KeyPUK, pivtest.DefaultPUK, "87654321"); err != nil || sw != pivtest.SWAuthMethodBlocked {
		t.Errorf("ChangePUK with right PUK while blocked: SW %04x, %v, want 6983", sw, err)
	}
	checkPINStatus(t, yk, "after blocking the PUK", false, 3)
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Errorf("VerifyPIN with the PUK blocked: %v", err)
	}
}

func testUnblockPINErrors(t *testing.T, tg target) {
	yk := tg.open(t)
	for left := 2; left >= 0; left-- {
		mustAuthError(t, "VerifyPIN with wrong PIN", yk.VerifyPIN("654321"), left)
	}
	checkTriesLeft(t, tg, yk, "after blocking the PIN", pivtest.KeyPUK, 3)

	for left := 2; left >= 1; left-- {
		mustAuthError(t, "UnblockPIN with wrong PUK", yk.UnblockPIN("01234567", "65432100"), left)
		checkTriesLeft(t, tg, yk, "after UnblockPIN with wrong PUK", pivtest.KeyPUK, left)
	}
	// Blocking the PUK through RESET RETRY COUNTER is not modeled, so the fake
	// fails closed without changing any state.
	if err := yk.UnblockPIN("01234567", "65432100"); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("UnblockPIN with wrong PUK and 1 try left: %v, want ErrNotModeled", err)
	}
	checkTriesLeft(t, tg, yk, "after unmodeled UnblockPIN", pivtest.KeyPUK, 1)
	checkPINStatus(t, yk, "after failed UnblockPIN", false, 0)

	if err := yk.UnblockPIN(pivtest.DefaultPUK, "65432100"); err != nil {
		t.Fatal(err)
	}
	if retries, err := yk.Retries(); err != nil || retries != 3 {
		t.Errorf("after UnblockPIN, Retries() = %d, %v, want 3", retries, err)
	}
	checkTriesLeft(t, tg, yk, "after UnblockPIN", pivtest.KeyPIN, 3)
	checkTriesLeft(t, tg, yk, "after UnblockPIN", pivtest.KeyPUK, 3)
	if err := yk.VerifyPIN("65432100"); err != nil {
		t.Errorf("VerifyPIN with unblocked PIN: %v", err)
	}
}

func testPINComplexity(t *testing.T, tg target) {
	yk := tg.open(t)
	// Firmware 5.7 FIPS rejects new PINs and PUKs that are shorter than 8
	// characters, equal to the default PUK, or a single repeated character.
	weak := []string{"654321", pivtest.DefaultPUK, "11111111"}

	if !tg.fips57() {
		pin := pivtest.DefaultPIN
		for _, newPIN := range weak {
			if err := yk.ChangePIN(pin, newPIN); err != nil {
				t.Fatalf("ChangePIN to %q: %v", newPIN, err)
			}
			pin = newPIN
		}
		if err := yk.VerifyPIN(pin); err != nil {
			t.Errorf("VerifyPIN with changed PIN: %v", err)
		}
		// 6-character PUKs are modeled only where hardware measured them
		// (5.2.4, 5.4, and 5.7.4), not on legacy profiles such as 4.3.7 and
		// 5.7.1, so only 8-character PUKs are set here.
		puk := pivtest.DefaultPUK
		for _, newPUK := range weak[1:] {
			if err := yk.ChangePUK(puk, newPUK); err != nil {
				t.Fatalf("ChangePUK to %q: %v", newPUK, err)
			}
			puk = newPUK
		}
		for _, newPIN := range weak {
			if err := yk.UnblockPIN(puk, newPIN); err != nil {
				t.Fatalf("UnblockPIN to %q: %v", newPIN, err)
			}
			pin = newPIN
		}
		if err := yk.VerifyPIN(pin); err != nil {
			t.Errorf("VerifyPIN with PIN set by UnblockPIN: %v", err)
		}
		return
	}

	rejected := pivtest.SWError(pivtest.SWConditionsNotMet)
	for _, value := range weak {
		if err := yk.ChangePIN(pivtest.DefaultPIN, value); !errors.Is(err, rejected) {
			t.Errorf("ChangePIN to %q: %v, want SW 6985", value, err)
		}
		if err := yk.ChangePUK(pivtest.DefaultPUK, value); !errors.Is(err, rejected) {
			t.Errorf("ChangePUK to %q: %v, want SW 6985", value, err)
		}
	}
	checkPINStatus(t, yk, "after rejected changes", false, 3)
	for _, ref := range []byte{pivtest.KeyPIN, pivtest.KeyPUK} {
		if m, err := yk.PINMetadata(ref); err != nil || !m.Default || m.Remaining != 3 {
			t.Errorf("after rejected changes, PINMetadata(%#02x) = %+v, %v, want default with 3 retries", ref, m, err)
		}
	}
	if err := yk.ChangePIN(pivtest.DefaultPIN, "65432100"); err != nil {
		t.Fatalf("ChangePIN to a complex PIN: %v", err)
	}
	if err := yk.ChangePUK(pivtest.DefaultPUK, "87654321"); err != nil {
		t.Fatalf("ChangePUK to a complex PUK: %v", err)
	}

	for left := 2; left >= 0; left-- {
		mustAuthError(t, "VerifyPIN with wrong PIN", yk.VerifyPIN("654321"), left)
	}
	for _, value := range weak {
		if err := yk.UnblockPIN("87654321", value); !errors.Is(err, rejected) {
			t.Errorf("UnblockPIN to %q: %v, want SW 6985", value, err)
		}
	}
	checkPINStatus(t, yk, "after rejected UnblockPIN", false, 0)
	checkTriesLeft(t, tg, yk, "after rejected UnblockPIN", pivtest.KeyPUK, 3)
	if err := yk.UnblockPIN("87654321", "13572468"); err != nil {
		t.Fatalf("UnblockPIN to a complex PIN: %v", err)
	}
	if err := yk.VerifyPIN("13572468"); err != nil {
		t.Errorf("VerifyPIN with PIN set by UnblockPIN: %v", err)
	}
}

// TestCloseUnpowerCard checks that closing a connection with UnpowerCard
// clears volatile state and invalidates other connections, depending on which
// connection holds a transaction and on the PC/SC profile.
func TestCloseUnpowerCard(t *testing.T) {
	tests := []struct {
		name string
		test func(t *testing.T, tg target)
	}{
		{"NoTransaction", testUnpowerCard},
		{"HoldingTransaction", testUnpowerHoldingTransaction},
		{"OtherTransaction", testUnpowerOtherTransaction},
	}
	for _, p := range bothPCSCProfiles {
		for _, fw := range allFirmwares() {
			for _, tt := range tests {
				t.Run(p.name+"/"+fw.String()+"/"+tt.name, func(t *testing.T) {
					tt.test(t, fakeTarget(t, fw, 12345678, p.profile))
				})
			}
		}
	}
}

func testUnpowerCard(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	authenticateSession(t, yk1)
	if err := yk1.Close(smartcard.UnpowerCard); err != nil {
		t.Fatal(err)
	}
	checkPCSCCode(t, "Ping() after another connection unpowered the card", yk2.Ping(), smartcard.SCardWResetCard)
	checkPCSCCode(t, "Begin() after another connection unpowered the card", yk2.Begin(), smartcard.SCardWResetCard)
	yk2.Close(smartcard.LeaveCard)
	checkVolatileCleared(t, tg)
}

func testUnpowerHoldingTransaction(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	authenticateSession(t, yk1)
	// Use the raw connection so the transaction is still held when it closes.
	c := yk1.Raw()
	if err := c.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(smartcard.UnpowerCard); err != nil {
		t.Fatal(err)
	}

	if tg.pcscProfile == fakeyk.PCSCProfileMacOS {
		// macOS PC/SC ignores the disposition while the closing connection
		// holds a transaction.
		if err := yk2.Ping(); err != nil {
			t.Errorf("Ping() after unpowering while holding a transaction: %v", err)
		}
		checkPINStatus(t, yk2, "after unpowering while holding a transaction", true, 0)
		if sw, err := putDataInSession(yk2, probeObject, []byte("kept")); err != nil || sw != pivtest.SWOK {
			t.Errorf("PUT DATA after unpowering while holding a transaction: SW %04x, %v, want 9000", sw, err)
		}
		return
	}

	// fakeyk models pcsc-lite (unverified on hardware) as honoring the
	// disposition even while the closing connection holds a transaction.
	checkPCSCCode(t, "Ping() after another connection unpowered the card", yk2.Ping(), smartcard.SCardWResetCard)
	yk2.Close(smartcard.LeaveCard)
	checkVolatileCleared(t, tg)
}

func testUnpowerOtherTransaction(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	authenticateSession(t, yk1)
	if err := yk2.Begin(); err != nil {
		t.Fatal(err)
	}
	err := yk1.Raw().Close(smartcard.UnpowerCard)

	if tg.pcscProfile == fakeyk.PCSCProfileLinuxPCSCLite {
		if !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("Close(UnpowerCard) while another connection holds a transaction: %v, want ErrNotModeled", err)
		}
		if err := yk2.End(); err != nil {
			t.Error(err)
		}
		return
	}

	// On macOS, the disposition applies because the closing connection does
	// not hold the transaction.
	if err != nil {
		t.Fatal(err)
	}
	checkPCSCCode(t, "Ping() inside a transaction after another connection unpowered the card", yk2.Ping(), smartcard.SCardWResetCard)
	yk2.Close(smartcard.LeaveCard)
	checkVolatileCleared(t, tg)
}

// TestMultiCardBackend checks that a backend exposing several cards keeps
// their state separate and handles one of them being unplugged. Reader names
// and post-removal errors are fakeyk's model, not hardware observations.
func TestMultiCardBackend(t *testing.T) {
	for _, p := range bothPCSCProfiles {
		t.Run(p.name, func(t *testing.T) {
			cards := []*fakeyk.Card{
				fakeyk.NewTest(t, fakeyk.Firmware437, 11111111, fakeyk.WithPCSCProfile(p.profile)),
				fakeyk.NewTest(t, fakeyk.Firmware543FIPS, 22222222, fakeyk.WithPCSCProfile(p.profile)),
				fakeyk.NewTest(t, fakeyk.Firmware574FIPS, 33333333, fakeyk.WithPCSCProfile(p.profile)),
			}
			backend := fakeyk.NewBackend(cards...)
			names := []string{"Yubico YubiKey FIDO+CCID", "Yubico YubiKey FIDO+CCID 01", "Yubico YubiKey FIDO+CCID 02"}
			if p.profile == fakeyk.PCSCProfileLinuxPCSCLite {
				names = []string{"Yubico YubiKey FIDO+CCID 00 00", "Yubico YubiKey FIDO+CCID 01 00", "Yubico YubiKey FIDO+CCID 02 00"}
			}
			checkReaders := func(what string, want ...string) {
				t.Helper()
				if got, err := backend.Readers(); err != nil || !slices.Equal(got, want) {
					t.Fatalf("%s: Readers() = %q, %v, want %q", what, got, err, want)
				}
			}
			checkReaders("with three cards", names...)

			targets := make([]target, len(cards))
			yks := make([]*pivtest.Conn, len(cards))
			for i, card := range cards {
				targets[i] = target{
					backend:     backend,
					reader:      names[i],
					version:     card.Firmware().Version(),
					serial:      card.Serial(),
					fips:        card.Firmware().FIPS(),
					pcscProfile: p.profile,
				}
				yks[i] = targets[i].open(t)
				if v, err := yks[i].Version(); err != nil || v != targets[i].version {
					t.Errorf("card %d: Version() = %v, %v, want %v", i+1, v, err, targets[i].version)
				}
			}
			yk1, yk2, yk3 := yks[0], yks[1], yks[2]

			// Verify the PIN on the first card, block it on the second, and
			// write an object on the third.
			if err := yk1.VerifyPIN(pivtest.DefaultPIN); err != nil {
				t.Fatal(err)
			}
			for left := 2; left >= 0; left-- {
				mustAuthError(t, "VerifyPIN with wrong PIN on the second card", yk2.VerifyPIN("654321"), left)
			}
			if err := yk3.PutObject(pivtest.DefaultMgmtKey, probeObject, []byte("third")); err != nil {
				t.Fatal(err)
			}
			checkPINStatus(t, yk1, "first card", true, 0)
			checkPINStatus(t, yk2, "second card", false, 0)
			checkPINStatus(t, yk3, "third card", false, 3)
			for i, yk := range yks[:2] {
				if got, err := yk.GetObject(probeObject); !errors.Is(err, pivtest.ErrNotFound) {
					t.Errorf("card %d: GetObject() = %q, %v, want ErrNotFound", i+1, got, err)
				}
			}
			if got, err := yk3.GetObject(probeObject); err != nil || string(got) != "third" {
				t.Errorf("third card: GetObject() = %q, %v, want %q", got, err, "third")
			}

			cards[1].Unplug()
			checkReaders("with the second card unplugged", names[0], names[2])
			checkPCSCCode(t, "Ping() on the unplugged card", yk2.Ping(), smartcard.SCardEReaderUnavailable)
			if c, err := backend.Connect(names[1], smartcard.Shared); err == nil {
				c.Close(smartcard.LeaveCard)
				t.Error("connected to the unplugged card")
			} else {
				checkPCSCCode(t, "Connect() to the unplugged card", err, smartcard.SCardEUnknownReader)
			}
			if err := yk1.Ping(); err != nil {
				t.Errorf("first card: Ping() with the second card unplugged: %v", err)
			}
			checkPINStatus(t, yk1, "first card with the second card unplugged", true, 0)
			if got, err := yk3.GetObject(probeObject); err != nil || string(got) != "third" {
				t.Errorf("third card: GetObject() with the second card unplugged = %q, %v, want %q", got, err, "third")
			}

			cards[1].Plug()
			checkReaders("with the second card plugged back in", names...)
			checkPCSCCode(t, "Ping() on a connection from before the unplug", yk2.Ping(), smartcard.SCardEReaderUnavailable)
			checkPINStatus(t, targets[1].open(t), "second card after replugging", false, 0)
		})
	}
}

// checkPINStatus checks the PIN verification state and remaining retries
// reported by an empty VERIFY.
func checkPINStatus(t *testing.T, yk *pivtest.Conn, what string, verified bool, retries int) {
	t.Helper()
	if ok, n, err := yk.PINStatus(); err != nil || ok != verified || n != retries {
		t.Errorf("%s: PINStatus() = %v, %d, %v, want %v, %d", what, ok, n, err, verified, retries)
	}
}

// checkTriesLeft checks the remaining PIN or PUK retries reported by GET
// METADATA, which firmware before 5.3 does not support.
func checkTriesLeft(t *testing.T, tg target, yk *pivtest.Conn, what string, ref byte, want int) {
	t.Helper()
	if !tg.atLeast(5, 3) {
		return
	}
	if m, err := yk.PINMetadata(ref); err != nil || m.Remaining != want {
		t.Errorf("%s: PINMetadata(%#02x) = %+v, %v, want %d retries", what, ref, m, err, want)
	}
}

// mustAuthError fails the test unless err is a [pivtest.AuthError] with the
// given remaining retries.
func mustAuthError(t *testing.T, what string, err error, retries int) {
	t.Helper()
	var ae pivtest.AuthError
	if !errors.As(err, &ae) || ae.Retries != retries {
		t.Fatalf("%s: %v, want %d retries left", what, err, retries)
	}
}

// credentialSW sends VERIFY, CHANGE REFERENCE DATA, or RESET RETRY COUNTER
// with each value padded to 8 bytes with 0xff, and returns the status word.
func credentialSW(yk *pivtest.Conn, ins, ref byte, values ...string) (uint16, error) {
	cmd := []byte{0x00, ins, 0x00, ref, byte(8 * len(values))}
	for _, v := range values {
		cmd = append(cmd, v...)
		cmd = append(cmd, bytes.Repeat([]byte{0xff}, 8-len(v))...)
	}
	_, sw, err := yk.Transmit(cmd)
	return sw, err
}

// checkPCSCCode checks that err carries the given PC/SC status code.
func checkPCSCCode(t *testing.T, what string, err error, code uint32) {
	t.Helper()
	var pe smartcard.PCSCErr
	if !errors.As(err, &pe) || pe.PCSCCode() != code {
		t.Errorf("%s: %v, want PC/SC status %#08x", what, err, code)
	}
}

// putDataInSession writes a data object with PUT DATA without authenticating
// the management key first, relying on the session's existing authentication.
func putDataInSession(yk *pivtest.Conn, id uint32, value []byte) (uint16, error) {
	data := append([]byte{0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id)}, pivtest.EncodeTLV(0x53, value)...)
	_, sw, err := yk.Transmit(append([]byte{0x00, pivtest.InsPutData, 0x3f, 0xff, byte(len(data))}, data...))
	return sw, err
}

// authenticateSession authenticates the default management key on yk and
// writes probeObject relying on that session authentication.
func authenticateSession(t *testing.T, yk *pivtest.Conn) {
	t.Helper()
	if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}
	if sw, err := putDataInSession(yk, probeObject, []byte("before")); err != nil || sw != pivtest.SWOK {
		t.Fatalf("PUT DATA after management key authentication: SW %04x, %v, want 9000", sw, err)
	}
}

// checkVolatileCleared opens a new connection and checks that the card lost
// its volatile state (selected applet, PIN verification, and management key
// authentication) but kept the probeObject written by authenticateSession.
func checkVolatileCleared(t *testing.T, tg target) {
	t.Helper()
	raw, err := tg.backend.Connect(tg.reader, smartcard.Shared)
	if err != nil {
		t.Fatal(err)
	}
	yk := pivtest.New(raw)
	t.Cleanup(func() { _ = yk.Close(smartcard.LeaveCard) })
	if ok, retries, err := yk.PINStatus(); !errors.Is(err, pivtest.ErrNotSelected) {
		t.Errorf("before SELECT PIV, PINStatus() = %v, %d, %v, want ErrNotSelected", ok, retries, err)
	}
	if err := yk.SelectPIV(); err != nil {
		t.Fatal(err)
	}
	checkPINStatus(t, yk, "after power loss", false, 3)
	if sw, err := putDataInSession(yk, probeObject, []byte("after")); err != nil || sw != pivtest.SWSecurityStatus {
		t.Errorf("PUT DATA without authentication after power loss: SW %04x, %v, want 6982", sw, err)
	}
	if got, err := yk.GetObject(probeObject); err != nil || string(got) != "before" {
		t.Errorf("GetObject() after power loss = %q, %v, want %q", got, err, "before")
	}
}
