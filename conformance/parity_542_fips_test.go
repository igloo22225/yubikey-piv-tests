package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// TestHardwareReportParity542FIPS compares fakeyk.Firmware542FIPS with the
// hardware report of a YubiKey 5.4.2 FIPS (testdata/hardware/5.4.2-fips.json),
// including its 28 fragile data object trials.
func TestHardwareReportParity542FIPS(t *testing.T) {
	runHardwareReportParity(t, hardwareParitySpec{
		fw:   fakeyk.Firmware542FIPS,
		path: "../testdata/hardware/5.4.2-fips.json",
		explicitlyExcluded: map[string]string{
			"C.fips_factory_credentials": "the collector runs it only on FIPS firmware 5.7 or later, whose factory-credential " +
				"gate it tests; P.provisioning and P.protected_object measure that 5.4.2 FIPS has no such gate",
			"H.idle_lifecycle": parityIdleLifecycle,
		},
		// The key's OATH application had an access password, so its SELECT
		// response also carried a challenge.
		oathSelectIgnoreLen: true,
	})
}

// TestFirmware542FIPSSpecifics checks values of fakeyk.Firmware542FIPS that
// its hardware report records only by length, and the behaviors that set it
// apart from other FIPS firmware.
func TestFirmware542FIPSSpecifics(t *testing.T) {
	fw := fakeyk.Firmware542FIPS
	open := func(t *testing.T) *pivtest.Conn {
		t.Helper()
		return parityConnect(t, fakeTarget(t, fw, paritySerial, fakeyk.PCSCProfileLinuxPCSCLite))
	}

	t.Run("SelectApplications", func(t *testing.T) {
		yk := open(t)
		for _, tc := range []struct {
			name string
			aid  []byte
			data []byte
			sw   uint16
		}{
			// OpenPGP is absent from the USB applications (READ CONFIG tag 01).
			{"OpenPGP", pivtest.AIDOpenPGP, nil, pivtest.SWFileNotFound},
			// The version, then the OTP status.
			{"OTP", pivtest.AIDOTP, []byte{0x05, 0x04, 0x02, 0x01, 0x01, 0x00}, pivtest.SWOK},
		} {
			if data, sw, err := yk.SelectApplet(tc.aid); err != nil || sw != tc.sw || !bytes.Equal(data, tc.data) {
				t.Errorf("SELECT %s = %x, SW %04x, %v, want %x, SW %04x", tc.name, data, sw, err, tc.data, tc.sw)
			}
		}
	})

	t.Run("ReadConfig", func(t *testing.T) {
		yk := open(t)
		if _, err := yk.SelectManagement(); err != nil {
			t.Fatal(err)
		}
		want := []pivtest.TLV{
			{Tag: 0x01, Value: []byte{0x02, 0x37}},                               // USB applications supported
			{Tag: 0x03, Value: []byte{0x02, 0x33}},                               // USB applications enabled
			{Tag: 0x02, Value: binary.BigEndian.AppendUint32(nil, paritySerial)}, // serial number
			{Tag: 0x04, Value: []byte{0x84}},                                     // form factor: USB-C nano, FIPS
			{Tag: 0x05, Value: []byte{0x05, 0x04, 0x02}},                         // firmware version
			{Tag: 0x06, Value: []byte{0x00, 0x00}},                               // auto-eject timeout
			{Tag: 0x07, Value: []byte{0x0f}},                                     // challenge-response timeout
			{Tag: 0x08, Value: []byte{0x00}},                                     // device flags
			{Tag: 0x0a, Value: []byte{0x00}},                                     // configuration lock
			{Tag: 0x0f, Value: []byte{0x00}},                                     // IAP detection
		}
		equalTLV := func(a, b pivtest.TLV) bool { return a.Tag == b.Tag && bytes.Equal(a.Value, b.Value) }
		// Every page answers the same single page, which announces no more
		// pages (tag 10).
		for page := range byte(4) {
			data, sw, err := yk.ReadConfig(page)
			if err != nil || sw != pivtest.SWOK || len(data) != 39 || data[0] != 38 {
				t.Errorf("READ CONFIG page %d = %x, SW %04x, %v, want 39 bytes starting with length 38, SW 9000", page, data, sw, err)
				continue
			}
			if got, err := pivtest.ParseTLVs(data[1:]); err != nil || !slices.EqualFunc(got, want, equalTLV) {
				t.Errorf("READ CONFIG page %d = %v, %v, want %v", page, got, err, want)
			}
		}
		// Later pages were not measured.
		if data, sw, err := yk.ReadConfig(4); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("READ CONFIG page 4 = %x, SW %04x, %v, want ErrNotModeled", data, sw, err)
		}
	})

	// Without fipsApprovedGate, the factory credentials allow reading
	// PIN-protected objects and, after VERIFY like on hardware, GENERATE.
	t.Run("FactoryCredentials", func(t *testing.T) {
		yk := open(t)
		const printed = 0x5fc109 // printed information
		marker := patternedValue(0x09, 32)
		if err := yk.PutObject(pivtest.DefaultMgmtKey, printed, marker); err != nil {
			t.Fatal(err)
		}
		if _, err := yk.GetObject(printed); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
			t.Errorf("GetObject(%06x) before VERIFY: %v, want SW 6982", printed, err)
		}
		if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		wantStoredObject(t, yk, "after VERIFY of the factory PIN", printed, marker)
		if _, err := yk.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
			t.Errorf("GENERATE with the factory management key: %v", err)
		}
	})

	t.Run("Reset", func(t *testing.T) {
		yk := open(t)
		if _, sw, err := yk.RawTransmit(shortAPDU(pivtest.InsReset, 0x00, 0x00, nil)); err != nil || sw != pivtest.SWConditionsNotMet {
			t.Errorf("RESET with the PIN and PUK not blocked = SW %04x, %v, want SW 6985", sw, err)
		}
		// Reset blocks the PIN and the PUK before RESET.
		if err := yk.Reset(); err != nil {
			t.Fatalf("RESET with the PIN and PUK blocked: %v", err)
		}
		if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Errorf("VERIFY of the factory PIN after RESET: %v", err)
		}
	})

	// Overwriting the older object A crashes once the newer object B exceeds
	// 2805 bytes, deleting A and keeping B. At 2806 bytes, hardware only lost
	// the overwrite's response and kept answering on the same handle;
	// ErrCrashed approximates that.
	t.Run("FragileObject", func(t *testing.T) {
		for _, tc := range []struct {
			newer int
			crash bool
		}{{2805, false}, {2806, true}} {
			t.Run(strconv.Itoa(tc.newer), func(t *testing.T) {
				// Not fakeTarget, whose card fails the test on a crash.
				card := fakeyk.New(fw, paritySerial, fakeyk.WithPCSCProfile(fakeyk.PCSCProfileLinuxPCSCLite))
				tg := targetForCard(t, card)
				yk := parityConnect(t, tg)
				older, newer, replacement := patternedValue(0xa0, 134), patternedValue(0xb0, tc.newer), patternedValue(0xa1, 200)
				if err := yk.PutObject(pivtest.DefaultMgmtKey, parityScratch, older); err != nil {
					t.Fatal(err)
				}
				if err := yk.PutObject(nil, parityNewer, newer); err != nil {
					t.Fatal(err)
				}
				err := yk.PutObject(nil, parityScratch, replacement)
				want := replacement
				if tc.crash {
					if !errors.Is(err, fakeyk.ErrCrashed) {
						t.Fatalf("overwriting A: %v, want fakeyk.ErrCrashed", err)
					}
					_ = yk.Close(smartcard.LeaveCard)
					yk, want = parityConnect(t, tg), nil
				} else if err != nil {
					t.Fatalf("overwriting A: %v", err)
				}
				wantStoredObject(t, yk, "after overwriting A", parityScratch, want)
				wantStoredObject(t, yk, "after overwriting A", parityNewer, newer)
				if crashed := len(card.Crashes()) > 0; crashed != tc.crash {
					t.Errorf("card crashed = %v, want %v", crashed, tc.crash)
				}
			})
		}
	})
}
