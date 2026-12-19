// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	testKey  = 11111111
	otherKey = 22222222
)

func eachFirmware(t *testing.T, f func(t *testing.T, fw *fakeyk.Firmware)) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) { f(t, fw) })
	}
}

func isFIPS57(fw *fakeyk.Firmware) bool {
	v := fw.Version()
	return fw.FIPS() && (v.Major > 5 || v.Major == 5 && v.Minor >= 7)
}

// openConn connects exclusively to the sole card exposed by b, selects PIV,
// and registers cleanup.
func openConn(t *testing.T, b smartcard.Backend) *pivtest.Conn {
	t.Helper()
	readers, err := b.Readers()
	if err != nil || len(readers) != 1 {
		t.Fatalf("Readers() = %q, %v", readers, err)
	}
	c, err := pivtest.Open(b, readers[0], smartcard.Exclusive, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(smartcard.LeaveCard) })
	return c
}

// untouched fails the test if card has been modified from factory defaults.
func untouched(t *testing.T, card *fakeyk.Card) {
	t.Helper()
	c := openConn(t, fakeyk.NewBackend(card))
	defer c.Close(smartcard.LeaveCard)
	if n, err := c.Retries(); err != nil || n != 3 {
		t.Errorf("the card has %d PIN tries left (%v), want 3", n, err)
	}
	if err := c.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Errorf("the card doesn't have the default PIN: %v", err)
	}
	checkDefaultPUK(t, c)
}

func checkDefaultPUK(t *testing.T, c *pivtest.Conn) {
	t.Helper()
	// Newer FIPS keys won't let us set the PUK to its factory default.
	if m, err := c.PINMetadata(pivtest.KeyPUK); errors.Is(err, errors.ErrUnsupported) {
		if err := c.ChangePUK(pivtest.DefaultPUK, pivtest.DefaultPUK); err != nil {
			t.Errorf("the card doesn't have the default PUK: %v", err)
		}
	} else if err != nil || !m.Default {
		t.Errorf("PINMetadata(PUK) = %+v, %v, want Default=true, nil", m, err)
	}
}

func TestGuard(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		c := openConn(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})

		// Before reading the serial number, read-only commands succeed.
		if n, err := c.Retries(); err != nil || n != 3 {
			t.Errorf("Retries() = %d, %v", n, err)
		}
		if _, err := c.GetObject(pivtest.SlotObjectID(pivtest.SlotAuthentication)); !errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("GetObject(9a) of an empty slot: %v", err)
		}
		// Mutating or retry-consuming commands must be blocked.
		if err := c.VerifyPIN("000000"); err == nil || !strings.Contains(err.Error(), "not sending") {
			t.Errorf("VerifyPIN before the serial number: %v", err)
		}
		if err := c.Reset(); err == nil || !strings.Contains(err.Error(), "not sending") {
			t.Errorf("Reset before the serial number: %v", err)
		}
		if _, err := c.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyNever, pivtest.TouchPolicyNever); err == nil {
			t.Error("GenerateKey before the serial number worked")
		}
		_ = c.Close(smartcard.LeaveCard)
		untouched(t, card)

		c = openConn(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})
		if serial, err := c.Serial(); err != nil || serial != testKey {
			t.Fatalf("Serial() = %d, %v", serial, err)
		}
		var authErr pivtest.AuthError
		if err := c.VerifyPIN("000000"); !errors.As(err, &authErr) || authErr.Retries != 2 {
			t.Errorf("VerifyPIN after the serial number: %v", err)
		}
		if err := c.Reset(); err != nil {
			t.Errorf("Reset after the serial number: %v", err)
		}
	})
}

func TestGuardIrreversibleCommands(t *testing.T) {
	// The fake models Management READ CONFIG on pre-release firmware.
	card := fakeyk.NewTest(t, fakeyk.Firmware600Beta, testKey)
	var x Exchanges
	c := openConn(t, &guard{b: x.Record(fakeyk.NewBackend(card)), serial: testKey})
	if serial, err := c.Serial(); err != nil || serial != testKey {
		t.Fatalf("Serial() = %d, %v", serial, err)
	}
	refuse := func(apdu string) {
		t.Helper()
		cmd, err := hex.DecodeString(strings.ReplaceAll(apdu, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		before := len(x.list)
		if _, err := c.Raw().Transmit(cmd); err == nil {
			t.Errorf("guard accepted %s", apdu)
		}
		if len(x.list) != before {
			t.Fatalf("%s reached the card", apdu)
		}
	}

	refuseAttestation := func() {
		t.Helper()
		refuse("00 db 3f ff 07 5c 03 5f ff 01 53 00")
		refuse("00 fe 11 f9 02 06 00")
		refuse("00 47 00 f9 05 ac 03 80 01 11")
		refuse("00 f6 ff f9")
		refuse("00 f6 f9 9a")
		refuse("00 f6 9a f9")
	}
	refuseAttestation()
	refuse("00 db 3f ff 00 00 07 5c 03 5f ff 01 53 00 00 00")
	refuse("00 db 3f ff 08 5c 81 03 5f ff 01 53 00")
	refuse("00 db 3f ff 0b 5c 84 00 00 00 03 5f ff 01 53 00")
	refuse("10 db 3f ff 05 5c 03 5f ff 01")
	refuse("10 db 3f ff 04 5c 03 5f ff")
	refuse("10 db 3f ff 05 5c 81 03 5f ff")
	refuse("10 db 3f ff 05 5c 84 00 00 00")
	refuse("10 db 3f ff 01 5c")
	refuse("10 db 3f ff")
	refuse("00 db 3f ff 02 5c 80")
	refuse("00 db 3f ff 02 5c 85")
	refuse("01 fe 11 f9 00 00 02 06 00")

	// The second chunk starts with the forbidden selector, but it is part
	// of the value, not the object ID. The selector and 0x53 TLV take 9 bytes.
	large := make([]byte, 300)
	copy(large[255-9:], []byte{0x5c, 0x03, 0x5f, 0xff, 0x01})
	for _, value := range [][]byte{{0x42}, large} {
		if err := c.PutObject(pivtest.DefaultMgmtKey, 0x5fc105, value); err != nil {
			t.Fatalf("PUT DATA (%d bytes): %v", len(value), err)
		}
		refuse("00 db 3f ff 07 5c 03 5f ff 01 53 00")
		if got, err := c.GetObject(0x5fc105); err != nil || !bytes.Equal(got, value) {
			t.Fatalf("GET DATA = %x, %v, want %x", got, err, value)
		}
	}

	if _, sw, err := c.Transmit(cmdSelectManagement); err != nil || sw != swOK {
		t.Fatalf("SELECT Management: %04x, %v", sw, err)
	}
	refuse("00 1c 00 00 03 03 01 00")
	if _, sw, err := c.Transmit([]byte{0x00, 0x1d, 0x00, 0x00, 0x00}); err != nil || sw != swOK {
		t.Fatalf("READ CONFIG: %04x, %v", sw, err)
	}

	// After a failed SELECT the guard no longer knows which applet is
	// selected, but YubiKey 5.x can still dispatch to the previous applet.
	failedSelect := func() {
		t.Helper()
		cmd := []byte{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x09}
		if _, sw, err := c.Transmit(cmd); err != nil || sw != swFileNotFound {
			t.Fatalf("SELECT unknown AID: %04x, %v", sw, err)
		}
	}
	failedSelect()
	refuse("00 1c 00 00 03 03 01 00")
	if err := c.SelectPIV(); err != nil {
		t.Fatal(err)
	}
	failedSelect()
	refuseAttestation()
}

func TestGuardOtherCard(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, otherKey)
		c := openConn(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})

		if _, err := c.Serial(); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("Serial() of another card: %v", err)
		}
		// Once poisoned by a wrong serial number, all commands fail—even reads.
		if _, err := c.GetObject(pivtest.SlotObjectID(pivtest.SlotAuthentication)); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("GetObject(9a) of another card: %v", err)
		}
		if err := c.Reset(); err == nil {
			t.Error("Reset of another card worked")
		}
		_ = c.Close(smartcard.LeaveCard)
		untouched(t, card)
	})
}

func TestGuardReadOnly(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		c := openConn(t, &guard{b: fakeyk.NewBackend(card)})
		if serial, err := c.Serial(); err != nil || serial != testKey {
			t.Fatalf("Serial() = %d, %v", serial, err)
		}
		if err := c.VerifyPIN("000000"); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("VerifyPIN on a read-only connection: %v", err)
		}
		_ = c.Close(smartcard.LeaveCard)
		untouched(t, card)
	})
}

// TestReadOnlyCommands verifies the guard's read-only command allowlist.
func TestReadOnlyCommands(t *testing.T) {
	tests := []struct {
		cmd  string
		app  applet
		want bool
	}{
		{"00 a4 04 00 05 a0 00 00 03 08", appletUnknown, true},
		{"00 a4 04 00 08 a0 00 00 05 27 20 01 01", appletPIV, true},
		{"00 c0 00 00 00", appletPIV, true},
		{"00 fd 00 00 00", appletPIV, true},
		{"00 f8 00 00 00", appletPIV, true},
		{"00 f7 00 9a 00", appletPIV, true},
		{"00 cb 3f ff 05 5c 03 5f c1 05", appletPIV, true},
		{"00 20 00 80 00", appletPIV, true},
		{"00 20 00 80", appletPIV, true},
		{"00 01 10 00 00", appletOTP, true},
		{"00 1d 00 00 00", appletManagement, true},
		{"00 1d 01 00 00", appletManagement, true},

		// Same instructions sent to the wrong applet.
		{"00 fd 00 00 00", appletUnknown, false},
		{"00 f8 00 00 00", appletOTP, false},
		{"00 cb 3f ff 05 5c 03 5f c1 05", appletUnknown, false},
		{"00 20 00 80 00", appletOTP, false},
		{"00 01 10 00 00", appletPIV, false},
		{"00 1d 00 00 00", appletPIV, false},
		{"00 1d 00 00 00", appletOTP, false},
		// Management write/reset commands.
		{"00 1c 00 00 03 03 01 00", appletManagement, false},
		{"00 16 11 00 01 02", appletManagement, false},
		{"00 1f 00 00 00", appletManagement, false},
		// OTP slot write commands.
		{"00 01 01 00 00", appletOTP, false},
		{"00 01 03 00 00", appletOTP, false},

		// VERIFY with a PIN consumes a retry on mismatch.
		{"00 20 00 80 08 31 32 33 34 35 36 ff ff", appletPIV, false},
		// Biometric VERIFY.
		{"00 20 00 96 02 03 00", appletPIV, false},
		// VERIFY logout (P1=0xff).
		{"00 20 ff 80 00", appletPIV, false},
		{"00 24 00 80 10 31 32 33 34 35 36 ff ff 31 32 33 34 35 36 ff ff", appletPIV, false},
		{"00 2c 00 80 10 31 32 33 34 35 36 37 38 31 32 33 34 35 36 ff ff", appletPIV, false},
		{"00 47 00 9a 05 ac 03 80 01 11", appletPIV, false},
		{"00 87 03 9b 04 7c 02 80 00", appletPIV, false},
		{"00 87 11 9a 04 7c 02 82 00", appletPIV, false},
		{"00 db 3f ff 07 5c 03 5f c1 05 53 00", appletPIV, false},
		{"00 f6 ff 9a 00", appletPIV, false},
		{"00 f9 9a 00 00", appletPIV, false},
		{"00 fa 03 03 00", appletPIV, false},
		{"00 fb 00 00 00", appletPIV, false},
		{"00 fe 11 9a 02 06 00", appletPIV, false},
		{"00 ff ff ff 1b 03 9b 18 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08", appletPIV, false},
		// Extended APDUs.
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 01 00 00", appletPIV, true},
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 01", appletPIV, true},
		{"00 fd 00 00 00 00 00", appletPIV, true},
		{"00 f8 00 00 00 00 00", appletPIV, true},
		{"00 f8 00 00 00 00 00", appletManagement, false},
		{"00 20 00 80 00 00 00", appletPIV, true},
		{"00 20 00 80 00 00 08 31 32 33 34 35 36 ff ff 00 00", appletPIV, false},
		{"00 47 00 9a 00 00 05 ac 03 80 01 11 00 00", appletPIV, false},
		{"00 db 3f ff 00 00 07 5c 03 5f c1 0d 53 00", appletPIV, false},
		{"00 fb 00 00 00 00 00", appletPIV, false},
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 00 00", appletPIV, false},
		{"00 cb 3f ff 00 00 00 5c 03 5f ff 01 00 00", appletPIV, false},
		{"00 f8 00 00 00 00 01 00", appletPIV, false},
		// Chained commands, non-zero CLA, and malformed APDUs.
		{"10 cb 3f ff 05 5c 03 5f c1 05", appletPIV, false},
		{"80 fd 00 00 00", appletPIV, false},
		{"00 a4 00 00 02 3f 00", appletPIV, false},
		{"00 fd 00", appletPIV, false},
		{"00 cb 3f ff 05 5c 03", appletPIV, false},
	}
	for _, tt := range tests {
		cmd, err := hex.DecodeString(strings.ReplaceAll(tt.cmd, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		c, ok := parseCommand(cmd)
		if got := ok && c.readOnly(tt.app); got != tt.want {
			t.Errorf("readOnly(%s) with application %d = %v, want %v", tt.cmd, tt.app, got, tt.want)
		}
	}
}

func TestEnumerate(t *testing.T) {
	a := fakeyk.NewTest(t, fakeyk.Firmware437, testKey)
	b := fakeyk.NewTest(t, fakeyk.Firmware571, testKey+1)
	c := fakeyk.NewTest(t, fakeyk.Firmware543FIPS, testKey+2)
	d := fakeyk.NewTest(t, fakeyk.Firmware574FIPS, testKey+3)
	e := fakeyk.NewTest(t, fakeyk.Firmware600Beta, testKey+4)
	other := fakeyk.NewTest(t, fakeyk.Firmware571, otherKey)
	allowed := []uint32{testKey, testKey + 1, testKey + 2, testKey + 3, testKey + 4}

	keys, err := enumerate(fakeyk.NewBackend(a, b, c, d, e), allowed, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		fips bool
	}{
		{"4.3.7 #11111111", false},
		{"5.7.1 #11111112", false},
		{"5.4.3 FIPS #11111113", true},
		{"5.7.4 FIPS #11111114", true},
		{"6.0.0 #11111115", false},
	}
	if len(keys) != len(want) {
		t.Fatalf("enumerate() = %v, want %d keys", keys, len(want))
	}
	for i, k := range keys {
		if k.String() != want[i].name || k.FIPS != want[i].fips {
			t.Errorf("key %d = %q, FIPS %v, want %q, FIPS %v", i, k, k.FIPS, want[i].name, want[i].fips)
		}
	}

	// Any non-allowlisted card aborts enumeration regardless of position.
	for _, cards := range [][]*fakeyk.Card{{other}, {a, other}, {other, a, b}} {
		keys, err := enumerate(fakeyk.NewBackend(cards...), allowed, "")
		if !errors.Is(err, errNotTestKey) || keys != nil {
			t.Errorf("enumerate() with another card = %v, %v", keys, err)
		}
	}
	if keys, err := enumerate(fakeyk.NewBackend(a, b), nil, ""); !errors.Is(err, errNotTestKey) || keys != nil {
		t.Errorf("enumerate() with no test keys = %v, %v", keys, err)
	}
	if keys, err := enumerate(fakeyk.NewBackend(), allowed, ""); err != nil || len(keys) != 0 {
		t.Errorf("enumerate() with no cards = %v, %v", keys, err)
	}
	for _, card := range []*fakeyk.Card{a, b, c, d, e, other} {
		untouched(t, card)
	}
}

// TestKeyBackend verifies that a Key's Backend only exposes that specific key.
func TestKeyBackend(t *testing.T) {
	a := fakeyk.NewTest(t, fakeyk.Firmware437, testKey)
	b := fakeyk.NewTest(t, fakeyk.Firmware571, testKey+1)
	fake := fakeyk.NewBackend(a, b)
	keys, err := enumerate(fake, []uint32{testKey, testKey + 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	readers, _ := keys[1].Backend().Readers()
	if len(readers) != 1 || readers[0] != keys[1].Reader() {
		t.Errorf("Readers() = %q", readers)
	}
	if _, err := keys[1].Backend().Connect(keys[0].Reader(), smartcard.Exclusive); err == nil {
		t.Error("the Backend of a key connected to another key")
	}
	c := pivtest.New(keys[1].Connect(t, smartcard.Exclusive))
	if serial, err := c.Serial(); err != nil || serial != testKey+1 {
		t.Errorf("Serial() = %d, %v", serial, err)
	}
}

func TestReset(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		keys, err := enumerate(fakeyk.NewBackend(card), []uint32{testKey}, "")
		if err != nil {
			t.Fatal(err)
		}
		k := keys[0]
		credentials := func() string { return k.creds.String() }

		c := pivtest.New(k.Connect(t, smartcard.Exclusive))
		if err := c.ChangePIN(pivtest.DefaultPIN, "abcdefgh"); err != nil {
			t.Fatal(err)
		}
		pinPolicy := pivtest.PINPolicyNever
		wantPUK := "unknown"
		if isFIPS57(fw) {
			if err := c.ChangePUK(pivtest.DefaultPUK, "abcdefgh"); err != nil {
				t.Fatal(err)
			}
			pinPolicy = pivtest.PINPolicyOnce
			wantPUK = `"abcdefgh"`
		}
		key := bytes.Repeat([]byte{0x42}, 24)
		if err := c.SetMgmtKey(pivtest.DefaultMgmtKey, key); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GenerateKey(key, pivtest.SlotAuthentication, pivtest.AlgECCP256, pinPolicy, pivtest.TouchPolicyNever); err != nil {
			t.Fatal(err)
		}
		_ = c.Close(smartcard.LeaveCard)

		want := `PIN "abcdefgh", PUK ` + wantPUK + `, management key 424242424242424242424242424242424242424242424242`
		if got := credentials(); got != want {
			t.Errorf("credentials after the changes:\n%s\nwant:\n%s", got, want)
		}

		// On test failure, finish leaves the key untouched and logs its credentials.
		var out strings.Builder
		if err := finish(keys, false, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("finish after a failure printed:\n%s", out.String())
		}
		c = pivtest.New(k.Connect(t, smartcard.Exclusive))
		if err := c.VerifyPIN("abcdefgh"); err != nil {
			t.Errorf("the PIN after a failure: %v", err)
		}
		_ = c.Close(smartcard.LeaveCard)

		k.Reset(t)
		untouched(t, card)

		// On test success, finish resets the key to the idle state (PIN/PUK = PIN).
		out.Reset()
		if err := finish(keys, true, &out); err != nil || out.Len() != 0 {
			t.Fatalf("finish after a pass: %v, printed %q", err, out.String())
		}
		c = pivtest.New(k.Connect(t, smartcard.Exclusive))
		if err := c.VerifyPIN(PIN); err != nil {
			t.Errorf("the PIN of a key at rest: %v", err)
		}
		if err := c.ChangePUK(PIN, PIN); err != nil {
			t.Errorf("the PUK of a key at rest: %v", err)
		}
		if isFIPS57(fw) {
			// A default management key prevents generation on FIPS 5.7+ cards.
			err = c.AuthMgmt(pivtest.DefaultMgmtKey)
		} else {
			_, err = c.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyNever, pivtest.TouchPolicyNever)
		}
		if err != nil {
			t.Errorf("the management key of a key at rest: %v", err)
		}
		_ = c.Close(smartcard.LeaveCard)

		want = `PIN "testtest", PUK "testtest", management key 010203040506070801020304050607080102030405060708`
		if got := credentials(); got != want {
			t.Errorf("credentials at rest:\n%s\nwant:\n%s", got, want)
		}
	})
}

// TestCredentialsSetPINRetries verifies that a successful SET PIN RETRIES,
// which resets the PIN and PUK to their factory defaults, updates the tracked
// credentials and keeps the management key.
func TestCredentialsSetPINRetries(t *testing.T) {
	creds := &credentials{pin: "abcdefgh", puk: "87654321", managementKey: bytes.Repeat([]byte{0x42}, 24)}
	creds.update(command{cla: 0x00, ins: insSetPINRetries, p1: 4, p2: 5})
	want := `PIN "123456", PUK "12345678", management key 424242424242424242424242424242424242424242424242`
	if got := creds.String(); got != want {
		t.Errorf("credentials after SET PIN RETRIES:\n%s\nwant:\n%s", got, want)
	}
}

// TestFinishUnused verifies that keys untouched during a run are not reset.
func TestFinishUnused(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, testKey)
	keys, err := enumerate(fakeyk.NewBackend(card), []uint32{testKey}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(keys, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	untouched(t, card)
}

// TestResetChecksSerial verifies that reset rejects non-test keys even without
// the APDU guard.
func TestResetChecksSerial(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, otherKey)
		fake := fakeyk.NewBackend(card)
		readers, _ := fake.Readers()

		for _, k := range []*Key{
			// Card swapped for a different key.
			{Serial: testKey, allowed: []uint32{testKey}, reader: readers[0], backend: fake},
			// Card serial not in allowlist.
			{Serial: otherKey, allowed: []uint32{testKey}, reader: readers[0], backend: fake},
		} {
			if err := k.reset(true); !errors.Is(err, errNotTestKey) {
				t.Errorf("reset of a card that is not a test key: %v", err)
			}
		}
		untouched(t, card)
	})
}

// TestCompare verifies Compare against pairs of fake cards in matching and
// diverging states.
func TestCompare(t *testing.T) {
	run := func(t *testing.T, card *fakeyk.Card, wrongPIN string) *Exchanges {
		t.Helper()
		x := new(Exchanges)
		c := openConn(t, x.Record(fakeyk.NewBackend(card)))
		defer c.Close(smartcard.LeaveCard)
		if _, err := c.Serial(); err != nil {
			t.Fatal(err)
		}
		if err := c.VerifyPIN(wrongPIN); err == nil {
			t.Fatal("VerifyPIN with the wrong PIN worked")
		}
		pin, mk, pinPolicy := pivtest.DefaultPIN, pivtest.DefaultMgmtKey, pivtest.PINPolicyNever
		if isFIPS57(card.Firmware()) {
			pin = PIN
			if err := c.ChangePIN(pivtest.DefaultPIN, pin); err != nil {
				t.Fatal(err)
			}
			if err := c.ChangePUK(pivtest.DefaultPUK, PIN); err != nil {
				t.Fatal(err)
			}
			mk = bytes.Repeat([]byte{0x42}, 24)
			if err := c.SetMgmtKey(pivtest.DefaultMgmtKey, mk); err != nil {
				t.Fatal(err)
			}
			pinPolicy = pivtest.PINPolicyOnce
		}
		pub, err := c.GenerateKey(mk, pivtest.SlotAuthentication, pivtest.AlgECCP256, pinPolicy, pivtest.TouchPolicyNever)
		if err != nil {
			t.Fatal(err)
		}
		// PINPolicy sends ATTEST on firmware without GET METADATA.
		if _, err := c.PINPolicy(pivtest.SlotAuthentication); err != nil {
			t.Fatal(err)
		}
		if err := c.VerifyPIN(pin); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Sign(pivtest.SlotAuthentication, pivtest.AlgECCP256, pub, make([]byte, 32), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetObject(pivtest.SlotObjectID(pivtest.SlotSignature)); !errors.Is(err, pivtest.ErrNotFound) {
			t.Fatalf("GetObject(9c) of an empty slot: %v", err)
		}
		return x
	}

	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		key := run(t, fakeyk.NewTest(t, fw, testKey), "000000")

		// Random keys, signatures, and different wrong PINs still match.
		if err := Compare(key, run(t, fakeyk.NewTest(t, fw, testKey), "999999")); err != nil {
			t.Errorf("two cards in the same state: %v", err)
		}

		// Differing serial number causes GET SERIAL payload mismatch.
		err := Compare(key, run(t, fakeyk.NewTest(t, fw, otherKey), "000000"))
		if err == nil || !strings.Contains(err.Error(), "the key answered") {
			t.Errorf("a card with another serial number: %v", err)
		}

		// Differing remaining PIN retries causes VERIFY status word mismatch.
		card := fakeyk.NewTest(t, fw, testKey)
		c := openConn(t, fakeyk.NewBackend(card))
		if err := c.VerifyPIN("000000"); err == nil {
			t.Fatal("VerifyPIN with the wrong PIN worked")
		}
		_ = c.Close(smartcard.LeaveCard)
		err = Compare(key, run(t, card, "000000"))
		if err == nil || !strings.Contains(err.Error(), "the key answered 63c2, and the fake 63c1") {
			t.Errorf("a card with a PIN try less: %v", err)
		}
	})

	old := run(t, fakeyk.NewTest(t, fakeyk.Firmware437, testKey), "000000")
	if err := Compare(old, run(t, fakeyk.NewTest(t, fakeyk.Firmware571, testKey), "000000")); err == nil {
		t.Error("Compare took a card for one with another firmware")
	}
}

// exchanges builds an Exchanges from alternating hex-encoded command/response
// strings.
func exchanges(t *testing.T, pairs ...string) *Exchanges {
	t.Helper()
	x := new(Exchanges)
	for i := 0; i < len(pairs); i += 2 {
		cmd, err1 := hex.DecodeString(strings.ReplaceAll(pairs[i], " ", ""))
		resp, err2 := hex.DecodeString(strings.ReplaceAll(pairs[i+1], " ", ""))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		x.list = append(x.list, exchange{cmd: cmd, resp: resp})
	}
	return x
}

// TestCompareParts verifies that Compare reassembles chained commands and
// chunked responses before comparing.
func TestCompareParts(t *testing.T) {
	parts := exchanges(t,
		"10 db 3f ff 03 5c 01 7e", "90 00",
		"00 db 3f ff 02 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 01 02 61 02",
		"00 c0 00 00 02", "03 04 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	one := exchanges(t,
		"00 db 3f ff 05 5c 01 7e 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 0a 0b 0c 0d 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	if err := Compare(parts, one); err != nil {
		t.Errorf("the same commands in parts: %v", err)
	}

	// A failed command chunk terminates the command immediately.
	failed := exchanges(t,
		"10 db 3f ff 03 5c 01 7e", "69 82",
		"00 cb 3f ff 03 5c 01 7e", "53 04 01 02 03 04 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	if err := Compare(failed, one); err == nil {
		t.Error("Compare took a command that failed for one that worked")
	}

	// Trailing response continuation bytes are included in the comparison.
	longer := exchanges(t,
		"00 db 3f ff 05 5c 01 7e 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 0a 0b 0c 0d 90 00",
		"00 fd 00 00 00", "05 07 01 61 01",
		"00 c0 00 00 01", "00 90 00",
	)
	if err := Compare(longer, one); err == nil {
		t.Error("Compare didn't look at the rest of a response")
	}
	if err := Compare(one, exchanges(t, "00 fd 00 00 00", "05 07 01 90 00")); err == nil {
		t.Error("Compare didn't count the commands")
	}
}

// TestCompareDeviceInfo verifies that Compare allows the fake's device info
// TLVs to be a matching subset of the real key's response.
func TestCompareDeviceInfo(t *testing.T) {
	page := func(resp string) *Exchanges { return exchanges(t, "00 1d 00 00 00", resp) }
	key := page("1b 02 04 00 a9 8a c7 04 01 03 05 03 00 00 01 19 08 01 03 07 08 09 03 01 04 10 01 02 90 00")
	for _, tt := range []struct {
		name, fake string
		ok         bool
	}{
		{"the same", "1b 02 04 00 a9 8a c7 04 01 03 05 03 00 00 01 19 08 01 03 07 08 09 03 01 04 10 01 02 90 00", true},
		{"fewer values", "0e 05 03 00 00 01 02 04 00 a9 8a c7 10 01 02 90 00", true},
		{"nothing", "00 90 00", true},
		{"another version", "05 05 03 00 00 02 90 00", false},
		{"another number of pages", "03 10 01 01 90 00", false},
		{"another version qualifier", "07 19 05 01 03 07 08 09 90 00", false},
		{"a value the key doesn't have", "03 0a 01 00 90 00", false},
		{"another status", "6d 00", false},
	} {
		if err := Compare(key, page(tt.fake)); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestUnlockOnConnect(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		ub := UnlockOnConnect(&guard{b: fakeyk.NewBackend(card), serial: testKey})
		readers, err := ub.Readers()
		if err != nil || len(readers) != 1 {
			t.Fatalf("Readers() = %q, %v", readers, err)
		}
		raw, err := ub.Connect(readers[0], smartcard.Exclusive)
		if err != nil {
			t.Fatalf("Connect() = %v", err)
		}
		c := pivtest.New(raw)
		// Writes are unlocked immediately without the caller querying the serial.
		if err := c.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Errorf("VerifyPIN after UnlockOnConnect: %v", err)
		}
		if err := c.Reset(); err != nil {
			t.Errorf("Reset after UnlockOnConnect: %v", err)
		}
		_ = c.Close(smartcard.LeaveCard)

		// Wrong serial fails Connect and closes the underlying connection.
		other := fakeyk.NewTest(t, fw, otherKey)
		ubWrong := UnlockOnConnect(&guard{b: fakeyk.NewBackend(other), serial: testKey})
		readers, _ = ubWrong.Readers()
		if raw, err := ubWrong.Connect(readers[0], smartcard.Exclusive); err == nil {
			_ = raw.Close(smartcard.LeaveCard)
			t.Error("Connect() succeeded on card with wrong serial")
		}
		untouched(t, other)
	})
}

func TestSerialsFromEnv(t *testing.T) {
	const envVar = "HWTEST_TEST_SERIALS"
	for _, tt := range []struct {
		val     string
		want    []uint32
		wantErr bool
	}{
		{"", nil, false},
		{"   ", nil, false},
		{"12345", []uint32{12345}, false},
		{" 12345 , , 67890 ,", []uint32{12345, 67890}, false},
		{"0", nil, true},
		{"-1", nil, true},
		{"abc", nil, true},
		{"4294967296", nil, true},
	} {
		t.Setenv(envVar, tt.val)
		got, err := SerialsFromEnv(envVar)
		if (err != nil) != tt.wantErr {
			t.Errorf("SerialsFromEnv(%q) err = %v, wantErr %v", tt.val, err, tt.wantErr)
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("SerialsFromEnv(%q) = %v, want %v", tt.val, got, tt.want)
		}
	}
}

func TestCompareAppletAware(t *testing.T) {
	const (
		selPIV  = "00 a4 04 00 05 a0 00 00 03 08"
		selMgmt = "00 a4 04 00 08 a0 00 00 05 27 47 11 17"
		selPGP  = "00 a4 04 00 06 d2 76 00 01 24 01"
	)

	// Instruction 0x1d on PIV must not use management's READ CONFIG subset rule.
	pivKey := exchanges(t,
		selPIV, "90 00",
		"00 1d 00 00 00", "05 05 03 00 00 01 90 00",
	)
	pivFake := exchanges(t,
		selPIV, "90 00",
		"00 1d 00 00 00", "00 90 00",
	)
	if err := Compare(pivKey, pivFake); err == nil {
		t.Error("Compare applied management READ CONFIG rule on PIV applet")
	}

	// Instruction 0xcb on Management must not use PIV's GET DATA redaction,
	// while 0x1d on Management does use the READ CONFIG subset rule.
	mgmtKey := exchanges(t,
		selMgmt, "90 00",
		"00 1d 00 00 00", "05 05 03 00 00 01 90 00",
		"00 cb 3f ff 00", "53 02 01 02 90 00",
	)
	mgmtFakeSubset := exchanges(t,
		selMgmt, "90 00",
		"00 1d 00 00 00", "00 90 00",
		"00 cb 3f ff 00", "53 02 01 02 90 00",
	)
	if err := Compare(mgmtKey, mgmtFakeSubset); err != nil {
		t.Errorf("Compare failed valid management subset: %v", err)
	}
	mgmtFakeDiff := exchanges(t,
		selMgmt, "90 00",
		"00 1d 00 00 00", "00 90 00",
		"00 cb 3f ff 00", "53 02 0a 0b 90 00",
	)
	if err := Compare(mgmtKey, mgmtFakeDiff); err == nil {
		t.Error("Compare applied PIV GET DATA redaction on management applet")
	}

	// Unknown applet (e.g. OpenPGP) must apply neither PIV nor management rules.
	pgpKey := exchanges(t,
		selPGP, "90 00",
		"00 cb 3f ff 00", "53 02 01 02 90 00",
	)
	pgpFake := exchanges(t,
		selPGP, "90 00",
		"00 cb 3f ff 00", "53 02 0a 0b 90 00",
	)
	if err := Compare(pgpKey, pgpFake); err == nil {
		t.Error("Compare applied PIV redaction on unknown applet")
	}
}

func TestCompareOptions(t *testing.T) {
	const selPIV = "00 a4 04 00 05 a0 00 00 03 08"

	// Built-in tag 0x88 (ML-KEM public key) on GENERATE is redacted by default.
	mlkemKey := exchanges(t,
		selPIV, "90 00",
		"00 47 00 9a 00", "7f 49 04 88 02 01 02 90 00",
	)
	mlkemFake := exchanges(t,
		selPIV, "90 00",
		"00 47 00 9a 00", "7f 49 04 88 02 aa bb 90 00",
	)
	if err := Compare(mlkemKey, mlkemFake); err != nil {
		t.Errorf("Compare did not redact 0x88 on GENERATE: %v", err)
	}

	// WithDifferingTags merges additional tags onto the built-in defaults.
	customKey := exchanges(t,
		selPIV, "90 00",
		"00 47 00 9a 00", "7f 49 08 86 02 01 02 99 02 11 22 90 00",
	)
	customFake := exchanges(t,
		selPIV, "90 00",
		"00 47 00 9a 00", "7f 49 08 86 02 aa bb 99 02 33 44 90 00",
	)
	if err := Compare(customKey, customFake); err == nil {
		t.Error("Compare unexpectedly ignored tag 0x99")
	}
	if err := Compare(customKey, customFake, WithDifferingTags(insGenerate, 0x99)); err != nil {
		t.Errorf("Compare with WithDifferingTags(insGenerate, 0x99): %v", err)
	}
}

func TestValidateIdlePIN(t *testing.T) {
	nonFIPS := []*Key{{Serial: testKey, Version: smartcard.Version{Major: 5, Minor: 7, Patch: 1}}}
	fips54 := []*Key{{Serial: testKey, Version: smartcard.Version{Major: 5, Minor: 4, Patch: 3}, FIPS: true}}
	fips57 := []*Key{
		{Serial: testKey, Version: smartcard.Version{Major: 5, Minor: 7, Patch: 1}},
		{Serial: testKey + 1, Version: smartcard.Version{Major: 5, Minor: 7, Patch: 4}, FIPS: true},
	}

	for _, tt := range []struct {
		name    string
		idlePIN string
		keys    []*Key
		wantErr bool
	}{
		{"default empty", "", fips57, false},
		{"default PIN", PIN, fips57, false},
		{"too short", "12345", nonFIPS, true},
		{"too long", "123456789", nonFIPS, true},
		{"6-char non-FIPS", "654321", nonFIPS, false},
		{"6-char FIPS 5.4", "654321", fips54, false},
		{"6-char FIPS 5.7", "654321", fips57, true},
		{"default PUK FIPS 5.7", "12345678", fips57, true},
		{"repeated bytes FIPS 5.7", "aaaaaaaa", fips57, true},
		{"valid 8-char FIPS 5.7", "87654321", fips57, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validateIdlePIN(tt.idlePIN, tt.keys)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateIdlePIN(%q) = %v, wantErr %v", tt.idlePIN, err, tt.wantErr)
			}
		})
	}
}
