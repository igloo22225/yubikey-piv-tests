// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// testFirmwares returns every firmware profile in Firmwares and
// Firmware542FIPS, which Firmwares omits (see Firmwares).
func testFirmwares() []*Firmware {
	return append(Firmwares(), Firmware542FIPS)
}

// TestNotModeled verifies that unmodeled commands fail with ErrNotModeled
// rather than returning a fabricated response.
func TestNotModeled(t *testing.T) {
	for _, fw := range testFirmwares() {
		card := New(fw, 1)
		backend := NewBackend(card)
		readers, _ := backend.Readers()
		conn, err := backend.Connect(readers[0], smartcard.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Transmit([]byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range [][]byte{
			{0x00, 0xee, 0x00, 0x00, 0x00},            // unmodeled instruction
			{0x00, insVerify, 0x00, 0x96, 0x02, 3, 0}, // biometric VERIFY
			{0x80, insGetVersion, 0x00, 0x00, 0x00},   // unsupported CLA
			{0x00, insSelect, 0x04, 0x00, 0x02, 1, 2}, // unmodeled AID
			{0x00, 0x70, 0x00, 0x00, 0x01},            // MANAGE CHANNEL
		} {
			if resp, err := conn.Transmit(cmd); !errors.Is(err, ErrNotModeled) {
				t.Errorf("firmware %v: % x: got % x, %v, want ErrNotModeled", fw, cmd, resp, err)
			}
		}

		// Commands answer with their measured status word only on profiles
		// that declare the capability (or, for some, its absence), and fail
		// closed elsewhere.
		for _, tc := range []struct {
			name    string
			cmd     []byte
			feature feature
			// sw is the status word where the feature is supported, and
			// unsupported the one where it is unsupported, if modeled.
			sw, unsupported []byte
		}{
			{"GET RESPONSE with nothing pending", []byte{0x00, insGetResponse, 0x00, 0x00, 0x00}, fw.framing, []byte{0x6a, 0x80}, nil},
			{"SELECT with P1 00", []byte{0x00, insSelect, 0x00, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}, fw.framing, []byte{0x6d, 0x00}, nil},
			{"GET DATA with P1 00", []byte{0x00, insGetData, 0x00, 0x00, 0x03, 0x5c, 0x01, 0x7e}, fw.framing, []byte{0x6a, 0x82}, nil},
			{"DELETE KEY without the management key", []byte{0x00, insMoveDelete, 0xff, 0x9a, 0x00}, fw.moveDelete, []byte{0x69, 0x82}, []byte{0x6d, 0x00}},
			{"IMPORT KEY without the management key", []byte{0x00, insImportKey, algECCP256, 0x9a, 0x00}, fw.importKey, []byte{0x69, 0x82}, []byte{0x6d, 0x00}},
			{"RESET while the PIN and PUK are not blocked", []byte{0x00, insReset, 0x00, 0x00, 0x00}, fw.resetPreconditions, []byte{0x69, 0x85}, nil},
		} {
			var want []byte
			switch tc.feature {
			case featureSupported:
				want = tc.sw
			case featureUnsupported:
				want = tc.unsupported
			}
			resp, err := conn.Transmit(tc.cmd)
			if want == nil {
				if !errors.Is(err, ErrNotModeled) {
					t.Errorf("firmware %v: %s: got % x, %v, want ErrNotModeled", fw, tc.name, resp, err)
				}
			} else if err != nil || !bytes.Equal(resp, want) {
				t.Errorf("firmware %v: %s: got % x, %v, want SW % x", fw, tc.name, resp, err, want)
			}
		}
	}
}

// connectCard returns a new card running fw and an exclusive connection to it.
func connectCard(t *testing.T, fw *Firmware) (*Card, smartcard.Conn) {
	t.Helper()
	card := New(fw, 1)
	backend := NewBackend(card)
	readers, _ := backend.Readers()
	conn, err := backend.Connect(readers[0], smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	return card, conn
}

func selectAID(aid []byte) []byte {
	return append([]byte{0x00, insSelect, 0x04, 0x00, byte(len(aid))}, aid...)
}

// TestResetPreconditions verifies that RESET while the PIN or the PUK is not
// blocked returns SW 6985 on profiles that declare resetPreconditions, fails
// closed elsewhere, and resets once both are blocked. RESET with parameters
// or data fails closed on every profile, whether or not both are blocked.
func TestResetPreconditions(t *testing.T) {
	unmodeled := *Firmware574
	unmodeled.resetPreconditions = featureUnmodeled
	reset := []byte{0x00, insReset, 0x00, 0x00}
	for _, fw := range []*Firmware{Firmware574, &unmodeled} {
		card, conn := connectCard(t, fw)
		transmitAll(t, conn, selectAID(aidPIV))
		withParameters := func(pinTries, pukTries int) {
			t.Helper()
			for _, cmd := range [][]byte{
				{0x00, insReset, 0x01, 0x00},
				{0x00, insReset, 0x00, 0x01},
				{0x00, insReset, 0x00, 0x00, 0x01, 0x00},
			} {
				card.pinTries, card.pukTries = pinTries, pukTries
				if resp, err := conn.Transmit(cmd); !errors.Is(err, ErrNotModeled) {
					t.Errorf("firmware %v: % x with %d PIN and %d PUK tries: got % x, %v, want ErrNotModeled", fw, cmd, pinTries, pukTries, resp, err)
				}
				if card.pinTries != pinTries || card.pukTries != pukTries {
					t.Errorf("firmware %v: % x changed the PIN and PUK tries to %d and %d", fw, cmd, card.pinTries, card.pukTries)
				}
			}
		}
		withParameters(defaultTries, defaultTries)
		withParameters(0, 0)
		for _, blocked := range [][2]bool{{false, false}, {true, false}, {false, true}} {
			card.pinTries, card.pukTries = defaultTries, defaultTries
			if blocked[0] {
				card.pinTries = 0
			}
			if blocked[1] {
				card.pukTries = 0
			}
			resp, err := conn.Transmit(reset)
			if fw.resetPreconditions != featureSupported {
				if !errors.Is(err, ErrNotModeled) {
					t.Errorf("firmware %v: RESET with PIN, PUK blocked %v: got % x, %v, want ErrNotModeled", fw, blocked, resp, err)
				}
			} else if err != nil || !bytes.Equal(resp, []byte{0x69, 0x85}) {
				t.Errorf("firmware %v: RESET with PIN, PUK blocked %v: got % x, %v, want SW 69 85", fw, blocked, resp, err)
			}
		}
		card.pinTries, card.pukTries = 0, 0
		transmitAll(t, conn, reset)
	}
}

// TestShortPUK verifies that CHANGE REFERENCE DATA accepts a 6-character PUK
// on profiles that declare shortPUK and fails closed elsewhere, and that a
// 7-character PUK, which hardware was not measured with, fails closed on
// profiles without longPIN. Profiles with longPIN reject both with SW 6985.
func TestShortPUK(t *testing.T) {
	unmodeled := *Firmware574
	unmodeled.shortPUK = featureUnmodeled
	change := func(puk string) []byte {
		return slices.Concat([]byte{0x00, insChangeReference, 0x00, keyPUK, 0x10}, defaultPUK[:], []byte(puk))
	}
	for _, fw := range []*Firmware{Firmware574, &unmodeled, Firmware574FIPS} {
		_, conn := connectCard(t, fw)
		transmitAll(t, conn, selectAID(aidPIV))
		if fw.longPIN {
			for _, puk := range []string{"7654321\xff", "876543\xff\xff"} {
				if resp, err := conn.Transmit(change(puk)); err != nil || !bytes.Equal(resp, []byte{0x69, 0x85}) {
					t.Errorf("firmware %v: %d-character PUK: got % x, %v, want SW 69 85", fw, strings.IndexByte(puk, 0xff), resp, err)
				}
			}
			continue
		}
		if resp, err := conn.Transmit(change("7654321\xff")); !errors.Is(err, ErrNotModeled) {
			t.Errorf("firmware %v: 7-character PUK: got % x, %v, want ErrNotModeled", fw, resp, err)
		}
		resp, err := conn.Transmit(change("876543\xff\xff"))
		if fw.shortPUK != featureSupported {
			if !errors.Is(err, ErrNotModeled) {
				t.Errorf("firmware %v: 6-character PUK: got % x, %v, want ErrNotModeled", fw, resp, err)
			}
		} else if err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
			t.Errorf("firmware %v: 6-character PUK: got % x, %v, want SW 90 00", fw, resp, err)
		}
	}
}

// TestVerifiedPINBlockedFailsClosed verifies that on firmware where a wrong
// PIN keeps a previous verification (no wrongPINForgets), PIN-dependent
// operations still work while the PIN has retries left, fail closed once
// wrong PINs block it, and need VERIFY of the replacement PIN after RESET
// RETRY COUNTER unblocks it.
func TestVerifiedPINBlockedFailsClosed(t *testing.T) {
	verifyPIN := slices.Concat([]byte{0x00, insVerify, 0x00, keyPIN, 0x08}, defaultPIN[:])
	wrongPIN := []byte{0x00, insVerify, 0x00, keyPIN, 0x08, '6', '5', '4', '3', '2', '1', 0xff, 0xff}
	generate := []byte{0x00, insGenerate, 0x00, 0x9a, 0x0b, 0xac, 0x09,
		0x80, 0x01, algECCP256, 0xaa, 0x01, pinPolicyOnce, 0xab, 0x01, touchPolicyNever}
	printedInfo := []byte{0x5c, 0x03, 0x5f, 0xc1, 0x09}
	putData := slices.Concat([]byte{0x00, insPutData, 0x3f, 0xff, 0x09}, printedInfo, []byte{0x53, 0x02, 0x01, 0x02})
	getData := slices.Concat([]byte{0x00, insGetData, 0x3f, 0xff, 0x05}, printedInfo)
	sign := slices.Concat([]byte{0x00, insAuthenticate, algECCP256, 0x9a, 0x26, 0x7c, 0x24, 0x82, 0x00, 0x81, 0x20}, make([]byte, 32))
	setPINRetries := []byte{0x00, insSetPINRetries, 0x04, 0x05}

	// open returns a connection to a new card with the PIN verified, the
	// management key authenticated, a PINPolicyOnce key in slot 9a, and
	// Printed Information (5FC109) stored.
	open := func() smartcard.Conn {
		t.Helper()
		card, conn := connectCard(t, Firmware524)
		transmitAll(t, conn, selectAID(aidPIV))
		transmitAll(t, conn, verifyPIN)
		card.managementAuth = true
		transmitAll(t, conn, generate)
		transmitAll(t, conn, putData)
		return conn
	}
	verifyWrongPIN := func(conn smartcard.Conn, want []byte) {
		t.Helper()
		if resp, err := conn.Transmit(wrongPIN); err != nil || !bytes.Equal(resp, want) {
			t.Fatalf("VERIFY with a wrong PIN: got % x, %v, want SW % x", resp, err, want)
		}
	}
	// checkVerified checks that PIN-dependent operations succeed, ending with
	// SET PIN RETRIES, which restores the factory PIN.
	checkVerified := func(conn smartcard.Conn, when string) {
		t.Helper()
		if resp := transmitAll(t, conn, sign); len(resp) == 0 || resp[0] != 0x7c {
			t.Errorf("signature %s: got % x, want 7C", when, resp)
		}
		if resp := transmitAll(t, conn, getData); !bytes.Equal(resp, []byte{0x53, 0x02, 0x01, 0x02}) {
			t.Errorf("GET DATA 5FC109 %s: got % x, want 53 02 01 02", when, resp)
		}
		transmitAll(t, conn, setPINRetries)
	}

	conn := open()
	verifyWrongPIN(conn, []byte{0x63, 0xc2})
	checkVerified(conn, "with 2 PIN tries left")

	conn = open()
	for _, want := range [][]byte{{0x63, 0xc2}, {0x63, 0xc1}, {0x69, 0x83}} {
		verifyWrongPIN(conn, want)
	}
	for _, tc := range []struct {
		name string
		cmd  []byte
	}{
		{"SET PIN RETRIES", setPINRetries},
		{"signature with a PINPolicyOnce key", sign},
		{"GET DATA 5FC109", getData},
	} {
		if resp, err := conn.Transmit(tc.cmd); !errors.Is(err, ErrNotModeled) {
			t.Errorf("%s after the verified PIN became blocked: got % x, %v, want ErrNotModeled", tc.name, resp, err)
		}
	}

	// Unblocking replaces the PIN, so the verification the blocked PIN kept
	// must not carry over to the replacement.
	newPIN := []byte{'2', '4', '6', '8', '1', '3', 0xff, 0xff}
	transmitAll(t, conn, slices.Concat([]byte{0x00, insResetRetry, 0x00, keyPIN, 0x10}, defaultPUK[:], newPIN))
	for _, tc := range []struct {
		name string
		cmd  []byte
		// sw is the expected status word, or nil for ErrNotModeled.
		sw []byte
	}{
		{"empty VERIFY", []byte{0x00, insVerify, 0x00, keyPIN, 0x00}, []byte{0x63, 0xc3}},
		{"SET PIN RETRIES", setPINRetries, nil},
		{"GET DATA 5FC109", getData, []byte{0x69, 0x82}},
		{"signature with a PINPolicyOnce key", sign, []byte{0x69, 0x82}},
	} {
		resp, err := conn.Transmit(tc.cmd)
		switch {
		case tc.sw == nil && !errors.Is(err, ErrNotModeled):
			t.Errorf("%s after unblocking the PIN: got % x, %v, want ErrNotModeled", tc.name, resp, err)
		case tc.sw != nil && (err != nil || !bytes.Equal(resp, tc.sw)):
			t.Errorf("%s after unblocking the PIN: got % x, %v, want SW % x", tc.name, resp, err, tc.sw)
		}
	}
	transmitAll(t, conn, slices.Concat([]byte{0x00, insVerify, 0x00, keyPIN, 0x08}, newPIN))
	checkVerified(conn, "after verifying the replacement PIN")
}

// TestReselectFreshPINFailsClosed verifies that on firmware that keeps PIN
// verification across a re-SELECT of PIV (no selectForgets) but requires
// VERIFY immediately before a PINPolicyAlways key (commandsAgePIN), VERIFY
// then SELECT PIV keeps a PINPolicyOnce key usable, while a PINPolicyAlways
// key, which hardware was not measured with after that sequence, fails
// closed.
func TestReselectFreshPINFailsClosed(t *testing.T) {
	card, conn := connectCard(t, Firmware524)
	transmitAll(t, conn, selectAID(aidPIV))
	card.managementAuth = true
	for _, k := range []struct{ slot, pinPolicy byte }{{0x9a, pinPolicyOnce}, {0x9c, pinPolicyAlways}} {
		transmitAll(t, conn, []byte{0x00, insGenerate, 0x00, k.slot, 0x0b, 0xac, 0x09,
			0x80, 0x01, algECCP256, 0xaa, 0x01, k.pinPolicy, 0xab, 0x01, touchPolicyNever})
	}
	verifyPIN := slices.Concat([]byte{0x00, insVerify, 0x00, keyPIN, 0x08}, defaultPIN[:])
	sign := func(slot byte) []byte {
		return slices.Concat([]byte{0x00, insAuthenticate, algECCP256, slot, 0x26, 0x7c, 0x24, 0x82, 0x00, 0x81, 0x20}, make([]byte, 32))
	}

	transmitAll(t, conn, verifyPIN)
	if resp := transmitAll(t, conn, sign(0x9c)); len(resp) == 0 || resp[0] != 0x7c {
		t.Errorf("PINPolicyAlways signature right after VERIFY: got % x, want 7C", resp)
	}
	transmitAll(t, conn, verifyPIN)
	transmitAll(t, conn, selectAID(aidPIV))
	if resp, err := conn.Transmit(sign(0x9c)); !errors.Is(err, ErrNotModeled) {
		t.Errorf("PINPolicyAlways signature after VERIFY and SELECT PIV: got % x, %v, want ErrNotModeled", resp, err)
	}
	transmitAll(t, conn, verifyPIN)
	transmitAll(t, conn, selectAID(aidPIV))
	if resp := transmitAll(t, conn, sign(0x9a)); len(resp) == 0 || resp[0] != 0x7c {
		t.Errorf("PINPolicyOnce signature after VERIFY and SELECT PIV: got % x, want 7C", resp)
	}
}

// TestSelectApplicationFeatures verifies SELECT of the OpenPGP, OATH, and OTP
// applications as declared by the firmware profile.
func TestSelectApplicationFeatures(t *testing.T) {
	noOpenPGP := *Firmware574
	noOpenPGP.openpgp = featureUnsupported
	_, conn := connectCard(t, &noOpenPGP)
	if resp, err := conn.Transmit(selectAID(aidOpenPGP)); err != nil || !bytes.Equal(resp, []byte{0x6a, 0x82}) {
		t.Errorf("unsupported OpenPGP: got % x, %v, want SW 6A 82", resp, err)
	}
	unmodeledOpenPGP := *Firmware574
	unmodeledOpenPGP.openpgp = featureUnmodeled
	_, conn = connectCard(t, &unmodeledOpenPGP)
	if resp, err := conn.Transmit(selectAID(aidOpenPGP)); !errors.Is(err, ErrNotModeled) {
		t.Errorf("unmodeled OpenPGP: got % x, %v, want ErrNotModeled", resp, err)
	}

	oath := *Firmware574
	oath.oath = featureSupported
	_, conn = connectCard(t, &oath)
	// Version (79 03 05 07 04) and an 8-byte device identifier (71 08).
	if resp := transmitAll(t, conn, selectAID(aidOATH)); len(resp) != 15 ||
		!bytes.HasPrefix(resp, []byte{0x79, 0x03, 0x05, 0x07, 0x04, 0x71, 0x08}) {
		t.Errorf("SELECT OATH: got % x, want 79 03 05 07 04 71 08 and 8 bytes", resp)
	}
	if resp, err := conn.Transmit([]byte{0x00, 0xa1, 0x00, 0x00, 0x00}); !errors.Is(err, ErrNotModeled) {
		t.Errorf("OATH LIST: got % x, %v, want ErrNotModeled", resp, err)
	}

	otpTail := *Firmware543FIPS
	otpTail.otpSelectTail = []byte{0x01, 0x01, 0x00}
	for _, tc := range []struct {
		fw   *Firmware
		want []byte
	}{
		{Firmware437, []byte{0x04, 0x03, 0x07, 0x01, 0x05, 0x00, 0x05, 0x0f, 0x00, 0x00}},
		{&otpTail, []byte{0x05, 0x04, 0x03, 0x01, 0x01, 0x00}},
	} {
		_, conn := connectCard(t, tc.fw)
		if resp := transmitAll(t, conn, selectAID(aidOTP)); !bytes.Equal(resp, tc.want) {
			t.Errorf("firmware %v: SELECT OTP: got % x, want % x", tc.fw, resp, tc.want)
		}
	}
}

// TestReadConfigSinglePage verifies the single-page READ CONFIG layout: pages
// 0 to 3 return the same 39-byte page (47 bytes with the NFC tags), and later
// pages fail closed.
func TestReadConfigSinglePage(t *testing.T) {
	head := []byte{
		0x01, 0x02, 0x03, 0x3f, // USB applications supported
		0x03, 0x02, 0x03, 0x3b, // USB applications enabled
		0x02, 0x04, 0x00, 0x00, 0x00, 0x01, // serial number
		0x04, 0x01, 0x84, // form factor
		0x05, 0x03, 0x05, 0x04, 0x03, // firmware version
		0x06, 0x02, 0x00, 0x00, // auto-eject timeout
		0x07, 0x01, 0x0f, // challenge-response timeout
		0x08, 0x01, 0x00, // device flags
	}
	nfc := []byte{
		0x0d, 0x02, 0x02, 0x3f, // NFC applications supported
		0x0e, 0x02, 0x02, 0x02, // NFC applications enabled
	}
	tail := []byte{
		0x0a, 0x01, 0x00, // configuration lock
		0x0f, 0x01, 0x00, // IAP detection
	}
	for _, tc := range []struct {
		rc   readConfigProfile
		size int
		want []byte
	}{
		{readConfigProfile{usbSupported: 0x033f, usbEnabled: 0x033b}, 39, slices.Concat([]byte{38}, head, tail)},
		{readConfigProfile{usbSupported: 0x033f, usbEnabled: 0x033b, nfcSupported: 0x023f, nfcEnabled: 0x0202}, 47, slices.Concat([]byte{46}, head, nfc, tail)},
	} {
		fw := *Firmware543FIPS
		fw.readConfig = &tc.rc
		_, conn := connectCard(t, &fw)
		transmitAll(t, conn, selectAID(aidManagement))
		for page := range byte(4) {
			resp := transmitAll(t, conn, []byte{0x00, insReadConfig, page, 0x00, 0x00})
			if len(resp) != tc.size || !bytes.Equal(resp, tc.want) {
				t.Errorf("NFC %#04x: page %d: got % x (%d bytes), want % x (%d bytes)", tc.rc.nfcSupported, page, resp, len(resp), tc.want, tc.size)
			}
		}
		if resp, err := conn.Transmit([]byte{0x00, insReadConfig, 0x04, 0x00, 0x00}); !errors.Is(err, ErrNotModeled) {
			t.Errorf("NFC %#04x: page 4: got % x, %v, want ErrNotModeled", tc.rc.nfcSupported, resp, err)
		}
	}
}

// TestCrash verifies the modeled crash bug of YubiKey 4 and of YubiKey 5
// before 5.4.3 (see ErrCrashed). Hardware tests intentionally avoid
// triggering this on physical keys.
func TestCrash(t *testing.T) {
	for _, fw := range testFirmwares() {
		card := New(fw, 1)
		backend := NewBackend(card)
		readers, _ := backend.Readers()
		var conn smartcard.Conn
		connect := func() {
			t.Helper()
			var err error
			if conn, err = backend.Connect(readers[0], smartcard.Exclusive); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Transmit([]byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}); err != nil {
				t.Fatal(err)
			}
			card.managementAuth = true
		}
		put := func(id byte, n int) ([]byte, error) {
			data := append([]byte{0x5c, 0x03, 0x5f, 0xc1, id}, encodeTLV(0x53, make([]byte, n))...)
			for len(data) > 0xff {
				resp, err := conn.Transmit(append([]byte{0x10, insPutData, 0x3f, 0xff, 0xff}, data[:0xff]...))
				if err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
					return resp, err
				}
				data = data[0xff:]
			}
			return conn.Transmit(append([]byte{0x00, insPutData, 0x3f, 0xff, byte(len(data))}, data...))
		}
		ok := func(what string, resp []byte, err error) {
			t.Helper()
			if err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
				t.Errorf("firmware %v: %s: got % x, %v", fw, what, resp, err)
			}
		}
		// size returns the length of the object's value, or -1 if not found.
		size := func(id byte) int {
			t.Helper()
			resp, err := conn.Transmit([]byte{0x00, insGetData, 0x3f, 0xff, 0x05, 0x5c, 0x03, 0x5f, 0xc1, id})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(resp, []byte{0x6a, 0x82}) {
				return -1
			}
			var data []byte
			for len(resp) >= 2 && resp[len(resp)-2] == 0x61 {
				data = append(data, resp[:len(resp)-2]...)
				if resp, err = conn.Transmit([]byte{0x00, insGetResponse, 0x00, 0x00, 0x00}); err != nil {
					t.Fatal(err)
				}
			}
			objs, err := parseTLVs(append(data, resp[:len(resp)-2]...))
			if err != nil || len(objs) != 1 {
				t.Fatalf("firmware %v: object %02x: % x, %v", fw, id, resp, err)
			}
			return len(objs[0].value)
		}

		// Operations known not to crash real hardware.
		connect()
		resp, err := put(0x0d, 100)
		ok("a small object", resp, err)
		resp, err = put(0x0e, 2805)
		ok("an object of 2805 bytes", resp, err)
		resp, err = put(0x0d, 200)
		ok("changing an object before one of 2805 bytes", resp, err)
		resp, err = put(0x0f, 2806)
		ok("an object of 2806 bytes", resp, err)
		resp, err = put(0x0f, 3063)
		ok("changing the object written last", resp, err)
		resp, err = put(0x10, 100)
		ok("a small object after the large one", resp, err)
		resp, err = put(0x10, 150)
		ok("changing an object after the large one", resp, err)
		resp, err = put(0x0f, 3000)
		ok("changing the large object", resp, err)
		if len(card.Crashes()) != 0 {
			t.Fatalf("firmware %v: crashed: %v", fw, card.Crashes())
		}

		// Object 0x0f (3000 bytes) was written last, so modifying 0x10 crashes
		// firmwares with the fragileObject bug.
		resp, err = put(0x10, 300)
		if fw.fragileObject == 0 {
			ok("changing an object before a large one", resp, err)
			resp, err = put(0x0d, 0)
			ok("deleting an object before a large one", resp, err)
			if len(card.Crashes()) != 0 {
				t.Errorf("firmware %v: crashed: %v", fw, card.Crashes())
			}
			continue
		}
		if !errors.Is(err, ErrCrashed) {
			t.Fatalf("firmware %v: changing an object before a large one: got % x, %v, want ErrCrashed", fw, resp, err)
		}
		if len(card.Crashes()) != 1 {
			t.Errorf("firmware %v: Crashes() = %v", fw, card.Crashes())
		}
		// The crashed connection must reject all further operations.
		if _, err := conn.Transmit([]byte{0x00, insGetVersion, 0x00, 0x00, 0x00}); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: a command after the crash: %v", fw, err)
		}
		if err := conn.Begin(); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: a transaction after the crash: %v", fw, err)
		}
		if err := conn.Close(smartcard.LeaveCard); err != nil {
			t.Fatal(err)
		}

		// On a new connection, session state is cleared and the target object
		// (0x10) is gone, while all other objects remain intact.
		if conn, err = backend.Connect(readers[0], smartcard.Exclusive); err != nil {
			t.Fatal(err)
		}
		if resp, err := conn.Transmit([]byte{0x00, insVerify, 0x00, 0x80, 0x00}); err != nil || !bytes.Equal(resp, []byte{0x6d, 0x00}) {
			t.Errorf("firmware %v: a PIV command before SELECT: % x, %v", fw, resp, err)
		}
		conn.Close(smartcard.LeaveCard)
		connect()
		card.managementAuth = false
		if resp, err := put(0x11, 1); err != nil || !bytes.Equal(resp, []byte{0x69, 0x82}) {
			t.Errorf("firmware %v: PUT DATA without the management key: % x, %v", fw, resp, err)
		}
		card.managementAuth = true
		for id, want := range map[byte]int{0x0d: 200, 0x0e: 2805, 0x0f: 3000, 0x10: -1} {
			if got := size(id); got != want {
				t.Errorf("firmware %v: object %02x has %d bytes after the crash, want %d", fw, id, got, want)
			}
		}

		// Writing new objects still works, but modifying existing ones returns
		// ErrNotModeled until PIV is reset.
		resp, err = put(0x10, 300)
		ok("writing the lost object again", resp, err)
		resp, err = put(0x12, 0)
		ok("deleting an object that is not there", resp, err)
		for _, id := range []byte{0x0d, 0x0f, 0x10} {
			if resp, err := put(id, 50); !errors.Is(err, ErrNotModeled) {
				t.Errorf("firmware %v: changing object %02x after the crash: got % x, %v, want ErrNotModeled", fw, id, resp, err)
			}
		}

		// A PIV reset clears the post-crash state.
		conn.Close(smartcard.LeaveCard)
		card.resetPIV()
		connect()
		resp, err = put(0x0d, 100)
		ok("an object after the reset", resp, err)
		resp, err = put(0x0d, 200)
		ok("changing it", resp, err)
		resp, err = put(0x0e, 3063)
		ok("a large object", resp, err)
		if _, err = put(0x0d, 0); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: deleting an object before a large one: got %v, want ErrCrashed", fw, err)
		}
		if len(card.Crashes()) != 2 {
			t.Errorf("firmware %v: Crashes() = %v", fw, card.Crashes())
		}
	}
}

// TestNewTest verifies that NewTest fails the test if the card crashes.
func TestNewTest(t *testing.T) {
	rec := &recordTB{}
	card := NewTest(rec, Firmware437, 1)
	for _, f := range rec.cleanups {
		f()
	}
	if len(rec.errors) != 0 {
		t.Errorf("errors with no crash: %v", rec.errors)
	}
	card.crash("a test")
	for _, f := range rec.cleanups {
		f()
	}
	if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "a test") {
		t.Errorf("errors after a crash: %v", rec.errors)
	}
}

type recordTB struct {
	cleanups []func()
	errors   []string
}

func (r *recordTB) Helper()          {}
func (r *recordTB) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *recordTB) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func assertPCSCCode(t *testing.T, err error, want uint32) {
	t.Helper()
	var pe smartcard.PCSCErr
	if !errors.As(err, &pe) {
		t.Fatalf("error %v (%T) does not implement smartcard.PCSCErr", err, err)
	}
	if got := pe.PCSCCode(); got != want {
		t.Errorf("PCSCCode() = %#08x, want %#08x (err: %v)", got, want, err)
	}
}

func transmitAll(t *testing.T, conn smartcard.Conn, cmd []byte) []byte {
	t.Helper()
	resp, err := conn.Transmit(cmd)
	if err != nil {
		t.Fatalf("Transmit(% x): %v", cmd, err)
	}
	var data []byte
	for len(resp) >= 2 && resp[len(resp)-2] == 0x61 {
		data = append(data, resp[:len(resp)-2]...)
		resp, err = conn.Transmit([]byte{0x00, insGetResponse, 0x00, 0x00, 0x00})
		if err != nil {
			t.Fatalf("GET RESPONSE: %v", err)
		}
	}
	if len(resp) < 2 || !bytes.Equal(resp[len(resp)-2:], []byte{0x90, 0x00}) {
		t.Fatalf("Transmit(% x): got % x, want SW 90 00", cmd, resp)
	}
	return append(data, resp[:len(resp)-2]...)
}

// TestUnplug verifies that unplugging hides the reader, invalidates open
// connections, and clears PIN verification upon reinsertion.
func TestUnplug(t *testing.T) {
	selectPIV := []byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	verifyPIN := []byte{0x00, insVerify, 0x00, 0x80, 0x08, '1', '2', '3', '4', '5', '6', 0xff, 0xff}
	checkPIN := []byte{0x00, insVerify, 0x00, 0x80, 0x00}
	getVersion := []byte{0x00, insGetVersion, 0x00, 0x00, 0x00}

	for _, fw := range testFirmwares() {
		card := New(fw, 1)
		backend := NewBackend(card)
		open := func() smartcard.Conn {
			t.Helper()
			readers, err := backend.Readers()
			if err != nil || len(readers) != 1 {
				t.Fatalf("firmware %v: Readers() = %v, %v, want one reader", fw, readers, err)
			}
			conn, err := backend.Connect(readers[0], smartcard.Exclusive)
			if err != nil {
				t.Fatalf("firmware %v: Connect: %v", fw, err)
			}
			transmitAll(t, conn, selectPIV)
			return conn
		}

		conn := open()
		if resp, err := conn.Transmit(verifyPIN); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
			t.Fatalf("firmware %v: VERIFY PIN: got % x, %v", fw, resp, err)
		}
		if resp, err := conn.Transmit(checkPIN); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
			t.Fatalf("firmware %v: PIN not verified after VERIFY: got % x, %v", fw, resp, err)
		}

		card.Unplug()
		if _, err := conn.Transmit(getVersion); err == nil {
			t.Errorf("firmware %v: a connection to an unplugged card works", fw)
		}
		if readers, err := backend.Readers(); err != nil || len(readers) != 0 {
			t.Errorf("firmware %v: Readers() = %v, %v with the card unplugged", fw, readers, err)
		}

		card.Plug()
		if _, err := conn.Transmit(getVersion); err == nil {
			t.Errorf("firmware %v: a connection from before the card was unplugged works", fw)
		}

		// The stale connection must not block new connections after reinsertion.
		conn2 := open()
		if resp, err := conn2.Transmit(checkPIN); err != nil || !bytes.Equal(resp, []byte{0x63, 0xc3}) {
			t.Errorf("firmware %v: PIN status after unplug = % x, %v, want 63 c3", fw, resp, err)
		}
		if err := conn.Close(smartcard.LeaveCard); err != nil {
			t.Errorf("firmware %v: closing stale connection: %v", fw, err)
		}
		transmitAll(t, conn2, getVersion)
		if err := conn2.Close(smartcard.LeaveCard); err != nil {
			t.Errorf("firmware %v: Close: %v", fw, err)
		}
	}
}

// TestAttestationChain verifies the 3-tier X.509 attestation chain
// (root -> 5FFF01 -> slot cert) for both the default ephemeral root CA and a
// custom CA supplied via WithAttestationCA, including the 5.7.4 FIPS 5FFF01
// container and its RSA signature algorithm without NULL parameters.
func TestAttestationChain(t *testing.T) {
	selectPIV := []byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	getAttestCert := []byte{0x00, insGetData, 0x3f, 0xff, 0x05, 0x5c, 0x03, 0x5f, 0xff, 0x01}
	genP256Slot9a := []byte{0x00, insGenerate, 0x00, 0x9a, 0x05, 0xac, 0x03, 0x80, 0x01, algECCP256}
	attestSlot9a := []byte{0x00, insAttest, 0x9a, 0x00, 0x00}

	fetchCerts := func(t *testing.T, card *Card) (deviceCert, slotCert *x509.Certificate) {
		t.Helper()
		backend := NewBackend(card)
		readers, err := backend.Readers()
		if err != nil || len(readers) != 1 {
			t.Fatalf("Readers() = %v, %v", readers, err)
		}
		conn, err := backend.Connect(readers[0], smartcard.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(smartcard.LeaveCard)
		transmitAll(t, conn, selectPIV)
		card.managementAuth = true
		// Change all three credentials to pass Firmware.fipsApprovedGate.
		card.pin = [8]byte{'2', '4', '6', '8', '1', '3', '5', '7'}
		card.puk = [8]byte{'8', '6', '4', '2', '7', '5', '3', '1'}
		card.managementKey = bytes.Repeat([]byte{0x42}, 24)
		transmitAll(t, conn, genP256Slot9a)

		rawObj := transmitAll(t, conn, getAttestCert)
		outer, err := parseTLVs(rawObj)
		if err != nil || len(outer) != 1 || outer[0].tag != 0x53 {
			t.Fatalf("unexpected 5FFF01 outer TLV: % x, %v", rawObj, err)
		}
		inner, err := parseTLVs(outer[0].value)
		if err != nil || len(inner) == 0 || inner[0].tag != 0x70 {
			t.Fatalf("unexpected 5FFF01 inner TLV: % x, %v", outer[0].value, err)
		}
		want := encodeTLV(0x70, inner[0].value)
		if card.fw.attestContainerFull {
			want = append(want, 0x71, 0x01, 0x00, 0xfe, 0x00)
		}
		if !bytes.Equal(outer[0].value, want) {
			t.Fatalf("firmware %v: unexpected 5FFF01 container: % x", card.fw, outer[0].value)
		}
		if deviceCert, err = x509.ParseCertificate(inner[0].value); err != nil {
			t.Fatalf("parse 5FFF01: %v", err)
		}
		slotDER := transmitAll(t, conn, attestSlot9a)
		if slotCert, err = x509.ParseCertificate(slotDER); err != nil {
			t.Fatalf("parse slot attestation cert: %v", err)
		}
		return deviceCert, slotCert
	}

	verifyChain := func(t *testing.T, root, deviceCert, slotCert *x509.Certificate) {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AddCert(root)
		intermediates := x509.NewCertPool()
		intermediates.AddCert(deviceCert)
		chains, err := slotCert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if len(chains) != 1 || len(chains[0]) != 3 {
			t.Fatalf("got %d chains (len[0]=%d), want 1 chain of 3", len(chains), len(chains[0]))
		}
	}

	// sha256WithRSAEncryption without NULL parameters, as on 5.7.4 FIPS.
	sigAlgNoNull := []byte{0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}

	// Default ephemeral root CA on YubiKey 5 (non-FIPS and FIPS).
	for _, fw := range []*Firmware{Firmware571, Firmware543FIPS, Firmware574FIPS} {
		card := New(fw, 123456)
		deviceCert, slotCert := fetchCerts(t, card)
		verifyChain(t, card.AttestationRoot(), deviceCert, slotCert)
		if fw == Firmware574FIPS && (len(deviceCert.Raw) != 775 || bytes.Count(deviceCert.Raw, sigAlgNoNull) != 2) {
			t.Errorf("firmware %v: 5FFF01 is %d bytes with %d RSA signature algorithms without NULL, want 775 bytes and 2",
				fw, len(deviceCert.Raw), bytes.Count(deviceCert.Raw, sigAlgNoNull))
		}

		var sawFW, sawFIPS bool
		for _, ext := range deviceCert.Extensions {
			if ext.Id.Equal(oidFirmwareVersion) && bytes.Equal(ext.Value, fw.reported()) {
				sawFW = true
			}
			if ext.Id.Equal(oidFIPSMode) && bytes.Equal(ext.Value, fw.fipsOID) {
				sawFIPS = true
			}
		}
		if !sawFW {
			t.Errorf("firmware %v: missing firmware version extension on 5FFF01", fw)
		}
		if (len(fw.fipsOID) > 0) != sawFIPS {
			t.Errorf("firmware %v: FIPS extension present = %v, want %v", fw, sawFIPS, len(fw.fipsOID) > 0)
		}
	}

	// Custom root CA supplied via WithAttestationCA (non-RSA signer).
	customKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Custom Test PIV Root CA"},
		NotBefore:             attestationNotBefore,
		NotAfter:              attestationNotAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, customKey.Public(), customKey)
	if err != nil {
		t.Fatal(err)
	}
	customRoot, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	for _, fw := range []*Firmware{Firmware571, Firmware574FIPS} {
		customCard := New(fw, 654321, WithAttestationCA(customRoot, customKey))
		if customCard.AttestationRoot() != customRoot {
			t.Fatalf("firmware %v: AttestationRoot() did not return custom root", fw)
		}
		deviceCert, slotCert := fetchCerts(t, customCard)
		verifyChain(t, customRoot, deviceCert, slotCert)
		if deviceCert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			t.Errorf("firmware %v: 5FFF01 signature algorithm = %v, want ECDSA-SHA256", fw, deviceCert.SignatureAlgorithm)
		}
	}
}

// TestPCSCProfileLinuxPCSCLite verifies Linux pcsc-lite reader naming,
// PC/SC error codes, and fail-closed reset while another connection holds a
// transaction.
func TestPCSCProfileLinuxPCSCLite(t *testing.T) {
	c0 := New(Firmware571, 1, WithPCSCProfile(PCSCProfileLinuxPCSCLite))
	c1 := New(Firmware571, 2, WithPCSCProfile(PCSCProfileLinuxPCSCLite))
	backend := NewBackend(c0, c1)

	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	wantReaders := []string{"Yubico YubiKey FIDO+CCID 00 00", "Yubico YubiKey FIDO+CCID 01 00"}
	if !slices.Equal(readers, wantReaders) {
		t.Fatalf("Readers() = %q, want %q", readers, wantReaders)
	}

	_, err = backend.Connect("nonexistent", smartcard.Exclusive)
	assertPCSCCode(t, err, smartcard.SCardEUnknownReader)

	conn, err := backend.Connect(readers[0], smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	_, err = backend.Connect(readers[0], smartcard.Shared)
	assertPCSCCode(t, err, smartcard.SCardESharingViolation)
	if err := conn.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}

	a, err := backend.Connect(readers[0], smartcard.Shared)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close(smartcard.LeaveCard)
	b, err := backend.Connect(readers[0], smartcard.Shared)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(smartcard.LeaveCard)
	if err := a.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(smartcard.ResetCard); !errors.Is(err, ErrNotModeled) {
		t.Fatalf("Close(ResetCard) while peer holds tx = %v, want ErrNotModeled", err)
	}
}
