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

// TestNotModeled verifies that unmodeled commands fail with ErrNotModeled
// rather than returning a fabricated response.
func TestNotModeled(t *testing.T) {
	for _, fw := range Firmwares() {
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
			{0x00, insReset, 0x00, 0x00, 0x00},        // RESET while PIN/PUK not blocked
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
		// that declare the capability, and fail closed elsewhere.
		for _, tc := range []struct {
			name    string
			cmd     []byte
			feature feature
			sw      []byte
		}{
			{"GET RESPONSE with nothing pending", []byte{0x00, insGetResponse, 0x00, 0x00, 0x00}, fw.framing, []byte{0x6a, 0x80}},
			{"SELECT with P1 00", []byte{0x00, insSelect, 0x00, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}, fw.framing, []byte{0x6d, 0x00}},
			{"GET DATA with P1 00", []byte{0x00, insGetData, 0x00, 0x00, 0x03, 0x5c, 0x01, 0x7e}, fw.framing, []byte{0x6a, 0x82}},
			{"DELETE KEY without the management key", []byte{0x00, insMoveDelete, 0xff, 0x9a, 0x00}, fw.moveDelete, []byte{0x69, 0x82}},
			{"IMPORT KEY without the management key", []byte{0x00, insImportKey, algECCP256, 0x9a, 0x00}, fw.importKey, []byte{0x69, 0x82}},
		} {
			resp, err := conn.Transmit(tc.cmd)
			if tc.feature != featureSupported {
				if !errors.Is(err, ErrNotModeled) {
					t.Errorf("firmware %v: %s: got % x, %v, want ErrNotModeled", fw, tc.name, resp, err)
				}
			} else if err != nil || !bytes.Equal(resp, tc.sw) {
				t.Errorf("firmware %v: %s: got % x, %v, want SW % x", fw, tc.name, resp, err, tc.sw)
			}
		}
	}
}

// TestCrash verifies the modeled YubiKey 4 crash bug (see ErrCrashed).
// Hardware tests intentionally avoid triggering this on physical keys.
func TestCrash(t *testing.T) {
	for _, fw := range Firmwares() {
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

	for _, fw := range Firmwares() {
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
