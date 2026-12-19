// Copyright 2026 Filippo Valsorda
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Modified from filippo.io/yubikey-agent/internal/piv/client_test.go to use
// raw APDUs via internal/pivtest and smartcard, and to cover Linux pcsc-lite
// profiles alongside macOS PC/SC.

package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// target is a freshly reset YubiKey under test—either a fake card or, with the
// "hardware" build tag, a physical test key.
type target struct {
	backend     smartcard.Backend
	reader      string
	version     smartcard.Version
	serial      uint32
	fips        bool
	pcscProfile fakeyk.PCSCProfile
	// touches returns the number of touch prompts satisfied on the card.
	// Nil for physical test keys, which cannot be touched automatically.
	touches func() int
	// setTouch controls whether touch prompts succeed on fake cards.
	// Nil for physical test keys, which are never touched during tests.
	setTouch func(bool)
	// wait advances the fake card's clock. Nil for physical test keys, where
	// sleep falls back to time.Sleep.
	wait func(time.Duration)
}

func (tg target) sleep(d time.Duration) {
	if tg.wait != nil {
		tg.wait(d)
		return
	}
	time.Sleep(d)
}

// conformanceTests is the test suite run against every fake firmware and
// physical test key.
var conformanceTests = []struct {
	name string
	test func(t *testing.T, tg target)
}{
	{"Identity", testIdentity},
	{"ManagementKey", testManagementKey},
	{"PINPolicy", testPINPolicy},
	{"WrongPIN", testWrongPIN},
	{"Setup", testSetup},
	{"Algorithms", testAlgorithms},
	{"Reset", testReset},
	{"KeepsPIN", testKeepsPIN},
	{"Ping", testPing},
	{"PINAlways", testPINAlways},
	{"Untouched", testUntouched},
	{"Shared", testShared},
	{"Transaction", testTransaction},
	{"CardReset", testCardReset},
	{"OtherApplication", testOtherApplication},
	{"TouchCached", testTouchCached},
	{"Idle", testIdle},
	{"CloseWith", testCloseWith},
	{"OpenShared", testOpenShared},
	{"PINStatus", testPINStatus},
	{"BlockedPIN", testBlockedPIN},
	{"ManagementKeyStored", testManagementKeyStored},
	{"PINRetries", testPINRetries},
	{"DefaultPIN", testDefaultPIN},
	{"Objects", testObjects},
	{"DeleteObject", testDeleteObject},
	{"InvalidCertificate", testInvalidCertificate},
	{"MLDSA", testMLDSA},
	{"UnsupportedAlgorithm", testUnsupportedAlgorithm},
	{"HasKey", testHasKey},
}

// TestConformance runs conformanceTests against every fake firmware profile.
func TestConformance(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		for _, tt := range conformanceTests {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				tt.test(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
			})
		}
	}
}

// TestConformanceFunctionNotSupported runs conformanceTests against a profile
// that returns SW 6A81 instead of 6D00 for GET METADATA.
func TestConformanceFunctionNotSupported(t *testing.T) {
	for _, tt := range conformanceTests {
		t.Run(tt.name, func(t *testing.T) {
			tt.test(t, fakeTarget(t, fakeyk.Firmware437NotSupported, 12345678, fakeyk.PCSCProfileMacOS))
		})
	}
}

// TestConformanceLinuxPCSC runs PC/SC-profile-sensitive tests against the
// Linux pcsc-lite profile on every firmware (macOS is covered by TestConformance).
func TestConformanceLinuxPCSC(t *testing.T) {
	tests := []struct {
		name string
		test func(t *testing.T, tg target)
	}{
		{"Shared", testShared},
		{"CardReset", testCardReset},
		{"Idle", testIdle},
	}
	for _, fw := range fakeyk.Firmwares() {
		for _, tt := range tests {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				tt.test(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileLinuxPCSCLite))
			})
		}
	}
}

func fakeTarget(t *testing.T, fw *fakeyk.Firmware, serial uint32, profile fakeyk.PCSCProfile) target {
	t.Helper()
	card := fakeyk.NewTest(t, fw, serial, fakeyk.WithPCSCProfile(profile))
	backend := fakeyk.NewBackend(card)
	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	return target{
		backend:     backend,
		reader:      readers[0],
		version:     fw.Version(),
		serial:      serial,
		fips:        fw.FIPS(),
		pcscProfile: profile,
		touches:     card.Touches,
		setTouch:    card.SetTouch,
		wait:        card.Advance,
	}
}

func (tg target) openConn(t *testing.T, mode smartcard.ShareMode, begin bool) *pivtest.Conn {
	t.Helper()
	yk, err := pivtest.Open(tg.backend, tg.reader, mode, begin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = yk.Close(smartcard.LeaveCard) })
	return yk
}

// connect opens an exclusive connection with a transaction and selects PIV
// without sending any extra commands.
func (tg target) connect(t *testing.T) *pivtest.Conn {
	t.Helper()
	return tg.openConn(t, smartcard.Exclusive, true)
}

// open connects to the card and reads its serial number, which unlocks
// mutating commands on guarded hardware test keys.
func (tg target) open(t *testing.T) *pivtest.Conn {
	t.Helper()
	yk := tg.openConn(t, smartcard.Exclusive, true)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	return yk
}

// openShared opens a shared connection without holding a transaction.
func (tg target) openShared(t *testing.T) *pivtest.Conn {
	t.Helper()
	return tg.openConn(t, smartcard.Shared, false)
}

// sharedPair opens two shared connections on the same card with the serial
// number read and the default PIN verified on the first.
func (tg target) sharedPair(t *testing.T) (yk1, yk2 *pivtest.Conn) {
	t.Helper()
	yk1 = tg.openShared(t)
	if serial, err := yk1.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	yk2 = tg.openShared(t)
	if err := yk1.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	return yk1, yk2
}

// prerelease reports whether the PIV applet reports the pre-release sentinel
// version (0.0.1).
func (tg target) prerelease(t *testing.T) bool {
	t.Helper()
	conn, err := tg.backend.Connect(tg.reader, smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(smartcard.LeaveCard)
	if err := conn.Begin(); err != nil {
		t.Fatal(err)
	}
	defer conn.End()
	var resp []byte
	for _, cmd := range [][]byte{
		{0x00, pivtest.InsSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}, // SELECT PIV
		{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x00},                           // GET VERSION
	} {
		if resp, err = conn.Transmit(cmd); err != nil {
			t.Fatal(err)
		}
	}
	return bytes.Equal(resp, []byte{0x00, 0x00, 0x01, 0x90, 0x00})
}

func (tg target) atLeast(major, minor int) bool {
	return tg.version.Major > major || tg.version.Major == major && tg.version.Minor >= minor
}

func (tg target) fips57() bool         { return tg.fips && tg.atLeast(5, 7) }
func (tg target) commandsAgePIN() bool { return !tg.atLeast(5, 7) }
func (tg target) pinPolicyNever() bool { return !tg.fips57() }

const testPIN = "testtest"

var testKey = bytes.Repeat([]byte{0x42}, 24)

// setCredentials replaces the factory PIN, PUK, and management key with
// testPIN and testKey so firmware 5.7 FIPS exits its factory-credential gate.
func setCredentials(t *testing.T, yk *pivtest.Conn) {
	t.Helper()
	if err := yk.ChangePIN(pivtest.DefaultPIN, testPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.ChangePUK(pivtest.DefaultPUK, testPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, testKey); err != nil {
		t.Fatal(err)
	}
}

func selectOpenPGP(yk *pivtest.Conn) error {
	_, sw, err := yk.SelectApplet(pivtest.AIDOpenPGP)
	if err == nil && sw != pivtest.SWOK {
		return pivtest.SWError(sw)
	}
	return err
}

func verified(t *testing.T, yk *pivtest.Conn) bool {
	t.Helper()
	ok, retries, err := yk.PINStatus()
	if err != nil {
		t.Fatalf("PINStatus() = %v, %d, %v", ok, retries, err)
	}
	if !ok && retries != 3 {
		t.Fatalf("PINStatus() = %v, %d, want verified or 3 retries", ok, retries)
	}
	return ok
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func selfSignedCert(t *testing.T, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	_, parent, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "SSH key"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().AddDate(42, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, parent)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// makeSigner generates a P-256 key in slot and returns a helper that signs a
// fixed digest and verifies the resulting ASN.1 ECDSA signature.
func makeSigner(t *testing.T, yk *pivtest.Conn, slot, pinPolicy, touchPolicy byte) func() error {
	t.Helper()
	pub, err := yk.GenerateKey(testKey, slot, pivtest.AlgECCP256, pinPolicy, touchPolicy)
	if err != nil {
		t.Fatal(err)
	}
	return func() error {
		digest := sha256.Sum256([]byte("hello"))
		_, err := yk.Sign(slot, pivtest.AlgECCP256, pub, digest[:], "")
		return err
	}
}

func testIdentity(t *testing.T, tg target) {
	yk := tg.connect(t)
	for range 2 {
		if serial, err := yk.Serial(); err != nil || serial != tg.serial {
			t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
		}
		if v, err := yk.Version(); err != nil || v != tg.version {
			t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
		}
	}
	if verified(t, yk) {
		t.Error("the PIN is verified out of the box")
	}
}

func testManagementKey(t *testing.T, tg target) {
	aes := tg.atLeast(5, 4)
	yk := tg.open(t)

	key24 := randomBytes(24)
	if err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, key24); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, key24); err == nil {
		t.Error("the default management key still works")
	}
	if tg.fips57() {
		if _, err := yk.GenerateKey(key24, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
			t.Errorf("GenerateKey with default PIN and PUK: %v, want SW 6985", err)
		}
		if err := yk.ChangePIN(pivtest.DefaultPIN, testPIN); err != nil {
			t.Fatal(err)
		}
		if err := yk.ChangePUK(pivtest.DefaultPUK, testPIN); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := yk.GenerateKey(key24, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
		t.Errorf("GenerateKey with new 24-byte management key: %v", err)
	}
	if err := yk.SetMgmtKey(key24, pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}

	key16, key32 := randomBytes(16), randomBytes(32)
	err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, key16)
	if !aes {
		if err == nil {
			t.Error("a YubiKey without AES management keys accepted a 16-byte key")
		}
		if _, err := yk.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
			t.Errorf("GenerateKey with default management key after refusal: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMgmtKey(key16, key32); err != nil {
		t.Fatal(err)
	}
	if _, err := yk.GenerateKey(key32, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
		t.Errorf("GenerateKey with 32-byte management key: %v", err)
	}
	if err := yk.SetMgmtKey(key32, pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}
}

func testPINPolicy(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	for _, tt := range []struct {
		slot   byte
		policy byte
	}{
		{pivtest.SlotCardAuthentication, pivtest.PINPolicyNever},
		{pivtest.SlotAuthentication, pivtest.PINPolicyOnce},
		{pivtest.SlotSignature, pivtest.PINPolicyAlways},
	} {
		if tt.policy == pivtest.PINPolicyNever && !tg.pinPolicyNever() {
			if _, err := yk.GenerateKey(testKey, tt.slot, pivtest.AlgECCP256, tt.policy, pivtest.TouchPolicyNever); !errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
				t.Errorf("slot %x: GenerateKey with PINPolicyNever: %v, want SW 6A80", tt.slot, err)
			}
			continue
		}
		sign := makeSigner(t, yk, tt.slot, tt.policy, pivtest.TouchPolicyNever)
		if got, err := yk.PINPolicy(tt.slot); err != nil || got != tt.policy {
			t.Errorf("slot %x: PINPolicy() = %#x, %v, want %#x", tt.slot, got, err, tt.policy)
		}
		if tt.policy != pivtest.PINPolicyNever {
			if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
				t.Errorf("slot %x: signature without PIN: %v, want SW 6982", tt.slot, err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
		}
		if err := sign(); err != nil {
			t.Fatalf("slot %x: %v", tt.slot, err)
		}
		if tt.policy == pivtest.PINPolicyAlways {
			if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
				t.Errorf("slot %x: second signature after one PIN: %v, want SW 6982", tt.slot, err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
		}
		if err := sign(); err != nil {
			t.Fatalf("slot %x: second signature: %v", tt.slot, err)
		}
	}
	if _, err := yk.Certificate(pivtest.SlotAuthentication); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("Certificate() of empty slot: %v, want ErrNotFound", err)
	}
}

func testWrongPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	var ae pivtest.AuthError
	if err := yk.VerifyPIN("654321"); !errors.As(err, &ae) || ae.Retries != 2 {
		t.Errorf("VerifyPIN with wrong PIN: %v, want 2 retries left", err)
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("the PIN is not verified after VerifyPIN")
	}
}

func testSetup(t *testing.T, tg target) {
	touch := pivtest.TouchPolicyNever
	if tg.touches != nil {
		touch = pivtest.TouchPolicyAlways
	}
	yk := tg.open(t)

	key := randomBytes(24)
	if err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, key); err != nil {
		t.Fatal(err)
	}
	if err := yk.WriteStoredMgmtKey(key, key); err != nil {
		t.Fatal(err)
	}
	if err := yk.ChangePIN(pivtest.DefaultPIN, testPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.ChangePUK(pivtest.DefaultPUK, testPIN); err != nil {
		t.Fatal(err)
	}
	if _, err := yk.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("GenerateKey with old management key: %v, want SW 6982", err)
	}
	pub, err := yk.GenerateKey(key, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, touch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := yk.Certificate(pivtest.SlotAuthentication); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("Certificate() of empty slot: %v, want ErrNotFound", err)
	}
	cert := selfSignedCert(t, pub)
	if err := yk.SetCertificate(key, pivtest.SlotAuthentication, cert); err != nil {
		t.Fatal(err)
	}

	// Reconnect and verify all persisted state.
	yk.Close(smartcard.LeaveCard)
	yk = tg.open(t)

	got, err := yk.Certificate(pivtest.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Raw, cert.Raw) {
		t.Error("Certificate() returned a different certificate")
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	stored, err := yk.ReadStoredMgmtKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, key) {
		t.Error("ReadStoredMgmtKey() did not return the stored management key")
	}

	// VerifyPIN above satisfies PINPolicyOnce for both signatures below.
	digest := sha256.Sum256([]byte("hello"))
	for i := range 2 {
		if _, err := yk.Sign(pivtest.SlotAuthentication, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
			t.Fatal(err)
		}
		if tg.touches == nil {
			continue
		}
		if got := tg.touches(); got != i+1 {
			t.Errorf("after %d signatures, touched %d times", i+1, got)
		}
	}
}

func testAlgorithms(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)

	pub, err := yk.GenerateKey(testKey, pivtest.SlotSignature, pivtest.AlgECCP384, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("hello"))
	if _, err := yk.Sign(pivtest.SlotSignature, pivtest.AlgECCP384, pub, digest[:], ""); err != nil {
		t.Fatal(err)
	}

	// Ed25519 was added in firmware 5.7.
	const slot byte = 0x82
	pub, err = yk.GenerateKey(testKey, slot, pivtest.AlgEd25519, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if !tg.atLeast(5, 7) {
		if err == nil || errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("GenerateKey(Ed25519): %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	if _, err := yk.Sign(slot, pivtest.AlgEd25519, pub, []byte("hello"), ""); err != nil {
		t.Fatal(err)
	}
}

func testReset(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	pub, err := yk.GenerateKey(testKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(testKey, pivtest.SlotAuthentication, selfSignedCert(t, pub)); err != nil {
		t.Fatal(err)
	}

	if err := yk.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Errorf("default PIN after reset: %v", err)
	}
	if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		t.Errorf("default management key after reset: %v", err)
	}
	if _, err := yk.Certificate(pivtest.SlotAuthentication); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("Certificate() after reset: %v, want ErrNotFound", err)
	}
}

func testKeepsPIN(t *testing.T, tg target) {
	keeps := tg.atLeast(5, 0)
	prerelease := tg.prerelease(t)
	yk := tg.open(t)
	setCredentials(t, yk)
	verify := func(yk *pivtest.Conn) {
		t.Helper()
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		if !verified(t, yk) {
			t.Fatal("the PIN is not verified after VerifyPIN")
		}
	}

	verify(yk)
	if _, err := yk.GenerateKey(testKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("after GenerateKey, the PIN is not verified")
	}
	if _, err := yk.PINPolicy(pivtest.SlotAuthentication); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("after PINPolicy, the PIN is not verified")
	}

	// Serial preserves PIN state on firmware >= 5.0 (4.x switches to OTP).
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if got := verified(t, yk); got != keeps {
		t.Errorf("after Serial, PIN verified = %v, want %v", got, keeps)
	}

	// Re-opening a connection preserves PIN state on firmware >= 5.0.
	verify(yk)
	if err := yk.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}
	yk = tg.connect(t)
	if got := verified(t, yk); got != keeps {
		t.Errorf("after reopen, PIN verified = %v, want %v", got, keeps)
	}
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if got := verified(t, yk); got != keeps {
		t.Errorf("after reopen and Serial, PIN verified = %v, want %v", got, keeps)
	}

	// Version only drops PIN state on the first call for pre-release firmware.
	verify(yk)
	if v, err := yk.Version(); err != nil || v != tg.version {
		t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
	}
	if got := verified(t, yk); got == prerelease {
		t.Errorf("after Version, PIN verified = %v, want %v", got, !prerelease)
	}
	verify(yk)
	if v, err := yk.Version(); err != nil || v != tg.version {
		t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
	}
	if !verified(t, yk) {
		t.Error("after second Version, the PIN is not verified")
	}
}

func testPing(t *testing.T, tg target) {
	yk := tg.open(t)
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.Ping(); err != nil {
		t.Errorf("Ping(): %v", err)
	}
	if !verified(t, yk) {
		t.Error("after Ping, the PIN is not verified")
	}
	if err := yk.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}
	if err := yk.Ping(); err == nil {
		t.Error("Ping() worked on a closed connection")
	}
}

func testPINAlways(t *testing.T, tg target) {
	lenient := !tg.commandsAgePIN()
	yk := tg.open(t)
	setCredentials(t, yk)
	always := makeSigner(t, yk, pivtest.SlotSignature, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever)
	once := makeSigner(t, yk, pivtest.SlotKeyManagement, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	verify := func() {
		t.Helper()
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
	}

	if err := yk.PutObject(testKey, pivtest.ObjIrisImages, []byte("only with the PIN")); err != nil {
		t.Fatal(err)
	}

	verify()
	if err := always(); err != nil {
		t.Errorf("signature right after PIN: %v", err)
	}
	if _, err := yk.GetObject(pivtest.ObjIrisImages); err != nil {
		t.Errorf("reading PIN-protected object after PINPolicyAlways signature: %v", err)
	}
	if err := always(); err == nil {
		t.Error("second PINPolicyAlways signature worked without re-verifying PIN")
	}
	if !verified(t, yk) {
		t.Error("after PINPolicyAlways signature, the PIN is not verified")
	}
	if err := once(); err != nil {
		t.Errorf("PINPolicyOnce signature after PINPolicyAlways: %v", err)
	}

	check := func(name string, between func() error, works bool) {
		t.Helper()
		verify()
		if err := between(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := always(); (err == nil) != works {
			t.Errorf("signature with %s between PIN and sign: %v, want success=%v", name, err, works)
		}
	}
	check("ping", yk.Ping, lenient)
	check("read", func() error {
		if _, err := yk.Certificate(pivtest.SlotAuthentication); !errors.Is(err, pivtest.ErrNotFound) {
			return fmt.Errorf("Certificate() of empty slot: %v", err)
		}
		return nil
	}, lenient)
	if tg.pinPolicyNever() {
		never := makeSigner(t, yk, pivtest.SlotCardAuthentication, pivtest.PINPolicyNever, pivtest.TouchPolicyNever)
		check("PINPolicyNever signature", never, lenient)
	}
	check("PINPolicyOnce signature", once, false)
}

func testUntouched(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	touched := makeSigner(t, yk, pivtest.SlotAuthentication, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways)
	plain := makeSigner(t, yk, pivtest.SlotKeyManagement, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)

	// On fake cards, verify touch is requested before the PIN check.
	if tg.touches != nil {
		if err := touched(); err == nil {
			t.Error("signature without PIN worked")
		}
		if got := tg.touches(); got != 1 {
			t.Errorf("signature without PIN took %d touches, want 1", got)
		}
	}

	if tg.setTouch != nil {
		tg.setTouch(false)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	if err := touched(); err == nil {
		t.Error("signature worked without a touch")
	}
	if !verified(t, yk) {
		t.Error("after untouched timeout, the PIN is not verified")
	}
	if err := plain(); err != nil {
		t.Errorf("signature with TouchPolicyNever: %v", err)
	}
}

func testShared(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	if c, err := tg.backend.Connect(tg.reader, smartcard.Exclusive); err == nil {
		c.Close(smartcard.LeaveCard)
		t.Error("an exclusive connection opened next to shared ones")
	}
	if !verified(t, yk2) {
		t.Error("PIN verified on one connection is not verified on another")
	}
	if err := yk2.Ping(); err != nil {
		t.Errorf("Ping() on second connection: %v", err)
	}
	if !verified(t, yk1) {
		t.Error("after command on another connection, PIN is not verified")
	}
	yk1.Close(smartcard.LeaveCard)
	yk2.Close(smartcard.LeaveCard)

	tg.connect(t)
	for _, mode := range []smartcard.ShareMode{smartcard.Shared, smartcard.Exclusive} {
		if c, err := tg.backend.Connect(tg.reader, mode); err == nil {
			c.Close(smartcard.LeaveCard)
			t.Errorf("connection (mode %d) opened next to exclusive one", mode)
		}
	}
}

func testTransaction(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)

	waits := func(what string, f func() error) {
		t.Helper()
		if err := yk1.Begin(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			t.Errorf("%s went through during another connection's transaction: %v", what, err)
		case <-time.After(200 * time.Millisecond):
		}
		if err := yk1.Ping(); err != nil {
			t.Errorf("Ping() inside transaction: %v", err)
		}
		if err := yk1.End(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s after transaction: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s still blocked after transaction ended", what)
		}
	}
	waits("a command", yk2.Ping)
	waits("a transaction", yk2.Begin)
	if err := yk2.End(); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk1) {
		t.Error("after transactions, the PIN is not verified")
	}
}

func testCardReset(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	if err := yk2.Close(smartcard.ResetCard); err != nil {
		t.Fatal(err)
	}
	if err := yk1.Ping(); err == nil {
		t.Error("a connection still works after another reset the card")
	}
	yk1.Close(smartcard.LeaveCard)
	yk := tg.connect(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after a reset")
	}
	yk.Close(smartcard.LeaveCard)

	for _, d := range []smartcard.Disposition{smartcard.ResetCard, smartcard.UnpowerCard} {
		yk := tg.openShared(t)
		if serial, err := yk.Serial(); err != nil || serial != tg.serial {
			t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
		}
		if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if err := yk.Close(d); err != nil {
			t.Fatal(err)
		}
		yk = tg.connect(t)
		if verified(t, yk) {
			t.Errorf("the PIN is verified after closing with disposition %d", d)
		}
		yk.Close(smartcard.LeaveCard)
	}

	// Closing a connection with ResetCard while it still holds a transaction:
	// - macOS PC/SC ignores ResetCard and keeps volatile state intact (on
	//   firmware < 5.0, the next connection's SELECT PIV clears PIN anyway).
	// - ASSUMPTION (unverified on hardware): Linux pcsc-lite honors ResetCard
	//   even while a transaction is active, clearing volatile state on all firmware.
	//   Basis: pcsc-lite SCardDisconnect applies disposition unconditionally on disconnect.
	//   Verify with: go test -tags hardware -run TestHardwareConformance/.*/CardReset ./conformance on Linux.
	yk = tg.openShared(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	c := yk.Raw()
	if err := c.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(smartcard.ResetCard); err != nil {
		t.Fatal(err)
	}
	want := tg.pcscProfile == fakeyk.PCSCProfileMacOS && tg.atLeast(5, 0)
	if got := verified(t, tg.connect(t)); got != want {
		t.Errorf("after reset while holding a transaction, PIN verified = %v, want %v", got, want)
	}
}

func testOtherApplication(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	if err := selectOpenPGP(yk2); err != nil {
		t.Fatalf("selecting OpenPGP applet: %v", err)
	}
	if err := yk1.Ping(); err == nil {
		t.Error("Ping() worked with another application selected")
	}
	yk1.Close(smartcard.LeaveCard)
	yk2.Close(smartcard.LeaveCard)
	yk := tg.connect(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after another application was selected")
	}
}

func testTouchCached(t *testing.T, tg target) {
	if tg.touches == nil {
		t.Skip("nobody touches a physical test key")
	}
	yk := tg.open(t)
	setCredentials(t, yk)
	cached := makeSigner(t, yk, pivtest.SlotAuthentication, pivtest.PINPolicyOnce, pivtest.TouchPolicyCached)
	always := makeSigner(t, yk, pivtest.SlotKeyManagement, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	touches := 0
	sign := func(what string, f func() error, touch bool) {
		t.Helper()
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if touch {
			touches++
		}
		if got := tg.touches(); got != touches {
			t.Errorf("%s: touched %d times so far, want %d", what, got, touches)
		}
	}
	sign("first signature", cached, true)
	sign("signature right after touch", cached, false)
	sign("another signature right after touch", cached, false)
	tg.sleep(40 * time.Second)
	if !verified(t, yk) {
		t.Error("after touch cache expired, the PIN is not verified")
	}
	sign("TouchPolicyAlways signature", always, true)
	sign("cached signature after TouchPolicyAlways touch", cached, true)
	tg.sleep(40 * time.Second)
	sign("cached signature after expiry", cached, true)
}

func testIdle(t *testing.T, tg target) {
	yk1, yk2 := tg.sharedPair(t)
	yk1.Close(smartcard.LeaveCard)
	tg.sleep(10 * time.Second)
	if !verified(t, yk2) {
		t.Error("the PIN is not verified 10s later with a connection open")
	}
	yk2.Close(smartcard.LeaveCard)
	tg.sleep(10 * time.Second)

	// Both macOS PC/SC and Linux pcsc-lite (PCSCLITE_POWER_OFF_GRACE_PERIOD = 5s)
	// power down idle cards after the last connection closes, clearing volatile state.
	if verified(t, tg.connect(t)) {
		t.Error("the PIN is still verified 10s after the last connection closed")
	}
}

func testCloseWith(t *testing.T, tg target) {
	yk := tg.open(t)
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Fatal("the PIN is not verified after VerifyPIN")
	}
	if err := yk.Close(smartcard.ResetCard); err != nil {
		t.Fatal(err)
	}
	yk = tg.open(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after Close(ResetCard)")
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Errorf("VerifyPIN after Close(ResetCard): %v", err)
	}
}

func testOpenShared(t *testing.T, tg target) {
	yk1, yk2 := tg.openShared(t), tg.openShared(t)
	if c, err := tg.backend.Connect(tg.reader, smartcard.Exclusive); err == nil {
		c.Close(smartcard.LeaveCard)
		t.Error("an exclusive connection opened next to shared connections")
	}

	if err := yk1.End(); err == nil {
		t.Error("End() worked without an active transaction")
	}
	if err := yk1.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := yk1.Begin(); err == nil {
		t.Error("Begin() worked twice")
	}
	if serial, err := yk1.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if err := yk1.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}

	status := make(chan bool, 1)
	go func() {
		ok, _, err := yk2.PINStatus()
		if err != nil {
			t.Errorf("PINStatus() on other connection: %v", err)
		}
		status <- ok
	}()
	select {
	case <-status:
		t.Error("other connection did not wait for transaction to end")
	case <-time.After(200 * time.Millisecond):
	}
	if err := yk1.End(); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-status:
		if !ok {
			t.Error("PIN verified by one connection is not verified on the other")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("other connection still waiting after transaction ended")
	}

	if err := yk1.Close(smartcard.ResetCard); err != nil {
		t.Errorf("Close(ResetCard) with no transaction: %v", err)
	}
	if err := yk2.Begin(); err == nil {
		t.Error("Begin() worked after another connection reset the card")
	}
	yk2.Close(smartcard.LeaveCard)
	yk3 := tg.openShared(t)
	if ok, retries, err := yk3.PINStatus(); err != nil || ok {
		t.Errorf("after reset, PINStatus() = %v, %d, %v, want not verified", ok, retries, err)
	}
}

func testPINStatus(t *testing.T, tg target) {
	yk := tg.openShared(t)
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	setCredentials(t, yk)
	sign := makeSigner(t, yk, pivtest.SlotAuthentication, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	want := func(what string, wantVerified bool, wantRetries int) {
		t.Helper()
		if ok, retries, err := yk.PINStatus(); err != nil || ok != wantVerified || retries != wantRetries {
			t.Errorf("%s: PINStatus() = %v, %d, %v, want %v, %d", what, ok, retries, err, wantVerified, wantRetries)
		}
	}

	want("at first", false, 3)
	if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("signature without PIN: %v, want SW 6982", err)
	}
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with wrong PIN")
	}
	want("after wrong PIN", false, 2)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	want("after PIN", true, 0)
	if err := sign(); err != nil {
		t.Errorf("signature with PIN: %v", err)
	}
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}

	// Deselect PIV from a second connection.
	yk2 := tg.openShared(t)
	if err := selectOpenPGP(yk2); err != nil {
		t.Fatalf("selecting OpenPGP applet: %v", err)
	}
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if ok, retries, err := yk.PINStatus(); !errors.Is(err, pivtest.ErrNotSelected) {
		t.Errorf("with OpenPGP selected, PINStatus() = %v, %d, %v, want ErrNotSelected", ok, retries, err)
	}
	if err := yk.SelectPIV(); err != nil {
		t.Fatal(err)
	}
	want("after re-selecting PIV", false, 3)
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}
}

func testBlockedPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	for left := 2; left >= 0; left-- {
		var ae pivtest.AuthError
		if err := yk.VerifyPIN("654321"); !errors.As(err, &ae) || ae.Retries != left {
			t.Fatalf("VerifyPIN with wrong PIN: %v, want %d retries left", err, left)
		}
		if ok, retries, err := yk.PINStatus(); err != nil || ok || retries != left {
			t.Errorf("PINStatus() = %v, %d, %v, want %d retries left", ok, retries, err, left)
		}
	}
	var blocked pivtest.AuthError
	if err := yk.VerifyPIN(pivtest.DefaultPIN); !errors.As(err, &blocked) || blocked.Retries != 0 {
		t.Errorf("VerifyPIN with right PIN while blocked: %v, want 0 retries left", err)
	}
	if ok, retries, err := yk.PINStatus(); err != nil || ok || retries != 0 {
		t.Errorf("PINStatus() while blocked = %v, %d, %v", ok, retries, err)
	}

	if err := yk.UnblockPIN(pivtest.DefaultPUK, testPIN); err != nil {
		t.Fatal(err)
	}
	if ok, retries, err := yk.PINStatus(); err != nil || ok || retries != 3 {
		t.Errorf("after UnblockPIN, PINStatus() = %v, %d, %v, want 3 retries left", ok, retries, err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Errorf("VerifyPIN with unblocked PIN: %v", err)
	}
}

func testManagementKeyStored(t *testing.T, tg target) {
	yk := tg.openShared(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if stored, err := yk.HasStoredMgmtKey(); err != nil || stored {
		t.Fatalf("on new YubiKey, HasStoredMgmtKey() = %v, %v", stored, err)
	}
	if err := yk.WriteStoredMgmtKey(make([]byte, 24), nil); err == nil {
		t.Error("WriteStoredMgmtKey worked with wrong management key")
	}
	setCredentials(t, yk)
	if err := yk.WriteStoredMgmtKey(testKey, testKey); err != nil {
		t.Fatal(err)
	}

	// Verify flag and raw 0x5FFF00 object format persist across reconnects.
	yk.Close(smartcard.LeaveCard)
	yk = tg.openShared(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if stored, err := yk.HasStoredMgmtKey(); err != nil || !stored {
		t.Errorf("HasStoredMgmtKey() = %v, %v, want true", stored, err)
	}
	getPivman := []byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x05, 0x5c, 0x03, 0x5f, 0xff, 0x00}
	wantRaw := []byte{0x53, 0x05, 0x80, 0x03, 0x81, 0x01, 0x02, 0x90, 0x00}
	if resp, err := yk.Raw().Transmit(getPivman); err != nil || !bytes.Equal(resp, wantRaw) {
		t.Errorf("raw pivman object = %x, %v, want %x", resp, err, wantRaw)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	storedKey, err := yk.ReadStoredMgmtKey()
	if err != nil || !bytes.Equal(storedKey, testKey) {
		t.Errorf("ReadStoredMgmtKey() = %x, %v, want %x", storedKey, err, testKey)
	}
	// Already-set flag is a no-op and does not authenticate.
	if err := yk.WriteStoredMgmtKey(nil, nil); err != nil {
		t.Errorf("WriteStoredMgmtKey when already set: %v", err)
	}
}

func testPINRetries(t *testing.T, tg target) {
	yk := tg.open(t)
	want := func(what string, want int) {
		t.Helper()
		m, err := yk.PINMetadata(pivtest.KeyPIN)
		if !tg.atLeast(5, 3) {
			if !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("%s: PINMetadata(PIN) = %+v, %v, want ErrUnsupported", what, m, err)
			}
			return
		}
		if err != nil || m.Remaining != want {
			t.Errorf("%s: PINMetadata(PIN) = %+v, %v, want remaining=%d", what, m, err, want)
		}
	}
	want("at first", 3)
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with wrong PIN")
	}
	want("after wrong PIN", 2)
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	want("while verified", 3)
	if !verified(t, yk) {
		t.Error("PINMetadata cleared PIN verification")
	}
}

func testDefaultPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	want := func(what string, pinDef, pukDef bool) {
		t.Helper()
		pm, errPIN := yk.PINMetadata(pivtest.KeyPIN)
		km, errPUK := yk.PINMetadata(pivtest.KeyPUK)
		if !tg.atLeast(5, 3) {
			if !errors.Is(errPIN, errors.ErrUnsupported) || !errors.Is(errPUK, errors.ErrUnsupported) {
				t.Errorf("%s: PINMetadata PIN=%v PUK=%v, want ErrUnsupported", what, errPIN, errPUK)
			}
			return
		}
		if errPIN != nil || pm.Default != pinDef {
			t.Errorf("%s: PIN default = %+v, %v, want %v", what, pm, errPIN, pinDef)
		}
		if errPUK != nil || km.Default != pukDef {
			t.Errorf("%s: PUK default = %+v, %v, want %v", what, km, errPUK, pukDef)
		}
	}
	want("at first", true, true)
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with wrong PIN")
	}
	want("after wrong PIN", true, true)
	if err := yk.ChangePIN(pivtest.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	want("after changing PIN", false, true)
	if err := yk.ChangePUK(pivtest.DefaultPUK, "hunter33"); err != nil {
		t.Fatal(err)
	}
	want("after changing PIN and PUK", false, false)
	if tg.fips57() {
		if err := yk.ChangePIN("hunter22", pivtest.DefaultPIN); !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
			t.Errorf("restoring default PIN: %v, want SW 6985", err)
		}
		if err := yk.ChangePUK("hunter33", pivtest.DefaultPUK); !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
			t.Errorf("restoring default PUK: %v, want SW 6985", err)
		}
		want("after refusing default PIN and PUK", false, false)
		return
	}
	if err := yk.ChangePIN("hunter22", pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	want("with default PIN restored", true, false)
	if err := yk.ChangePUK("hunter33", pivtest.DefaultPUK); err != nil {
		t.Fatal(err)
	}
	want("with default PIN and PUK restored", true, true)
}

func testObjects(t *testing.T, tg target) {
	yk := tg.open(t)
	const plain, iris = 0x5fa1ff, pivtest.ObjIrisImages
	for _, id := range []uint32{plain, iris} {
		if got, err := yk.GetObject(id); !errors.Is(err, pivtest.ErrNotFound) && !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
			t.Errorf("on new card, GetObject(%06x) = %x, %v, want ErrNotFound or SW 6982", id, got, err)
		}
	}
	if got, err := yk.GetObject(plain); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("on new card, GetObject(%06x) = %x, %v, want ErrNotFound", plain, got, err)
	}
	if err := yk.PutObject(make([]byte, 24), plain, []byte("hello")); err == nil {
		t.Error("PutObject worked with wrong management key")
	}
	if got, err := yk.GetObject(plain); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("after failed PutObject, GetObject(%06x) = %x, %v, want ErrNotFound", plain, got, err)
	}
	if err := yk.PutObject(pivtest.DefaultMgmtKey, plain, nil); err == nil {
		t.Error("PutObject worked with empty data")
	}

	// Large payload spanning multiple chained APDUs and multi-byte TLV length.
	long := bytes.Repeat([]byte("0123456789abcdef"), 40)
	values := map[uint32][]byte{plain: long, iris: []byte("only with the PIN")}
	for _, id := range []uint32{plain, iris} {
		if err := yk.PutObject(pivtest.DefaultMgmtKey, id, values[id]); err != nil {
			t.Fatalf("PutObject(%06x): %v", id, err)
		}
	}

	// Reconnect so neither management key nor PIN remain authenticated.
	yk.Close(smartcard.LeaveCard)
	yk = tg.open(t)
	if got, err := yk.GetObject(plain); err != nil || !bytes.Equal(got, long) {
		t.Errorf("GetObject(%06x) = %d bytes, %v, want %d bytes", plain, len(got), err, len(long))
	}
	if got, err := yk.GetObject(iris); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("without PIN, GetObject(%06x) = %x, %v, want SW 6982", iris, got, err)
	}
	if err := yk.PutObject(pivtest.DefaultMgmtKey, plain, []byte("short")); err != nil {
		t.Fatal(err)
	}
	if got, err := yk.GetObject(plain); err != nil || string(got) != "short" {
		t.Errorf("after overwrite, GetObject(%06x) = %q, %v", plain, got, err)
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if tg.fips57() {
		if got, err := yk.GetObject(iris); !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
			t.Errorf("with default PIN, GetObject(%06x) = %x, %v, want SW 6985", iris, got, err)
		}
		setCredentials(t, yk)
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := yk.GetObject(iris); err != nil || !bytes.Equal(got, values[iris]) {
		t.Errorf("with PIN, GetObject(%06x) = %q, %v, want %q", iris, got, err, values[iris])
	}
}

func testDeleteObject(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	const plain, iris = 0x5fa1ff, pivtest.ObjIrisImages
	for _, id := range []uint32{plain, iris} {
		if err := yk.PutObject(testKey, id, []byte("hello")); err != nil {
			t.Fatalf("PutObject(%06x): %v", id, err)
		}
	}
	if err := yk.DeleteObject(make([]byte, 24), plain); err == nil {
		t.Error("DeleteObject worked with wrong management key")
	}
	if got, err := yk.GetObject(plain); err != nil || string(got) != "hello" {
		t.Errorf("after failed DeleteObject, GetObject(%06x) = %q, %v", plain, got, err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{plain, iris} {
		if err := yk.DeleteObject(testKey, id); err != nil {
			t.Fatalf("DeleteObject(%06x): %v", id, err)
		}
		if got, err := yk.GetObject(id); !errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("after DeleteObject, GetObject(%06x) = %q, %v, want ErrNotFound", id, got, err)
		}
		if err := yk.PutObject(testKey, id, []byte("again")); err != nil {
			t.Fatalf("PutObject(%06x) after delete: %v", id, err)
		}
		if got, err := yk.GetObject(id); err != nil || string(got) != "again" {
			t.Errorf("after delete+put, GetObject(%06x) = %q, %v", id, got, err)
		}
	}
}

func testInvalidCertificate(t *testing.T, tg target) {
	yk := tg.open(t)
	if _, err := yk.Certificate(0x82); !errors.Is(err, pivtest.ErrNotFound) || errors.Is(err, pivtest.ErrInvalidCert) {
		t.Errorf("Certificate of empty slot: %v, want ErrNotFound", err)
	}
	for i, object := range [][]byte{
		[]byte("not a certificate"),
		{0x70, 0x03, 0x01, 0x02, 0x03, 0x71, 0x01, 0x00, 0xfe, 0x00},
	} {
		slot := byte(0x83 + i)
		if err := yk.PutObject(pivtest.DefaultMgmtKey, pivtest.SlotObjectID(slot), object); err != nil {
			t.Fatal(err)
		}
		if _, err := yk.Certificate(slot); !errors.Is(err, pivtest.ErrInvalidCert) || errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("Certificate with object %x: %v, want ErrInvalidCert", object, err)
		}
	}
}

func testMLDSA(t *testing.T, tg target) {
	if !tg.atLeast(6, 0) {
		t.Skip("no ML-DSA before firmware 6.0")
	}
	yk := tg.open(t)
	for i, tt := range []struct {
		name string
		alg  byte
	}{
		{"ML-DSA-44", pivtest.AlgMLDSA44},
		{"ML-DSA-65", pivtest.AlgMLDSA65},
		{"ML-DSA-87", pivtest.AlgMLDSA87},
	} {
		slot := byte(0x82 + i)
		pub, err := yk.GenerateKey(pivtest.DefaultMgmtKey, slot, tt.alg, pivtest.PINPolicyNever, pivtest.TouchPolicyNever)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		meta, err := yk.KeyMetadata(slot)
		if err != nil {
			t.Fatal(err)
		}
		if meta.Alg != tt.alg || !pivtest.MLDSAPublicKeysEqual(pub, meta.Pub) || meta.PINPolicy != pivtest.PINPolicyNever {
			t.Errorf("%s: KeyMetadata = %+v", tt.name, meta)
		}

		long := bytes.Repeat([]byte("0123456789abcdef"), 60)
		for _, tc := range []struct {
			name    string
			message []byte
			context string
		}{
			{"no context", []byte("hello"), ""},
			{"with context", []byte("hello"), "a context"},
			{"long message", long, "a context"},
		} {
			if _, err := yk.Sign(slot, tt.alg, pub, tc.message, tc.context); err != nil {
				t.Errorf("%s, %s: %v", tt.name, tc.name, err)
			}
		}
	}

	// Verify PINPolicyAlways consumes fresh PIN verification per signature
	// while preserving PIN verification for subsequent object reads.
	if err := yk.PutObject(pivtest.DefaultMgmtKey, pivtest.ObjIrisImages, []byte("only with the PIN")); err != nil {
		t.Fatal(err)
	}
	const slot byte = 0x85
	pub, err := yk.GenerateKey(pivtest.DefaultMgmtKey, slot, pivtest.AlgMLDSA44, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() error {
		_, err := yk.Sign(slot, pivtest.AlgMLDSA44, pub, []byte("hello"), "")
		return err
	}
	if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("ML-DSA PINPolicyAlways without PIN: %v, want SW 6982", err)
	}
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if err := sign(); err != nil {
		t.Errorf("ML-DSA PINPolicyAlways right after PIN: %v", err)
	}
	if _, err := yk.GetObject(pivtest.ObjIrisImages); err != nil {
		t.Errorf("reading PIN-protected object after ML-DSA PINPolicyAlways: %v", err)
	}
	if err := sign(); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("second ML-DSA PINPolicyAlways signature: %v, want SW 6982", err)
	}
}

func testUnsupportedAlgorithm(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	const slot byte = 0x82
	for _, tt := range []struct {
		alg          byte
		major, minor int
	}{
		{pivtest.AlgEd25519, 5, 7},
		{pivtest.AlgMLDSA44, 6, 0},
		{pivtest.AlgMLDSA87, 6, 0},
	} {
		if tg.atLeast(tt.major, tt.minor) {
			continue
		}
		_, err := yk.GenerateKey(testKey, slot, tt.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways)
		if !errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
			t.Errorf("GenerateKey(alg=%#02x): %v, want SW 6A80", tt.alg, err)
		}
		if tg.atLeast(5, 3) {
			if _, err := yk.KeyMetadata(slot); !errors.Is(err, pivtest.ErrNotFound) {
				t.Errorf("after refused GenerateKey(alg=%#02x), KeyMetadata = %v, want ErrNotFound", tt.alg, err)
			}
		}
	}
	if _, err := yk.GenerateKey(testKey, slot, pivtest.AlgECCP384, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways); err != nil {
		t.Errorf("GenerateKey(P-384): %v", err)
	}
}

func hasKey(yk *pivtest.Conn, slot byte) (has, certain bool, err error) {
	_, err = yk.KeyMetadata(slot)
	switch {
	case err == nil:
		return true, true, nil
	case errors.Is(err, pivtest.ErrNotFound):
		return false, true, nil
	case !errors.Is(err, errors.ErrUnsupported):
		return false, false, err
	}
	_, err = yk.Attest(slot)
	switch {
	case err == nil:
		return true, true, nil
	case errors.Is(err, pivtest.ErrNotFound):
		return false, false, nil
	default:
		return false, false, err
	}
}

func testHasKey(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	const slot byte = 0x82
	for _, s := range []byte{slot, pivtest.SlotAuthentication} {
		if has, certain, err := hasKey(yk, s); err != nil || has || certain != tg.atLeast(5, 3) {
			t.Errorf("hasKey(%#02x) on empty slot = %v, %v, %v, want false, %v", s, has, certain, err, tg.atLeast(5, 3))
		}
	}
	if _, err := yk.GenerateKey(testKey, slot, pivtest.AlgECCP384, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways); err != nil {
		t.Fatal(err)
	}
	if has, certain, err := hasKey(yk, slot); err != nil || !has || !certain {
		t.Errorf("hasKey(%#02x) with key = %v, %v, %v, want true, true", slot, has, certain, err)
	}
	if has, _, err := hasKey(yk, pivtest.SlotAuthentication); err != nil || has {
		t.Errorf("hasKey(%#02x) on empty slot = %v, %v, want false", pivtest.SlotAuthentication, has, err)
	}
}
