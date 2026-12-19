// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package fakeyk implements an in-memory fake YubiKey for testing.
//
// A [Card] emulates a YubiKey running a specific [Firmware] profile. It
// implements the PIV applet and the subset of other applets that a PIV client
// interacts with. Each [Firmware] is modeled on real hardware behavior and
// Yubico's documentation/software.
//
// Fidelity against real hardware is verified by running the PIV client tests
// with the "hardware" build tag, which executes each test against both real
// test keys and the matching fake firmware and compares the APDU exchanges.
//
// Any command whose behavior is not modeled returns an error wrapping
// [ErrNotModeled] instead of guessing.
//
// The fake also models a YubiKey 4 firmware bug that crashes the card (see
// [ErrCrashed]). Use [NewTest] to fail the test automatically if a card
// crashes.
package fakeyk

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// ErrNotModeled is returned when the fake does not model the response to a
// command.
var ErrNotModeled = errors.New("fakeyk: not modeled")

func notModeled(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotModeled, fmt.Sprintf(format, args...))
}

// ErrCrashed is returned when a command triggers a modeled firmware crash that
// makes the card unresponsive.
//
// On YubiKey 4 (< 5.0), modifying or deleting a data object crashes the card
// if another object larger than 2805 bytes was written after it. The target
// object is deleted (even on an overwrite) while other objects remain intact.
// YubiKey 5 firmware before 5.4.3 is reported to exhibit the same bug, though
// fakeyk does not include a profile for it.
// The fake reproduces this bug with three simplifications:
//
//   - The current connection fails permanently, while a new connection can
//     reach the card immediately (real hardware takes 0.3–4.4s to recover).
//   - After a crash, modifying or deleting any existing object returns
//     [ErrNotModeled] until PIV is reset, because real hardware's post-crash
//     object layout can trigger unexpected crashes.
//   - Real hardware occasionally hangs on a PIV reset after a crash until
//     replugged; the fake always accepts the reset.
var ErrCrashed = errors.New("fakeyk: the card stopped answering")

// Firmware describes the behavior of a specific YubiKey firmware version,
// modeled on a real device (including its USB interface configuration).
type Firmware struct {
	version [3]byte
	// prerelease reports whether this is pre-release firmware: applets report
	// version 0.0.1 and the real version lives in the management applet's
	// device info.
	prerelease bool
	// fips reports whether this is a FIPS firmware profile.
	fips bool
	// fipsOID is the value of extension 1.3.6.1.4.1.41482.3.10 in the device
	// attestation certificate (5FFF01), or nil for non-FIPS firmware.
	fipsOID []byte

	// formFactor is the form factor byte included in attestation certificates
	// and READ CONFIG (tag 04), or 0 if omitted.
	formFactor byte
	// attestationCA reports whether the attestation certificate includes the
	// BasicConstraints CA:TRUE extension.
	attestationCA bool
	// otp reports whether the OTP applet is enabled and selectable.
	otp bool

	// chunk is the maximum response payload size per APDU before chaining.
	chunk int
	// moreZero reports whether SW2 is 0x00 (instead of 0xff) in a 0x61xx
	// status word when more than 255 response bytes remain.
	moreZero bool
	// framing describes the measured APDU framing and parameter validation:
	// extended (case 2E and 4E) APDUs; truncation of a response to a short Le
	// with SW 61xx; GET RESPONSE ignoring P1 and P2, and answering SW 6A80
	// when nothing is pending; SELECT answering SW 6D00 for P1 and P2 other
	// than 04 00; GET DATA answering SW 6A82 for other P1 and P2, BER
	// long-form and truncated selectors, and 7F61; and GET METADATA ignoring
	// P1 and answering SW 6A88 for references 00, 96, and 99. Without it,
	// these cases fail with ErrNotModeled.
	framing feature

	// serialInPIV reports whether the PIV applet supports GET SERIAL;
	// otherwise the serial number must be read from the OTP applet.
	serialInPIV bool
	// metadata reports whether the PIV applet supports GET METADATA.
	metadata bool
	// aesManagementKey reports whether AES management keys are supported.
	aesManagementKey bool
	// tdesManagementKey reports whether 3DES management keys are supported.
	tdesManagementKey bool
	// defaultManagementAlg is the algorithm of the factory default management key.
	defaultManagementAlg byte
	// ed25519 reports whether slots support Ed25519 keys.
	ed25519 bool
	// x25519 reports whether slots support X25519 keys.
	x25519 bool
	// mldsa reports whether slots support ML-DSA keys.
	mldsa bool
	// pinPolicyNever reports whether key generation accepts PINPolicyNever
	// and uses it by default for slot 9e.
	pinPolicyNever bool
	// fipsApprovedGate reports whether PIN-protected GET DATA and GENERATE
	// return SW 6985 until the PIN, PUK, and management key are all non-default.
	fipsApprovedGate bool

	// logout reports whether VERIFY with P1=0xff clears PIN verification.
	logout bool
	// wrongPINForgets reports whether a failed VERIFY clears a previously
	// verified PIN.
	wrongPINForgets bool
	// selectForgets reports whether re-selecting the already active PIV applet
	// clears PIN and management key authentication.
	selectForgets bool
	// failedSelectDeselects reports whether a failed SELECT clears the
	// currently selected applet.
	failedSelectDeselects bool
	// commandsAgePIN reports whether PINPolicyAlways requires VERIFY to be the
	// immediately preceding command. When false, read-only commands and
	// PINPolicyNever signatures may intervene.
	commandsAgePIN bool
	// maxCommand is the maximum total command payload size across chained
	// APDUs (leaving 3063 bytes for a data object's value).
	maxCommand int
	// storage is the total shared data-object storage in bytes. Each stored
	// object consumes 7 bytes of overhead beyond its GET DATA response; the
	// device attestation certificate object (5FFF01) counts toward this limit.
	storage int
	// fragileObject is the size threshold (in bytes) for the [ErrCrashed] bug:
	// modifying or deleting an object crashes if a newer object exceeds this
	// size. Zero disables the bug.
	fragileObject int
	// longPIN requires new PINs and PUKs to be 8 characters.
	longPIN bool
	// pinComplexity reports whether new PINs and PUKs equal to the default
	// PIN or PUK or consisting of a single repeated byte are rejected with SW
	// 6985 (READ CONFIG tag 16).
	pinComplexity bool
	// functionNotSupported returns SW 6A81 instead of 6D00 when GET METADATA
	// is unsupported.
	functionNotSupported bool

	// rsa1024, rsa2048, rsa3072, and rsa4096 describe RSA keys of each size;
	// generating an unsupported size returns SW 6A80.
	rsa1024, rsa2048, rsa3072, rsa4096 feature
	// mlkem describes ML-KEM-768 and ML-KEM-1024 keys; generating an
	// unsupported one returns SW 6A80.
	mlkem feature
	// ecdh describes key agreement (GENERAL AUTHENTICATE with tag 85) with
	// P-256, P-384, and X25519 keys.
	ecdh feature
	// importKey describes IMPORT ASYMMETRIC KEY (INS FE).
	importKey feature
	// moveDelete describes MOVE KEY and DELETE KEY (INS F6); unsupported
	// firmware returns SW 6D00.
	moveDelete feature
	// setPINRetries describes SET PIN RETRIES (INS FA); unsupported firmware
	// returns SW 6D00, and denying firmware SW 6985.
	setPINRetries feature
	// oneWayMgmtAuth describes completing one-way management key
	// authentication: after 7C{81 00} returns a challenge, 7C{82 <challenge
	// encrypted with the management key>} authenticates with an empty 9000.
	oneWayMgmtAuth feature

	// hsmauth, oath, and fido describe whether SELECT of the YubiHSM Auth,
	// OATH, and FIDO applications succeeds; an unsupported application
	// returns SW 6A82.
	hsmauth, oath, fido feature

	// attestSubject and attestIssuer are the subject and issuer common names
	// of the device attestation certificate (5FFF01), defaulting to
	// "Yubico PIV Attestation" and "Yubico PIV Root CA Serial 263751". The
	// issuer names the ephemeral default root CA, so a CA provided with
	// WithAttestationCA replaces it.
	attestSubject, attestIssuer string
	// attestNotBefore and attestNotAfter are the validity of the device
	// attestation certificate, which slot attestation certificates copy,
	// defaulting to 2016-03-14 and 2052-04-17.
	attestNotBefore, attestNotAfter time.Time
	// attestContainerFull reports whether the device attestation certificate
	// object (5FFF01) is the full PIV certificate container 70{cert} 71{00}
	// FE{}, with uncompressed certificate info and an empty error detection
	// code, rather than only 70{cert}. Hardware 5.7.4 FIPS returns the full
	// container, and its 5 extra bytes count toward storage.
	attestContainerFull bool
	// attestOmitSigAlgNull reports whether a device attestation certificate
	// signed with sha256WithRSAEncryption omits the ASN.1 NULL parameters of
	// both its signature algorithm identifiers, which crypto/x509 always
	// emits. Hardware 5.7.4 FIPS omits them, giving a 775-byte certificate.
	attestOmitSigAlgNull bool

	// readConfig describes the management application's device information
	// (READ CONFIG), or nil if unmodeled.
	readConfig *readConfigProfile
}

// feature describes a firmware capability whose absence matters: hardware
// either was measured to reject it with a specific status word, or was not
// measured at all.
type feature uint8

const (
	// featureUnmodeled means real hardware behavior was not measured, so the
	// command fails with ErrNotModeled. It is the zero value, so profiles fail
	// closed unless they declare the capability.
	featureUnmodeled feature = iota
	// featureUnsupported means real hardware does not recognize the command,
	// algorithm, or application; the status word depends on the command (see
	// the Firmware field).
	featureUnsupported
	// featureDenied means real hardware recognizes the command but refuses it
	// with SW 6985 (conditions of use not satisfied) even when every measured
	// precondition holds.
	featureDenied
	// featureSupported means real hardware performs the operation.
	featureSupported
)

// readConfigProfile is the measured management application device
// information (READ CONFIG) that does not follow from other Firmware fields,
// laid out as on a YubiKey 5.7.4: pages 0 and 1 (page 0 ends with tag 10 =
// 01), with pages 2 and 3 empty. The serial number (tag 02) comes from the
// Card; the form factor (tag 04, formFactor), version (tag 05), and PIN
// complexity flag (tag 16, pinComplexity) come from the Firmware.
type readConfigProfile struct {
	usbSupported uint16 // tag 01
	usbEnabled   uint16 // tag 03
	partNumber   string // tag 13
	fipsCapable  uint16 // tag 14
}

// Supported firmware profiles.
var (
	// Firmware437 models a YubiKey 4 with OTP, U2F, and CCID enabled.
	Firmware437 = &Firmware{
		version:               [3]byte{4, 3, 7},
		otp:                   true,
		chunk:                 254,
		tdesManagementKey:     true,
		defaultManagementAlg:  alg3DES,
		pinPolicyNever:        true,
		selectForgets:         true,
		failedSelectDeselects: true,
		commandsAgePIN:        true,
		maxCommand:            3072,
		storage:               51193,
		fragileObject:         2805,
	}
	// Firmware543FIPS models a YubiKey 5C Nano FIPS with OTP enabled.
	Firmware543FIPS = &Firmware{
		version:              [3]byte{5, 4, 3},
		fips:                 true,
		fipsOID:              []byte{0x02, 0x01, 0x07},
		formFactor:           0x84,
		attestationCA:        true,
		otp:                  true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: alg3DES,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		commandsAgePIN:       true,
		maxCommand:           3072,
		storage:              51193,
	}
	// Firmware571 models a YubiKey 5Ci with FIDO and CCID enabled.
	Firmware571 = &Firmware{
		version:              [3]byte{5, 7, 1},
		formFactor:           0x05,
		attestationCA:        true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: algAES192,
		ed25519:              true,
		x25519:               true,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		maxCommand:           3072,
		storage:              51193,
	}
	// Firmware574 models a YubiKey 5C (USB-C keychain) with OTP and OATH
	// disabled. Its identity, READ CONFIG, attestation certificate, storage,
	// algorithms, applications, APDU framing, one-way management key
	// authentication, and the IMPORT KEY, MOVE KEY, DELETE KEY, and SET PIN
	// RETRIES commands follow hardware measurements. The redacted report
	// testdata/hardware/5.7.4.json reproduces their status words, response
	// lengths, and derived facts; values it records only by length or omits
	// were observed in private unredacted captures: the attestation
	// certificate's common names and validity dates, and the READ CONFIG part
	// number (tag 13). The PIN session rules (logout, wrongPINForgets,
	// selectForgets, and commandsAgePIN) were not measured on this device and
	// are inherited from [Firmware571].
	Firmware574 = &Firmware{
		version:              [3]byte{5, 7, 4},
		formFactor:           0x03,
		attestationCA:        true,
		hsmauth:              featureSupported,
		oath:                 featureUnsupported,
		fido:                 featureUnsupported,
		chunk:                256,
		moreZero:             true,
		framing:              featureSupported,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: algAES192,
		ed25519:              true,
		x25519:               true,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		maxCommand:           3072,
		storage:              51193,
		rsa1024:              featureSupported,
		rsa2048:              featureSupported,
		rsa3072:              featureSupported,
		rsa4096:              featureSupported,
		mlkem:                featureUnsupported,
		ecdh:                 featureSupported,
		importKey:            featureSupported,
		moveDelete:           featureSupported,
		setPINRetries:        featureSupported,
		oneWayMgmtAuth:       featureSupported,
		attestSubject:        "YubiKey PIV Attestation",
		attestIssuer:         "Yubico PIV Attestation B 1",
		attestNotBefore:      time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
		attestNotAfter:       time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		readConfig: &readConfigProfile{
			usbSupported: 0x033f,
			usbEnabled:   0x031e,
			partNumber:   "78CLUFX5000P",
		},
	}
	// Firmware574FIPS models a YubiKey 5C Nano FIPS with OTP and OATH
	// disabled. Its identity, READ CONFIG, attestation certificate, storage,
	// algorithms, applications, APDU framing, one-way management key
	// authentication, refusal to restore the factory PIN and PUK, the IMPORT
	// KEY, MOVE KEY, DELETE KEY, and SET PIN RETRIES commands, and the
	// GENERATE half of fipsApprovedGate follow hardware measurements. The
	// redacted report testdata/hardware/5.7.4-fips.json reproduces their
	// status words, response lengths, and derived facts; values it records
	// only by length or omits were observed in private unredacted captures:
	// the attestation certificate's common names, validity dates, FIPS
	// extension value (fipsOID), and RSA signature algorithm parameters
	// (attestOmitSigAlgNull), and the READ CONFIG part number (tag 13) and
	// PIN complexity flag (tag 16). The PIN session rules (logout,
	// wrongPINForgets, selectForgets, and commandsAgePIN) were not measured
	// on this device and are inherited from [Firmware571]. Neither the GET
	// DATA half of fipsApprovedGate nor the PIN and PUK length and
	// repeated-byte rules (longPIN and pinComplexity) were probed.
	Firmware574FIPS = &Firmware{
		version:              [3]byte{5, 7, 4},
		fips:                 true,
		fipsOID:              []byte{0x02, 0x01, 0x08},
		formFactor:           0x84,
		attestationCA:        true,
		hsmauth:              featureSupported,
		oath:                 featureUnsupported,
		fido:                 featureUnsupported,
		chunk:                256,
		moreZero:             true,
		framing:              featureSupported,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		defaultManagementAlg: algAES192,
		ed25519:              true,
		fipsApprovedGate:     true,
		logout:               true,
		wrongPINForgets:      true,
		maxCommand:           3072,
		storage:              51193,
		longPIN:              true,
		pinComplexity:        true,
		rsa1024:              featureUnsupported,
		rsa2048:              featureSupported,
		rsa3072:              featureSupported,
		rsa4096:              featureSupported,
		mlkem:                featureUnsupported,
		ecdh:                 featureSupported,
		importKey:            featureSupported,
		moveDelete:           featureSupported,
		setPINRetries:        featureDenied,
		oneWayMgmtAuth:       featureSupported,
		attestIssuer:         "Yubico PIV Attestation B 1",
		attestNotBefore:      time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
		attestNotAfter:       time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		attestContainerFull:  true,
		attestOmitSigAlgNull: true,
		readConfig: &readConfigProfile{
			usbSupported: 0x033d,
			usbEnabled:   0x031c,
			partNumber:   "78CLUFX5000P",
			fipsCapable:  0x001f,
		},
	}
)

// Firmware600Beta models the 6.0.0 beta 1 firmware: it behaves like
// [Firmware571], except it reports a pre-release version (0.0.1 from applets,
// real version in management device info), rejects 3DES management keys, and
// supports ML-DSA keys.
//
// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/management.rs
// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/piv.rs
var Firmware600Beta = func() *Firmware {
	fw := *Firmware571
	fw.version = [3]byte{6, 0, 0}
	fw.prerelease = true
	fw.tdesManagementKey = false
	fw.mldsa = true
	return &fw
}()

// Firmware437NotSupported is [Firmware437] modified to return SW 6A81
// (function not supported) instead of 6D00 for GET METADATA. It is based on
// github.com/igloo22225/lugh rather than direct hardware observation and is
// omitted from [Firmwares].
var Firmware437NotSupported = func() *Firmware {
	fw := *Firmware437
	fw.functionNotSupported = true
	return &fw
}()

// Firmwares returns all supported firmware profiles.
func Firmwares() []*Firmware {
	return []*Firmware{Firmware437, Firmware543FIPS, Firmware571, Firmware574, Firmware574FIPS, Firmware600Beta}
}

// FIPS reports whether this is a FIPS firmware profile.
func (f *Firmware) FIPS() bool { return f.fips }

// String returns the firmware version formatted as "major.minor.patch", with
// ".beta.1" appended for pre-release firmware and " FIPS" for FIPS firmware.
func (f *Firmware) String() string {
	s := f.Version().String()
	if f.prerelease {
		s += ".beta.1"
	}
	if f.fips {
		s += " FIPS"
	}
	return s
}

// Version returns the real firmware version (even for pre-release firmware
// whose applets report 0.0.1).
func (f *Firmware) Version() smartcard.Version {
	return smartcard.Version{Major: int(f.version[0]), Minor: int(f.version[1]), Patch: int(f.version[2])}
}

// reported returns the version bytes reported directly by applets (0.0.1 for
// pre-release firmware).
func (f *Firmware) reported() []byte {
	if f.prerelease {
		return []byte{0, 0, 1}
	}
	return f.version[:]
}

// rsaSupport returns the key size of RSA algorithm alg and whether the
// firmware supports it.
func (f *Firmware) rsaSupport(alg byte) (bits int, sup feature) {
	switch alg {
	case algRSA1024:
		return 1024, f.rsa1024
	case algRSA2048:
		return 2048, f.rsa2048
	case algRSA3072:
		return 3072, f.rsa3072
	case algRSA4096:
		return 4096, f.rsa4096
	}
	return 0, featureUnmodeled
}

// PCSCProfile selects the OS PC/SC behavioral quirks modeled by a [Card].
type PCSCProfile int

const (
	// PCSCProfileMacOS models macOS PC/SC behavior (the default).
	PCSCProfileMacOS PCSCProfile = iota
	// PCSCProfileLinuxPCSCLite models Linux pcsc-lite behavior.
	PCSCProfileLinuxPCSCLite
)

type cardOptions struct {
	attestRoot   *x509.Certificate
	attestSigner crypto.Signer
	pcscProfile  PCSCProfile
	touchFunc    func(context.Context) bool
}

// Option configures a [Card] created by [New] or [NewTest].
type Option func(*cardOptions)

// WithAttestationCA signs the card's device attestation certificate (5FFF01)
// with root and signer, and exposes root via [Card.AttestationRoot].
func WithAttestationCA(root *x509.Certificate, signer crypto.Signer) Option {
	return func(o *cardOptions) {
		o.attestRoot = root
		o.attestSigner = signer
	}
}

// WithPCSCProfile selects the OS PC/SC profile for the card.
func WithPCSCProfile(p PCSCProfile) Option {
	return func(o *cardOptions) {
		o.pcscProfile = p
	}
}

// Card is an in-memory fake YubiKey. Its state persists across connections,
// matching a physical YubiKey that stays plugged in.
type Card struct {
	fw          *Firmware
	serial      uint32
	pcscProfile PCSCProfile

	mu sync.Mutex
	// released is broadcast when a transaction ends, a connection closes or
	// becomes unusable, or a touch function returns.
	released *sync.Cond
	conns    []*conn
	// transaction is the connection currently holding a transaction, if any.
	transaction *conn
	untouched   bool
	unplugged   bool
	touches     int
	crashes     []string

	// touchFunc models touch prompts if non-nil (see SetTouchFunc).
	touchFunc func(context.Context) bool
	// inCommand is the connection running a command, if any. Other goroutines
	// observe it only while touchFunc runs, and it keeps their commands and
	// transactions waiting (see conn.wait).
	inCommand *conn
	// touchCancel cancels the context of the running touchFunc, if any.
	touchCancel context.CancelFunc

	// now is the card's simulated clock, advanced only by Advance.
	now time.Duration
	// idleSince is the timestamp when the last open connection closed.
	idleSince time.Duration

	// attestCert is the device attestation certificate, which survives PIV resets.
	attestCert []byte
	// attestRoot is the root CA certificate that signed attestCert.
	attestRoot *x509.Certificate

	pivState
	session
}

// New returns a Card initialized to factory defaults.
func New(fw *Firmware, serial uint32, opts ...Option) *Card {
	var o cardOptions
	for _, opt := range opts {
		opt(&o)
	}
	c := &Card{
		fw:          fw,
		serial:      serial,
		pcscProfile: o.pcscProfile,
		touchFunc:   o.touchFunc,
	}
	c.released = sync.NewCond(&c.mu)
	c.initAttestation(o.attestRoot, o.attestSigner)
	c.resetPIV()
	return c
}

// Firmware returns the card's firmware profile.
func (c *Card) Firmware() *Firmware { return c.fw }

// Serial returns the card's serial number.
func (c *Card) Serial() uint32 { return c.serial }

// AttestationRoot returns the root CA certificate that signed the card's
// device attestation certificate (5FFF01).
func (c *Card) AttestationRoot() *x509.Certificate { return c.attestRoot }

// NewTest is like [New], but registers a test cleanup that fails the test if
// the card ever crashes (see [ErrCrashed]).
func NewTest(t TB, fw *Firmware, serial uint32, opts ...Option) *Card {
	c := New(fw, serial, opts...)
	t.Cleanup(func() {
		t.Helper()
		for _, crash := range c.Crashes() {
			t.Errorf("the fake YubiKey crashed: %s", crash)
		}
	})
	return c
}

// TB is the subset of [testing.TB] required by [NewTest].
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Cleanup(func())
}

// Crashes returns descriptions of all crashes recorded on the card.
func (c *Card) Crashes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.crashes)
}

// crash simulates a power loss on the card, records the crash, and returns an
// error wrapping ErrCrashed.
func (c *Card) crash(format string, args ...any) error {
	what := fmt.Sprintf(format, args...)
	c.crashes = append(c.crashes, what)
	c.session = session{}
	return fmt.Errorf("%w: %s", ErrCrashed, what)
}

// Touches returns the number of touch prompts satisfied on the card.
func (c *Card) Touches() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.touches
}

// SetTouch configures whether future touch-requiring operations are satisfied.
// By default, touch prompts succeed immediately.
//
// When touch is false, touch-requiring operations fail immediately with status
// 6982 (the same status as a missing PIN), without real hardware's ~15s timeout.
//
// SetTouch removes any touch function installed by [Card.SetTouchFunc] or
// [WithTouchFunc].
func (c *Card) SetTouch(touch bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.untouched = !touch
	c.touchFunc = nil
}

// Advance advances the card's simulated clock by d. The fake never reads the
// system wall clock.
//
// Two behaviors depend on this clock:
//
//   - TouchPolicyCached remains valid for 15 seconds.
//   - Idle power-down: when no connections are open, the card keeps volatile
//     state (selected applet and PIN verification) for up to 5 seconds and
//     clears it after 8 seconds. Reconnecting between 5 and 8 seconds returns
//     [ErrNotModeled].
func (c *Card) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
}

const (
	idleKeeps = 5 * time.Second
	idleLoses = 8 * time.Second
)

// Unplug simulates physically removing the card: its reader disappears,
// volatile state (selected applet and PIN verification) is cleared, and all
// existing connections fail permanently. The context of a running touch
// function is canceled (see [Card.SetTouchFunc]).
//
// Exact post-removal error behavior is synthetic rather than hardware-verified,
// since hardware tests do not physically unplug test keys.
func (c *Card) Unplug() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unplugged = true
	c.session = session{}
	for _, cn := range c.conns {
		cn.removed = true
	}
	c.conns = nil
	c.transaction = nil
	c.interruptTouch()
	c.released.Broadcast()
}

// Plug simulates reinserting the card after [Card.Unplug]. Previously opened
// connections remain invalid.
func (c *Card) Plug() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unplugged = false
	// Session state is already cleared; mark idle past idleLoses so the next
	// connection does not hit the 5–8s unmodeled idle window.
	c.idleSince = c.now - idleLoses
}

// NewBackend returns a [smartcard.Backend] exposing one reader per card.
//
// Connection semantics follow each card's [PCSCProfile] (defaulting to
// [PCSCProfileMacOS]): exclusive connections prevent any other concurrent
// connection, while shared connections share the card's session state
// (selected applet and verified PIN). While one connection holds a
// transaction, Begin and Transmit on other connections block, and while a
// command waits for a touch function (see [Card.SetTouchFunc]), Begin and
// Transmit on all connections block. Closing with
// [smartcard.ResetCard] or [smartcard.UnpowerCard] clears volatile state and
// invalidates all other open connections until they close, unless the closing
// connection still holds a transaction on [PCSCProfileMacOS] (which ignores
// the disposition; [PCSCProfileLinuxPCSCLite] honors it, and returns
// [ErrNotModeled] if a different connection holds the transaction).
func NewBackend(cards ...*Card) smartcard.Backend {
	return &backend{cards: cards}
}

type backend struct {
	cards []*Card
}

func (b *backend) readerName(i int) string {
	if b.cards[i].pcscProfile == PCSCProfileLinuxPCSCLite {
		// ASSUMPTION (unverified on hardware): Linux pcsc-lite appends a two-digit
		// reader index and slot index ("00 00", "01 00", ...) to every reader name.
		// Basis: pcsc-lite ccid driver naming convention (<friendlyName> <index> <slot>).
		// Verify with: smartcard/pcsc Backend().Readers() on Linux with 1 and 2 YubiKeys attached.
		return fmt.Sprintf("Yubico YubiKey FIDO+CCID %02d 00", i)
	}
	if i == 0 {
		return "Yubico YubiKey FIDO+CCID"
	}
	return fmt.Sprintf("Yubico YubiKey FIDO+CCID %02d", i)
}

func (b *backend) Readers() ([]string, error) {
	var names []string
	for i, c := range b.cards {
		c.mu.Lock()
		unplugged := c.unplugged
		c.mu.Unlock()
		if !unplugged {
			names = append(names, b.readerName(i))
		}
	}
	return names, nil
}

func (b *backend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	for i, c := range b.cards {
		if b.readerName(i) != reader {
			continue
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.unplugged {
			break
		}
		for _, other := range c.conns {
			if mode == smartcard.Exclusive || other.mode == smartcard.Exclusive {
				return nil, &smartcard.Error{
					Op:   "connect",
					Code: smartcard.SCardESharingViolation,
					Msg:  "the card is in use by another connection",
				}
			}
		}
		if len(c.conns) == 0 {
			// ASSUMPTION: Linux pcsc-lite also powers down idle cards after
			// PCSCLITE_POWER_OFF_GRACE_PERIOD (5s), so both profiles share the
			// 5–8s window. This is an approximation: on Linux pcsc-lite, hardware
			// (H.idle_lifecycle, identical on 5.2.4, 5.7.4, and 5.7.4 FIPS) kept
			// PIN verification across reconnects after 0s and 5s closed but
			// cleared it after 2s, 8s, and 11s, a non-monotonic pattern of the
			// OS stack rather than the firmware.
			switch idle := c.now - c.idleSince; {
			case idle >= idleLoses:
				c.session = session{}
			case idle > idleKeeps:
				return nil, notModeled("a connection %v after the last one closed", idle)
			}
		}
		cn := &conn{card: c, mode: mode}
		c.conns = append(c.conns, cn)
		return cn, nil
	}
	return nil, &smartcard.Error{
		Op:   "connect",
		Code: smartcard.SCardEUnknownReader,
		Msg:  fmt.Sprintf("no reader named %q", reader),
	}
}

type conn struct {
	card    *Card
	mode    smartcard.ShareMode
	closed  bool
	crashed error // non-nil once a command on this connection crashes the card
	reset   bool  // invalidated because another connection reset the card
	removed bool  // invalidated because the card was unplugged
}

// usable returns an error if the connection is no longer valid. The caller
// must hold c.card.mu.
func (c *conn) usable(op string) error {
	switch {
	case c.closed:
		return errors.New("fakeyk: connection is closed")
	case c.crashed != nil:
		return c.crashed
	case c.reset:
		return &smartcard.Error{
			Op:   op,
			Code: smartcard.SCardWResetCard,
			Msg:  "the card was reset by another connection",
		}
	case c.removed:
		// ASSUMPTION (unverified on hardware): matches the 5.2.4 reader-disappearance
		// observation (0x80100017) and is synthetic for physical unplug.
		return &smartcard.Error{
			Op:   op,
			Code: smartcard.SCardEReaderUnavailable,
			Msg:  "the card was removed",
		}
	}
	return nil
}

// wait blocks while another connection holds a transaction or a command waits
// for a touch function. The caller must hold c.card.mu.
func (c *conn) wait(op string) error {
	for {
		if err := c.usable(op); err != nil {
			return err
		}
		if c.card.inCommand == nil && (c.card.transaction == nil || c.card.transaction == c) {
			return nil
		}
		c.card.released.Wait()
	}
}

func (c *conn) Begin() error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.wait("begin"); err != nil {
		return err
	}
	c.card.transaction = c
	return nil
}

func (c *conn) End() error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.usable("end"); err != nil {
		return err
	}
	if c.card.transaction == c {
		c.card.transaction = nil
		c.card.released.Broadcast()
	}
	return nil
}

func (c *conn) Transmit(cmd []byte) ([]byte, error) {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.wait("transmit"); err != nil {
		return nil, err
	}
	c.card.inCommand = c
	defer func() { c.card.inCommand = nil }()
	resp, err := c.card.transmit(cmd)
	if errors.Is(err, ErrCrashed) {
		c.crashed = err
		c.card.released.Broadcast()
	}
	return resp, err
}

func (c *conn) Close(d smartcard.Disposition) error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if c.closed {
		return errors.New("fakeyk: connection is closed")
	}
	if c.removed {
		c.closed = true
		return nil
	}
	if c.card.pcscProfile == PCSCProfileLinuxPCSCLite && d != smartcard.LeaveCard &&
		c.card.transaction != nil && c.card.transaction != c {
		return notModeled("closing with reset/unpower while another connection holds a transaction on pcsc-lite")
	}
	c.closed = true
	c.card.conns = slices.DeleteFunc(c.card.conns, func(other *conn) bool { return other == c })
	held := c.card.transaction == c
	if held {
		c.card.transaction = nil
	}
	// macOS PC/SC ignores ResetCard/UnpowerCard if the connection still holds a transaction.
	//
	// ASSUMPTION (unverified on hardware): Linux pcsc-lite honors ResetCard and
	// UnpowerCard on SCardDisconnect even while the closing connection holds a
	// transaction, clearing volatile state and invalidating peer connections.
	// Basis: pcsc-lite SCardDisconnect releases any held transaction before applying
	// the requested card disposition.
	// Verify with: open two shared connections on Linux pcsc-lite, Begin() on conn1,
	// Close(ResetCard) without End(), then Transmit on conn2 expecting SCARD_W_RESET_CARD.
	if d != smartcard.LeaveCard && (!held || c.card.pcscProfile == PCSCProfileLinuxPCSCLite) {
		c.card.session = session{}
		for _, other := range c.card.conns {
			other.reset = true
		}
	}
	if len(c.card.conns) == 0 {
		c.card.idleSince = c.card.now
	}
	c.card.interruptTouch()
	c.card.released.Broadcast()
	return nil
}

// session holds volatile state that is cleared on power loss.
type session struct {
	applet applet

	chain   []byte // accumulated payload of an in-progress chained command
	pending []byte // remaining response bytes waiting for GET RESPONSE

	// Touch cache state for TouchPolicyCached: touchSlot is the slot that was
	// touched at touchAt, and touchUsed is the time of the most recent cached
	// signature.
	touchCached        bool
	touchSlot          byte
	touchAt, touchUsed time.Duration

	pivSession
}

// Status words.
const (
	swOK                   = 0x9000
	swWrongLength          = 0x6700
	swMoreData             = 0x6100 // low byte is remaining response length (0x00 or 0xff if >255)
	swVerifyFailed         = 0x63c0 // low nibble is remaining retry count
	swSecurityStatus       = 0x6982
	swAuthMethodBlocked    = 0x6983
	swConditionsNotMet     = 0x6985
	swIncorrectData        = 0x6a80
	swFunctionNotSupported = 0x6a81
	swFileNotFound         = 0x6a82
	swNotEnoughMemory      = 0x6a84
	swReferenceDataMissing = 0x6a88
	swWrongParameters      = 0x6b00
	swInsNotSupported      = 0x6d00
)

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
