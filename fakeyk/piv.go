// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"
)

// Instructions.
const (
	insVerify          = 0x20
	insChangeReference = 0x24
	insResetRetry      = 0x2c
	insGenerate        = 0x47
	insAuthenticate    = 0x87
	insSelect          = 0xa4
	insGetResponse     = 0xc0
	insGetData         = 0xcb
	insPutData         = 0xdb
	insMoveDelete      = 0xf6
	insGetMetadata     = 0xf7
	insGetSerial       = 0xf8
	insAttest          = 0xf9
	insSetPINRetries   = 0xfa
	insReset           = 0xfb
	insGetVersion      = 0xfd
	insImportKey       = 0xfe
	insSetManagement   = 0xff
)

// Algorithms.
const (
	alg3DES      = 0x03
	algRSA3072   = 0x05
	algRSA1024   = 0x06
	algRSA2048   = 0x07
	algAES128    = 0x08
	algAES192    = 0x0a
	algAES256    = 0x0c
	algECCP256   = 0x11
	algECCP384   = 0x14
	algRSA4096   = 0x16
	algEd25519   = 0xe0
	algX25519    = 0xe1
	algMLDSA44   = 0xe2
	algMLDSA65   = 0xe3
	algMLDSA87   = 0xe4
	algMLKEM768  = 0xe6
	algMLKEM1024 = 0xe7
)

// Key references and policies.
const (
	keyPIN         = 0x80
	keyPUK         = 0x81
	keyManagement  = 0x9b
	keyAttestation = 0xf9

	pinPolicyNever  = 0x01
	pinPolicyOnce   = 0x02
	pinPolicyAlways = 0x03

	touchPolicyNever  = 0x01
	touchPolicyAlways = 0x02
	touchPolicyCached = 0x03

	originGenerated = 0x01
	originImported  = 0x02
)

const (
	objectAttestation = 0x5fff01

	// defaultTries is the factory PIN and PUK retry limit.
	defaultTries = 3
)

// pinProtected lists PIV data object IDs that require PIN verification to read.
var pinProtected = map[uint32]bool{
	0x5fc103: true, // Cardholder Fingerprints
	0x5fc108: true, // Cardholder Facial Image
	0x5fc109: true, // Printed Information
	0x5fc121: true, // Cardholder Iris Images
}

// discoveryObject is the static GET DATA response for the PIV Discovery Object.
var discoveryObject = []byte{
	0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10,
	0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x40, 0x00,
}

var (
	defaultPIN           = [8]byte{'1', '2', '3', '4', '5', '6', 0xff, 0xff}
	defaultPUK           = [8]byte{'1', '2', '3', '4', '5', '6', '7', '8'}
	defaultManagementKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)
)

// pivState holds persistent PIV applet state that survives power loss.
type pivState struct {
	pin, puk           [8]byte
	pinTries, pukTries int
	// pinMaxTries and pukMaxTries are the retry limits that a correct PIN or
	// PUK restores (set by SET PIN RETRIES).
	pinMaxTries, pukMaxTries int
	// customRetries reports whether SET PIN RETRIES changed the retry limits,
	// after which GET METADATA of the PIN and PUK was not measured.
	customRetries bool

	managementKey []byte
	managementAlg byte

	slots   map[byte]*slot
	objects map[uint32][]byte
	// objectOrder tracks stored object IDs in write order (oldest first) to
	// model the fragileObject crash bug (see ErrCrashed).
	objectOrder []uint32
	// crashedObjects records whether a previous PUT DATA crash left the
	// on-card object order indeterminate until PIV is reset.
	crashedObjects bool
}

// pivSession holds volatile PIV session state cleared when another applet is
// selected.
type pivSession struct {
	pinVerified bool
	// pinAge tracks whether another command ran since the last VERIFY, for
	// enforcing PINPolicyAlways.
	pinAge pinAge

	managementAuth bool
	// witness is the random plaintext challenge sent encrypted to the host in
	// step 1 of mutual management-key authentication.
	witness []byte
	// oneWayChallenge is the random plaintext challenge sent to the host in
	// step 1 of one-way management-key authentication, for the host to return
	// encrypted in the immediately following command (see pivCommand).
	oneWayChallenge []byte
}

// pinAge tracks whether a PINPolicyAlways key can use the current PIN
// verification.
type pinAge int

const (
	// pinStale indicates that a prior command invalidated fresh PIN status.
	pinStale pinAge = iota
	// pinFresh indicates that VERIFY was the immediately preceding relevant command.
	pinFresh
	// pinUnknown indicates an intervening command whose effect on PINPolicyAlways
	// is not modeled.
	pinUnknown
)

type slot struct {
	alg         byte
	pinPolicy   byte
	touchPolicy byte
	origin      byte
	key         privateKey
	// moved reports whether MOVE KEY put the key in this slot. Hardware
	// (E.move_delete) was measured only signing with and deleting a moved
	// key, so its metadata and attestation fail closed.
	moved bool
}

// privateKey is a slot key: a crypto.Signer, or an *ecdh.PrivateKey for
// X25519 keys, which only perform key agreement (see ecdhAgreement).
type privateKey interface {
	Public() crypto.PublicKey
}

// attestationKey is shared across all Cards in the process to avoid repeated
// RSA-2048 key generation during tests.
var attestationKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

// resetPIV restores the PIV applet to its factory default state.
func (c *Card) resetPIV() {
	c.pivState = pivState{
		pin:           defaultPIN,
		puk:           defaultPUK,
		pinTries:      defaultTries,
		pukTries:      defaultTries,
		pinMaxTries:   defaultTries,
		pukMaxTries:   defaultTries,
		managementKey: defaultManagementKey,
		managementAlg: c.fw.defaultManagementAlg,
		slots:         make(map[byte]*slot),
		objects:       make(map[uint32][]byte),
	}
	c.pivSession = pivSession{}
}

func (c *Card) managementKeyIsDefault() bool {
	return c.managementAlg == c.fw.defaultManagementAlg && bytes.Equal(c.managementKey, defaultManagementKey)
}

// fipsApproved reports whether the card allows operations gated on changing
// all three factory credentials.
func (c *Card) fipsApproved() bool {
	if !c.fw.fipsApprovedGate {
		return true
	}
	return c.pin != defaultPIN && c.puk != defaultPUK && !c.managementKeyIsDefault()
}

// factoryCredentials reports whether the PIN, PUK, and management key all
// have their factory values.
func (c *Card) factoryCredentials() bool {
	return c.pin == defaultPIN && c.puk == defaultPUK && c.managementKeyIsDefault()
}

// verifiedPINBlocked reports whether a verified PIN became blocked, either by
// wrong VERIFY attempts on firmware without wrongPINForgets or by wrong
// CHANGE REFERENCE DATA attempts, which keep verification on every firmware.
// Hardware was not measured relying on such a verification, so PIN-dependent
// operations fail with ErrNotModeled.
func (c *Card) verifiedPINBlocked() bool {
	return c.pinVerified && c.pinTries == 0
}

func validSlot(key byte) bool {
	switch {
	case key == 0x9a, key == 0x9c, key == 0x9d, key == 0x9e:
		return true
	case key >= 0x82 && key <= 0x95:
		return true
	}
	return false
}

// piv dispatches a PIV applet command and updates pinAge accordingly.
func (c *Card) piv(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	resp, sw, err := c.pivCommand(ins, p1, p2, data)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case ins == insVerify && len(data) == 8 && p1 == 0x00 && sw == swOK:
		c.pinAge = pinFresh
	case c.fw.commandsAgePIN:
		c.pinAge = pinStale
	case ins == insAuthenticate && p2 != keyManagement:
		// A successful signature with a PIN-protected key consumes the fresh
		// VERIFY; a timed-out touch does not.
		if s := c.slots[p2]; sw == swOK && s != nil && s.pinPolicy != pinPolicyNever {
			c.pinAge = pinStale
		}
	case ins == insGetData, ins == insGetVersion, ins == insGetSerial, ins == insGetMetadata,
		ins == insVerify && len(data) == 0 && p1 == 0x00:
	case c.pinAge == pinFresh:
		c.pinAge = pinUnknown
	}
	return resp, sw, nil
}

func (c *Card) pivCommand(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	// Only the command immediately after a one-way management key challenge
	// can answer it, so every command consumes the challenge.
	oneWayChallenge := c.oneWayChallenge
	c.oneWayChallenge = nil

	switch ins {
	case insGetVersion:
		return c.fw.reported(), swOK, nil

	case insGetSerial:
		if !c.fw.serialInPIV {
			return nil, swInsNotSupported, nil
		}
		return be32(c.serial), swOK, nil

	case insVerify:
		return c.verify(p1, p2, data)

	case insChangeReference:
		return c.changeReference(p1, p2, data)

	case insResetRetry:
		return c.resetRetry(p1, p2, data)

	case insAuthenticate:
		if p2 == keyManagement {
			return c.authenticateManagement(p1, data, oneWayChallenge)
		}
		return c.authenticate(p1, p2, data)

	case insGenerate:
		return c.generate(p1, p2, data)

	case insGetData:
		return c.getData(p1, p2, data)

	case insPutData:
		return c.putData(p1, p2, data)

	case insGetMetadata:
		if !c.fw.metadata {
			if c.fw.functionNotSupported {
				return nil, swFunctionNotSupported, nil
			}
			return nil, swInsNotSupported, nil
		}
		return c.getMetadata(p1, p2)

	case insAttest:
		return c.attest(p1, p2)

	case insSetManagement:
		return c.setManagementKey(p1, p2, data)

	case insSetPINRetries:
		return c.setPINRetries(p1, p2, data)

	case insImportKey:
		return c.importKey(p1, p2, data)

	case insMoveDelete:
		return c.moveDeleteKey(p1, p2, data)

	case insReset:
		if p1 != 0x00 || p2 != 0x00 || len(data) != 0 {
			return nil, 0, notModeled("RESET with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
		}
		if c.pinTries != 0 || c.pukTries != 0 {
			if c.fw.resetPreconditions != featureSupported {
				return nil, 0, notModeled("RESET with a PIN or a PUK that is not blocked")
			}
			return nil, swConditionsNotMet, nil
		}
		c.resetPIV()
		return nil, swOK, nil
	}
	return nil, 0, notModeled("PIV instruction %#02x", ins)
}

// wrong returns the status word for a failed PIN/PUK check with the given
// remaining retries.
func wrong(tries int) uint16 {
	if tries == 0 {
		return swAuthMethodBlocked
	}
	return swVerifyFailed | uint16(tries)
}

// validPIN reports whether pin has 6–8 characters followed only by 0xff padding.
func validPIN(pin [8]byte) bool {
	n := bytes.IndexByte(pin[:], 0xff)
	if n == -1 {
		return true
	}
	return n >= 6 && bytes.Count(pin[n:], []byte{0xff}) == 8-n
}

// pinRejected reports whether the firmware rejects an otherwise valid new
// PIN or PUK under its length or complexity rules.
func (c *Card) pinRejected(pin [8]byte) bool {
	if c.fw.longPIN && bytes.IndexByte(pin[:], 0xff) != -1 {
		return true
	}
	return c.fw.pinComplexity && (pin == defaultPIN || pin == defaultPUK || bytes.Count(pin[:], []byte{pin[0]}) == len(pin))
}

func (c *Card) verify(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	switch {
	case p1 == 0xff && p2 == keyPIN && len(data) == 0:
		if !c.fw.logout {
			return nil, swIncorrectData, nil
		}
		c.pinVerified = false
		return nil, swOK, nil

	case p1 == 0x00 && p2 == keyPUK && len(data) == 8:
		return nil, swIncorrectData, nil

	case p1 == 0x00 && p2 == keyPIN && len(data) == 0:
		switch {
		case c.pinTries == 0:
			return nil, swAuthMethodBlocked, nil
		case c.pinVerified:
			return nil, swOK, nil
		}
		return nil, wrong(c.pinTries), nil

	case p1 == 0x00 && p2 == keyPIN && len(data) == 7:
		return nil, swIncorrectData, nil

	case p1 == 0x00 && p2 == keyPIN && len(data) == 8:
		if c.pinTries == 0 {
			return nil, swAuthMethodBlocked, nil
		}
		if [8]byte(data) != c.pin {
			c.pinTries--
			if c.fw.wrongPINForgets {
				c.pinVerified = false
			}
			return nil, wrong(c.pinTries), nil
		}
		c.pinTries = c.pinMaxTries
		c.pinVerified = true
		return nil, swOK, nil
	}
	return nil, 0, notModeled("VERIFY with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
}

func (c *Card) changeReference(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x00 || (p2 != keyPIN && p2 != keyPUK) || len(data) != 16 {
		return nil, 0, notModeled("CHANGE REFERENCE DATA with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
	}
	ref, tries, maxTries := &c.pin, &c.pinTries, c.pinMaxTries
	if p2 == keyPUK {
		ref, tries, maxTries = &c.puk, &c.pukTries, c.pukMaxTries
	}
	old, new := [8]byte(data[:8]), [8]byte(data[8:])
	if *tries == 0 {
		return nil, swAuthMethodBlocked, nil
	}
	if old != *ref {
		if !validPIN(new) {
			return nil, 0, notModeled("CHANGE REFERENCE DATA with the wrong value and a new one that is not valid")
		}
		*tries--
		return nil, wrong(*tries), nil
	}
	if !validPIN(new) {
		if p2 == keyPUK {
			return nil, 0, notModeled("CHANGE REFERENCE DATA with a PUK that is not valid")
		}
		return nil, swIncorrectData, nil
	}
	if c.pinRejected(new) {
		return nil, swConditionsNotMet, nil
	}
	// Hardware (P.credential_rules) was measured with 6- and 8-character PUKs
	// only, and validPIN leaves 6 or 7 characters before any padding.
	if pad := bytes.IndexByte(new[:], 0xff); p2 == keyPUK && pad != -1 {
		switch {
		case pad == 7:
			return nil, 0, notModeled("CHANGE REFERENCE DATA with a 7-character PUK")
		case c.fw.shortPUK != featureSupported:
			return nil, 0, notModeled("CHANGE REFERENCE DATA with a PUK of less than eight characters")
		}
	}
	*ref = new
	*tries = maxTries
	return nil, swOK, nil
}

func (c *Card) resetRetry(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x00 || p2 != keyPIN || len(data) != 16 {
		return nil, 0, notModeled("RESET RETRY COUNTER with parameters %#02x %#02x and %d bytes", p1, p2, len(data))
	}
	puk, pin := [8]byte(data[:8]), [8]byte(data[8:])
	if !validPIN(pin) {
		return nil, 0, notModeled("RESET RETRY COUNTER with a PIN that is not valid")
	}
	if puk != c.puk {
		if c.pukTries <= 1 {
			return nil, 0, notModeled("RESET RETRY COUNTER with the wrong PUK and %d tries left", c.pukTries)
		}
		c.pukTries--
		return nil, wrong(c.pukTries), nil
	}
	if c.pukTries == 0 {
		return nil, 0, notModeled("RESET RETRY COUNTER with a blocked PUK")
	}
	if c.pinRejected(pin) {
		return nil, swConditionsNotMet, nil
	}
	c.pin = pin
	c.pinTries = c.pinMaxTries
	c.pukTries = c.pukMaxTries
	// Verification of the replaced PIN does not carry over to the new one.
	// Hardware reported the PIN unverified after an unblock
	// (C.pin_puk_recovery), though not after one that followed a successful
	// VERIFY; clearing verification fails closed.
	c.pinVerified = false
	c.pinAge = pinStale
	return nil, swOK, nil
}

func managementCipher(alg byte, key []byte) (cipher.Block, error) {
	if alg == alg3DES {
		return des.NewTripleDESCipher(key)
	}
	return aes.NewCipher(key)
}

// authenticateManagement handles management-key authentication (GENERAL
// AUTHENTICATE with key reference 9B). In mutual authentication, step 1
// returns an encrypted witness, and step 2 verifies the host's decrypted
// witness and returns the encrypted host challenge. In one-way
// authentication, step 1 returns a plaintext challenge, and step 2 checks the
// host's encryption of oneWayChallenge, the challenge returned by the
// immediately preceding command, if any (see completeOneWayAuth).
func (c *Card) authenticateManagement(alg byte, data, oneWayChallenge []byte) ([]byte, uint16, error) {
	if alg != c.managementAlg {
		return nil, swIncorrectData, nil
	}
	block, err := managementCipher(c.managementAlg, c.managementKey)
	if err != nil {
		return nil, 0, err
	}
	n := block.BlockSize()
	tmpl, err := parseTLVs(data)
	if err != nil || len(tmpl) != 1 || tmpl[0].tag != 0x7c {
		return nil, 0, notModeled("management key authentication with data %x", data)
	}
	objs, err := parseTLVs(tmpl[0].value)
	if err != nil {
		return nil, 0, notModeled("management key authentication with data %x", data)
	}
	witness, hasWitness := findTLV(objs, 0x80)
	challenge, hasChallenge := findTLV(objs, 0x81)
	response, hasResponse := findTLV(objs, 0x82)

	switch {
	case hasWitness && len(witness) == 0 && len(objs) == 1:
		// Starting a new authentication clears any previous one.
		c.managementAuth = false
		enc := make([]byte, n)
		c.witness = make([]byte, n)
		rand.Read(c.witness)
		block.Encrypt(enc, c.witness)
		return encodeTLV(0x7c, encodeTLV(0x80, enc)), swOK, nil

	case hasChallenge && len(challenge) == 0 && len(objs) == 1:
		// One-way authentication: host requests a challenge to encrypt itself.
		c.witness = nil
		c.managementAuth = false
		c.oneWayChallenge = make([]byte, n)
		rand.Read(c.oneWayChallenge)
		return encodeTLV(0x7c, encodeTLV(0x81, c.oneWayChallenge)), swOK, nil

	case hasResponse && len(objs) == 1:
		// One-way authentication: host returns the encrypted challenge.
		return c.completeOneWayAuth(block, oneWayChallenge, response)

	case hasWitness && hasChallenge && len(objs) == 2 && c.witness != nil &&
		len(witness) == n && len(challenge) == n:
		ok := bytes.Equal(witness, c.witness)
		c.witness = nil
		if !ok {
			c.managementAuth = false
			return nil, swSecurityStatus, nil
		}
		c.managementAuth = true
		enc := make([]byte, n)
		block.Encrypt(enc, challenge)
		return encodeTLV(0x7c, encodeTLV(0x82, enc)), swOK, nil
	}
	return nil, 0, notModeled("management key authentication with data %x", data)
}

// authenticate handles GENERAL AUTHENTICATE with a slot's private key:
// signatures (tag 81) and key agreement (tag 85).
func (c *Card) authenticate(alg, key byte, data []byte) ([]byte, uint16, error) {
	s := c.slots[key]
	if s == nil || alg != s.alg {
		// Unknown slot, empty slot, or algorithm mismatch.
		if key == keyAttestation && alg == algRSA2048 {
			return nil, 0, notModeled("private key operation with the attestation key")
		}
		return nil, swIncorrectData, nil
	}
	tmpl, err := parseTLVs(data)
	if err != nil || len(tmpl) != 1 || tmpl[0].tag != 0x7c {
		return nil, 0, notModeled("private key operation with data %x", data)
	}
	objs, err := parseTLVs(tmpl[0].value)
	if err != nil {
		return nil, 0, notModeled("private key operation with data %x", data)
	}
	// Leading empty response tag (0x82) is optional.
	if len(objs) >= 2 && objs[0].tag == 0x82 && len(objs[0].value) == 0 {
		objs = objs[1:]
	}
	if len(objs) == 1 && objs[0].tag == 0x85 {
		return c.ecdhAgreement(key, s, objs[0].value)
	}
	// ML-DSA signatures may include a context TLV before the message.
	var context string
	if _, ok := s.key.(*mldsa.PrivateKey); ok && len(objs) == 2 && objs[0].tag == 0x87 && len(objs[0].value) > 0 {
		context = string(objs[0].value)
		objs = objs[1:]
	}
	if len(objs) != 1 || objs[0].tag != 0x81 {
		return nil, 0, notModeled("private key operation with data %x", data)
	}
	msg := objs[0].value
	if k, ok := s.key.(*rsa.PrivateKey); ok {
		return c.signRSA(key, s, k, msg)
	}

	switch k := s.key.(type) {
	case *ecdsa.PrivateKey:
		// ECDSA digests may be shorter than the curve byte size, but not longer.
		size := (k.Curve.Params().BitSize + 7) / 8
		switch {
		case len(msg) == 0:
			return nil, 0, notModeled("ECDSA signature of nothing")
		case len(msg) > size:
			return nil, swIncorrectData, nil
		}
	case ed25519.PrivateKey:
		if len(msg) > 3000 {
			return nil, 0, notModeled("Ed25519 signature of %d bytes", len(msg))
		}
	case *mldsa.PrivateKey:
		if len(msg) > 3000 || len(context) > 255 {
			return nil, 0, notModeled("ML-DSA signature of %d bytes with a context of %d bytes", len(msg), len(context))
		}
	}

	if sw, err := c.authorizeKeyOp(key, s); sw != swOK || err != nil {
		return nil, sw, err
	}

	var sig []byte
	switch k := s.key.(type) {
	case *ecdh.PrivateKey:
		return nil, 0, notModeled("private key operation with an X25519 key")
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, k, msg)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, msg)
	case *mldsa.PrivateKey:
		sig, err = k.Sign(nil, msg, &mldsa.Options{Context: context})
	}
	if err != nil {
		return nil, 0, err
	}
	return encodeTLV(0x7c, encodeTLV(0x82, sig)), swOK, nil
}

// authorizeKeyOp enforces the touch and PIN policies of slot s (key reference
// key) for a private key operation, returning swOK if the operation may
// proceed. Real hardware requires touch before checking PIN verification, so
// a missing PIN still prompts for touch before failing with 6982.
func (c *Card) authorizeKeyOp(key byte, s *slot) (uint16, error) {
	if s.pinPolicy != pinPolicyNever && c.verifiedPINBlocked() {
		return 0, notModeled("private key operation after a verified PIN became blocked")
	}
	if s.touchPolicy != touchPolicyNever {
		cached, err := c.touchIsCached(key, s)
		if err != nil {
			return 0, err
		}
		if !cached {
			touched := !c.untouched
			if c.touchFunc != nil {
				if touched, err = c.awaitTouch(); err != nil {
					return 0, err
				}
			}
			if !touched {
				return swSecurityStatus, nil
			}
			c.touches++
			if s.touchPolicy == touchPolicyCached {
				c.touchCached, c.touchSlot, c.touchAt = true, key, c.now
			}
		}
		if s.touchPolicy == touchPolicyCached {
			c.touchUsed = c.now
		}
	}
	switch s.pinPolicy {
	case pinPolicyOnce:
		if !c.pinVerified {
			return swSecurityStatus, nil
		}
	case pinPolicyAlways:
		switch {
		case !c.pinVerified, c.pinAge == pinStale:
			return swSecurityStatus, nil
		case c.pinAge == pinUnknown:
			return 0, notModeled("PIN policy \"always\" with this command between VERIFY and the key")
		}
	}
	return swOK, nil
}

// touchCache is the validity window for TouchPolicyCached.
const touchCache = 15 * time.Second

// touchIsCached reports whether key can sign using a cached touch. Only a
// touch for a TouchPolicyCached key populates the cache; TouchPolicyAlways
// touches do not.
func (c *Card) touchIsCached(key byte, s *slot) (bool, error) {
	if s.touchPolicy != touchPolicyCached || !c.touchCached {
		return false, nil
	}
	switch {
	case c.now-c.touchAt < touchCache:
		if key != c.touchSlot {
			return false, notModeled("touch policy \"cached\" less than %v after a touch for another key", touchCache)
		}
		return true, nil
	case c.now-c.touchUsed < touchCache:
		return false, notModeled("touch policy \"cached\" more than %v after the touch, and less after the last signature", touchCache)
	}
	return false, nil
}

// clearTouchCache forgets a cached touch for slot key, whose key is being
// replaced, deleted, or moved, so that a different key cannot reuse it.
func (c *Card) clearTouchCache(key byte) {
	if c.touchCached && c.touchSlot == key {
		c.touchCached = false
	}
}

// publicKeyData encodes a public key for GENERATE ASYMMETRIC KEY PAIR and
// GET METADATA responses.
func publicKeyData(key crypto.PublicKey) []byte {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return encodeTLV(0x86, elliptic.Marshal(k.Curve, k.X, k.Y))
	case ed25519.PublicKey:
		return encodeTLV(0x86, k)
	case *ecdh.PublicKey:
		return encodeTLV(0x86, k.Bytes())
	case *rsa.PublicKey:
		e := big.NewInt(int64(k.E)).Bytes()
		return append(encodeTLV(0x81, k.N.Bytes()), encodeTLV(0x82, e)...)
	case *mldsa.PublicKey:
		return encodeTLV(0x87, k.Bytes())
	}
	panic("fakeyk: unknown key type")
}

func (c *Card) generate(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x00 {
		return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with parameter %#02x", p1)
	}
	if !c.managementAuth {
		if !validSlot(p2) {
			return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR in %#02x without the management key", p2)
		}
		return nil, swSecurityStatus, nil
	}
	if !validSlot(p2) {
		return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR in %#02x", p2)
	}
	if !c.fipsApproved() {
		return nil, swConditionsNotMet, nil
	}
	tmpl, err := parseTLVs(data)
	if err != nil || len(tmpl) != 1 || tmpl[0].tag != 0xac {
		return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with data %x", data)
	}
	objs, err := parseTLVs(tmpl[0].value)
	if err != nil {
		return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with data %x", data)
	}
	s := &slot{origin: originGenerated}
	for _, o := range objs {
		if len(o.value) != 1 {
			return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with data %x", data)
		}
		v := o.value[0]
		switch {
		case o.tag == 0x80:
			s.alg = v
		case o.tag == 0xaa && v >= pinPolicyNever && v <= pinPolicyAlways:
			s.pinPolicy = v
		case o.tag == 0xab && v >= touchPolicyNever && v <= touchPolicyCached:
			s.touchPolicy = v
		default:
			return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with data %x", data)
		}
	}
	if s.pinPolicy == 0 || s.touchPolicy == 0 {
		if s.pinPolicy != 0 || s.touchPolicy != 0 {
			return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR with only one policy")
		}
		s.pinPolicy, s.touchPolicy = c.fw.defaultPolicies(p2)
		if s.pinPolicy == 0 {
			return nil, 0, notModeled("GENERATE ASYMMETRIC KEY PAIR in %#02x without policies", p2)
		}
	}
	if s.pinPolicy == pinPolicyNever && !c.fw.pinPolicyNever {
		return nil, swIncorrectData, nil
	}
	// rsaSup is featureUnmodeled for algorithms other than RSA, and for RSA
	// sizes that the firmware leaves unmodeled, which fail closed below.
	bits, rsaSup := c.fw.rsaSupport(s.alg)
	switch {
	case rsaSup == featureSupported:
		s.key, err = rsa.GenerateKey(rand.Reader, bits)
	case rsaSup == featureUnsupported:
		return nil, swIncorrectData, nil
	case s.alg == algECCP256:
		s.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case s.alg == algECCP384:
		s.key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case s.alg == algEd25519 && c.fw.ed25519:
		_, s.key, err = ed25519.GenerateKey(rand.Reader)
	case s.alg == algX25519 && c.fw.x25519:
		s.key, err = ecdh.X25519().GenerateKey(rand.Reader)
	case s.alg == algMLDSA44 && c.fw.mldsa:
		s.key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case s.alg == algMLDSA65 && c.fw.mldsa:
		s.key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case s.alg == algMLDSA87 && c.fw.mldsa:
		s.key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case s.alg == algEd25519, s.alg == algX25519, s.alg == algMLDSA44, s.alg == algMLDSA65, s.alg == algMLDSA87:
		return nil, swIncorrectData, nil
	case (s.alg == algMLKEM768 || s.alg == algMLKEM1024) && c.fw.mlkem == featureUnsupported:
		return nil, swIncorrectData, nil
	default:
		return nil, 0, notModeled("key generation with algorithm %#02x on firmware %v", s.alg, c.fw)
	}
	if err != nil {
		return nil, 0, err
	}
	c.clearTouchCache(p2)
	c.slots[p2] = s
	return encodeTLV(0x7f49, publicKeyData(s.key.Public())), swOK, nil
}

// defaultPolicies returns the default PIN and touch policies for slot when
// omitted during key generation, or (0, 0) if unmodeled.
func (f *Firmware) defaultPolicies(slot byte) (pin, touch byte) {
	switch slot {
	case 0x9a, 0x9d, 0x82, 0x85:
		return pinPolicyOnce, touchPolicyNever
	case 0x9c:
		return pinPolicyAlways, touchPolicyNever
	case 0x9e:
		if f.pinPolicyNever {
			return pinPolicyNever, touchPolicyNever
		}
		return pinPolicyOnce, touchPolicyNever
	}
	return 0, 0
}

func (c *Card) getData(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if len(data) < 2 || data[0] != 0x5c {
		return nil, 0, notModeled("GET DATA with data %x", data)
	}
	tag := data[2:]
	switch {
	// With Firmware.framing, hardware answers "not found" for other
	// parameters (before checking the PIN of a protected object), for BER
	// long-form selector lengths, and for truncated selectors.
	case p1 != 0x3f || p2 != 0xff, data[1] >= 0x80, len(tag) < int(data[1]):
		return c.framingStatus(swFileNotFound, "GET DATA with parameters %#02x %#02x and data %x", p1, p2, data)
	case len(tag) > int(data[1]):
		return nil, 0, notModeled("GET DATA with data %x", data)
	case bytes.Equal(tag, []byte{0x7e}):
		return discoveryObject, swOK, nil
	case bytes.Equal(tag, []byte{0x7f, 0x61}):
		// The Biometric Information Templates Group Template is not stored.
		return c.framingStatus(swFileNotFound, "GET DATA of 7F61")
	case len(tag) != 3:
		return nil, 0, notModeled("GET DATA with data %x", data)
	}
	id := uint32(tag[0])<<16 | uint32(tag[1])<<8 | uint32(tag[2])
	if id == objectAttestation {
		return encodeTLV(0x53, c.attestObjectValue()), swOK, nil
	}
	if pinProtected[id] && c.verifiedPINBlocked() {
		return nil, 0, notModeled("GET DATA of %06x after a verified PIN became blocked", id)
	}
	if pinProtected[id] && !c.pinVerified {
		return nil, swSecurityStatus, nil
	}
	if pinProtected[id] && !c.fipsApproved() {
		return nil, swConditionsNotMet, nil
	}
	obj, ok := c.objects[id]
	if !ok {
		return nil, swFileNotFound, nil
	}
	return encodeTLV(0x53, obj), swOK, nil
}

func (c *Card) putData(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0x3f || p2 != 0xff || len(data) < 5 || data[0] != 0x5c || data[1] != 0x03 {
		return nil, 0, notModeled("PUT DATA with parameters %#02x %#02x and data %x", p1, p2, data)
	}
	id := uint32(data[2])<<16 | uint32(data[3])<<8 | uint32(data[4])
	if !c.managementAuth {
		return nil, swSecurityStatus, nil
	}
	if id == objectAttestation {
		return nil, 0, notModeled("PUT DATA of the attestation certificate")
	}
	objs, err := parseTLVs(data[5:])
	if err != nil || len(objs) != 1 || objs[0].tag != 0x53 {
		return nil, swIncorrectData, nil
	}
	value := objs[0].value

	// Overwriting an object appends the new value at the end of storage and
	// shifts subsequent objects down.
	old, replaces := c.objects[id]
	at := slices.Index(c.objectOrder, id)
	if replaces && c.crashedObjects {
		return nil, 0, notModeled("PUT DATA of object %06x, which is on the card, after a crash", id)
	}
	if replaces && c.fw.fragileObject > 0 {
		for _, later := range c.objectOrder[at+1:] {
			if len(c.objects[later]) <= c.fw.fragileObject {
				continue
			}
			// Trigger the modeled fragileObject crash bug (see ErrCrashed).
			c.deleteObject(id, at)
			c.crashedObjects = true
			return nil, 0, c.crash("PUT DATA of object %06x (%d bytes), which has object %06x (%d bytes) after it, on firmware %v",
				id, len(old), later, len(c.objects[later]), c.fw)
		}
	}
	if len(value) == 0 {
		if replaces {
			c.deleteObject(id, at)
		}
		return nil, swOK, nil
	}
	used := objectSize(c.attestObjectValue())
	for _, obj := range c.objects {
		used += objectSize(obj)
	}
	if replaces {
		used -= objectSize(old)
	}
	if used+objectSize(value) > c.fw.storage {
		// Real hardware deletes the object that a refused overwrite replaces.
		if replaces {
			c.deleteObject(id, at)
		}
		return nil, swNotEnoughMemory, nil
	}
	if replaces {
		c.objectOrder = slices.Delete(c.objectOrder, at, at+1)
	}
	c.objects[id] = bytes.Clone(value)
	c.objectOrder = append(c.objectOrder, id)
	return nil, swOK, nil
}

// deleteObject removes the stored object id, found at index at of
// c.objectOrder.
func (c *Card) deleteObject(id uint32, at int) {
	delete(c.objects, id)
	c.objectOrder = slices.Delete(c.objectOrder, at, at+1)
}

// objectSize returns the storage bytes consumed by a data object, including
// the 7-byte on-card header overhead.
func objectSize(value []byte) int {
	return 7 + len(encodeTLV(0x53, value))
}

func (c *Card) getMetadata(p1, p2 byte) ([]byte, uint16, error) {
	// With Firmware.framing, hardware ignores P1.
	if p1 != 0x00 && c.fw.framing != featureSupported {
		return nil, 0, notModeled("GET METADATA with parameter %#02x on firmware %v", p1, c.fw)
	}
	if (p2 == keyPIN || p2 == keyPUK) && c.customRetries {
		// Hardware (C.set_pin_retries) was measured reporting the new retry
		// limits only through VERIFY and CHANGE REFERENCE DATA.
		return nil, 0, notModeled("GET METADATA of %#02x after SET PIN RETRIES", p2)
	}
	flag := func(b bool) []byte {
		if b {
			return []byte{0x01}
		}
		return []byte{0x00}
	}
	slotData := func(s *slot, pub crypto.PublicKey) []byte {
		var out []byte
		out = append(out, encodeTLV(0x01, []byte{s.alg})...)
		out = append(out, encodeTLV(0x02, []byte{s.pinPolicy, s.touchPolicy})...)
		out = append(out, encodeTLV(0x03, []byte{s.origin})...)
		return append(out, encodeTLV(0x04, publicKeyData(pub))...)
	}
	var out []byte
	switch {
	case p2 == keyManagement:
		out = append(out, encodeTLV(0x01, []byte{c.managementAlg})...)
		out = append(out, encodeTLV(0x02, []byte{0x00, touchPolicyNever})...)
		out = append(out, encodeTLV(0x05, flag(c.managementKeyIsDefault()))...)
	case p2 == keyPIN:
		out = append(out, encodeTLV(0x01, []byte{0xff})...)
		out = append(out, encodeTLV(0x05, flag(c.pin == defaultPIN))...)
		out = append(out, encodeTLV(0x06, []byte{byte(c.pinMaxTries), byte(c.pinTries)})...)
	case p2 == keyPUK:
		out = append(out, encodeTLV(0x01, []byte{0xff})...)
		out = append(out, encodeTLV(0x05, flag(c.puk == defaultPUK))...)
		out = append(out, encodeTLV(0x06, []byte{byte(c.pukMaxTries), byte(c.pukTries)})...)
	case p2 == keyAttestation:
		out = slotData(&slot{
			alg:         algRSA2048,
			pinPolicy:   pinPolicyOnce,
			touchPolicy: touchPolicyNever,
			origin:      originImported,
		}, attestationKey().Public())
	case validSlot(p2):
		s := c.slots[p2]
		if s == nil {
			return nil, swReferenceDataMissing, nil
		}
		if s.moved {
			return nil, 0, notModeled("GET METADATA of a moved key in slot %#02x", p2)
		}
		if _, ok := s.key.(*rsa.PrivateKey); ok {
			// Hardware (A.metadata) was measured reporting RSA metadata only
			// for the attestation key (F9).
			return nil, 0, notModeled("GET METADATA of an RSA key in slot %#02x", p2)
		}
		out = slotData(s, s.key.Public())
	case p2 == 0x00, p2 == 0x96, p2 == 0x99:
		// With Firmware.framing, hardware answers for these references that
		// are not keys like for an empty slot.
		return c.framingStatus(swReferenceDataMissing, "GET METADATA of %#02x", p2)
	default:
		return nil, 0, notModeled("GET METADATA of %#02x", p2)
	}
	return out, swOK, nil
}

func (c *Card) setManagementKey(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if p1 != 0xff || p2 != 0xff || len(data) < 3 || data[1] != keyManagement || int(data[2]) != len(data)-3 {
		return nil, 0, notModeled("SET MANAGEMENT KEY with parameters %#02x %#02x and data %x", p1, p2, data)
	}
	if !c.managementAuth {
		return nil, swSecurityStatus, nil
	}
	alg, key := data[0], data[3:]
	switch {
	case alg == alg3DES && len(key) == 24:
		if !c.fw.tdesManagementKey {
			return nil, swIncorrectData, nil
		}
	case alg == alg3DES && len(key) == 16:
		return nil, swIncorrectData, nil
	case alg == algAES128 && len(key) == 16, alg == algAES192 && len(key) == 24, alg == algAES256 && len(key) == 32:
		if !c.fw.aesManagementKey {
			return nil, swIncorrectData, nil
		}
	default:
		return nil, 0, notModeled("management key of algorithm %#02x and %d bytes on firmware %v", alg, len(key), c.fw)
	}
	c.managementAlg = alg
	c.managementKey = bytes.Clone(key)
	return nil, swOK, nil
}

// Yubico PIV attestation certificate extension OIDs.
var (
	oidFirmwareVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}
	oidSerialNumber    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 7}
	oidKeyPolicy       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	oidFormFactor      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 9}
	oidFIPSMode        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 10}

	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
)

// Device attestation certificate (5FFF01) defaults for firmware that does not
// set its own (see Firmware.attestSubject and Firmware.attestNotBefore).
var (
	attestationNotBefore = time.Date(2016, 3, 14, 0, 0, 0, 0, time.UTC)
	attestationNotAfter  = time.Date(2052, 4, 17, 0, 0, 0, 0, time.UTC)
)

const (
	attestationSubject = "Yubico PIV Attestation"
	attestationIssuer  = "Yubico PIV Root CA Serial 263751"
)

type attestationCA struct {
	cert   *x509.Certificate
	signer crypto.Signer
}

// attestationCAName identifies an ephemeral default attestation root CA.
type attestationCAName struct {
	commonName          string
	notBefore, notAfter time.Time
}

// defaultAttestationCAs caches the ephemeral root CAs, shared across all Cards
// in the process, that sign device attestation certificates when
// WithAttestationCA is not provided.
var defaultAttestationCAs = struct {
	sync.Mutex
	cas map[attestationCAName]attestationCA
}{cas: make(map[attestationCAName]attestationCA)}

// defaultAttestationCAFor returns the ephemeral root CA with common name
// issuerCN and the given validity, generating its RSA-2048 key on first use.
func defaultAttestationCAFor(issuerCN string, notBefore, notAfter time.Time) attestationCA {
	name := attestationCAName{commonName: issuerCN, notBefore: notBefore, notAfter: notAfter}
	defaultAttestationCAs.Lock()
	defer defaultAttestationCAs.Unlock()
	if ca, ok := defaultAttestationCAs.cas[name]; ok {
		return ca
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	serial := make([]byte, 8)
	rand.Read(serial)
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: issuerCN},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	ca := attestationCA{cert: cert, signer: key}
	defaultAttestationCAs.cas[name] = ca
	return ca
}

// initAttestation creates the device attestation certificate (5FFF01), signed
// by root/signer (or by the firmware's default CA if both are nil).
func (c *Card) initAttestation(root *x509.Certificate, signer crypto.Signer) {
	if (root == nil) != (signer == nil) {
		panic("fakeyk: WithAttestationCA requires both root certificate and signer")
	}
	notBefore := cmp.Or(c.fw.attestNotBefore, attestationNotBefore)
	notAfter := cmp.Or(c.fw.attestNotAfter, attestationNotAfter)
	if root == nil {
		ca := defaultAttestationCAFor(cmp.Or(c.fw.attestIssuer, attestationIssuer), notBefore, notAfter)
		root, signer = ca.cert, ca.signer
	}
	// Real device certificates have a 64-bit serial number with its high bit
	// set, which DER encodes in 9 bytes (a 00 sign byte and 8 bytes), as in
	// the measured 761-byte 5.7.4 device certificate.
	serial := make([]byte, 8)
	rand.Read(serial)
	serial[0] |= 0x80
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: cmp.Or(c.fw.attestSubject, attestationSubject)},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		ExtraExtensions: []pkix.Extension{
			{Id: oidFirmwareVersion, Value: c.fw.reported()},
		},
	}
	// Real hardware places the FIPS mode extension before BasicConstraints.
	if len(c.fw.fipsOID) > 0 {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidFIPSMode, Value: c.fw.fipsOID})
	}
	if c.fw.attestationCA {
		// CA:TRUE, pathlen:0
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id: oidBasicConstraints, Critical: true, Value: []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00},
		})
	}
	// Clear SubjectKeyId on a shallow copy so x509.CreateCertificate does not
	// inject an AuthorityKeyId extension into 5FFF01 (preserving baseline cert
	// structure and storage accounting).
	parent := *root
	parent.SubjectKeyId = nil
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &parent, attestationKey().Public(), signer)
	if err != nil {
		panic(err)
	}
	if c.fw.attestOmitSigAlgNull {
		if der, err = omitRSASigAlgNull(der, signer); err != nil {
			panic(err)
		}
	}
	c.attestRoot = root
	c.attestCert = der
}

// oidSHA256WithRSA identifies the sha256WithRSAEncryption signature algorithm.
var oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}

// omitRSASigAlgNull re-encodes certificate der without the ASN.1 NULL
// parameters of its TBSCertificate and outer sha256WithRSAEncryption
// algorithm identifiers, and re-signs it with signer (see
// Firmware.attestOmitSigAlgNull). Certificates with other signature
// algorithms are returned unchanged.
func omitRSASigAlgNull(der []byte, signer crypto.Signer) ([]byte, error) {
	var cert struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &cert); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, errors.New("fakeyk: trailing data after certificate")
	}
	if !cert.SigAlg.Algorithm.Equal(oidSHA256WithRSA) {
		return der, nil
	}
	var tbs struct {
		Version            asn1.RawValue `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Issuer             asn1.RawValue
		Validity           asn1.RawValue
		Subject            asn1.RawValue
		PublicKey          asn1.RawValue
		Extensions         asn1.RawValue `asn1:"optional,explicit,tag:3"`
	}
	if rest, err := asn1.Unmarshal(cert.TBS.FullBytes, &tbs); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, errors.New("fakeyk: trailing data after TBSCertificate")
	}
	tbs.SignatureAlgorithm.Parameters = asn1.RawValue{}
	cert.SigAlg.Parameters = asn1.RawValue{}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(tbsDER)
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	cert.TBS = asn1.RawValue{FullBytes: tbsDER}
	cert.Sig = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}
	return asn1.Marshal(cert)
}

// attestObjectValue returns the value of the device attestation certificate
// object (5FFF01): the certificate container 70{cert}, followed with
// Firmware.attestContainerFull by uncompressed certificate info 71{00} and an
// empty error detection code FE{}.
func (c *Card) attestObjectValue() []byte {
	cert := encodeTLV(0x70, c.attestCert)
	if !c.fw.attestContainerFull {
		return cert
	}
	return slices.Concat(cert, encodeTLV(0x71, []byte{0x00}), encodeTLV(0xfe, nil))
}

// attest generates an attestation certificate for the key in slot p1, signed
// by the card's attestation key.
func (c *Card) attest(p1, p2 byte) ([]byte, uint16, error) {
	if p2 != 0x00 || !validSlot(p1) {
		return nil, 0, notModeled("ATTEST with parameters %#02x %#02x", p1, p2)
	}
	s := c.slots[p1]
	if s == nil {
		return nil, swIncorrectData, nil
	}
	if s.moved {
		return nil, 0, notModeled("attestation of a moved key in slot %#02x", p1)
	}
	switch s.key.(type) {
	case *mldsa.PrivateKey:
		return nil, 0, notModeled("attestation of an ML-DSA key")
	case *rsa.PrivateKey:
		return nil, 0, notModeled("attestation of an RSA key")
	}
	if s.origin == originImported {
		return nil, 0, notModeled("attestation of an imported key")
	}
	serialNumber, err := asn1.Marshal(int64(c.serial))
	if err != nil {
		return nil, 0, err
	}
	parent, err := x509.ParseCertificate(c.attestCert)
	if err != nil {
		return nil, 0, err
	}
	// Slot certificates have a 16-byte serial number starting with 01, and
	// copy the validity of the device attestation certificate.
	certSerial := make([]byte, 16)
	rand.Read(certSerial)
	certSerial[0] = 0x01
	tmpl := &x509.Certificate{
		SerialNumber:       new(big.Int).SetBytes(certSerial),
		Subject:            pkix.Name{CommonName: fmt.Sprintf("YubiKey PIV Attestation %02x", p1)},
		NotBefore:          parent.NotBefore,
		NotAfter:           parent.NotAfter,
		SignatureAlgorithm: x509.SHA256WithRSA,
		ExtraExtensions: []pkix.Extension{
			{Id: oidFirmwareVersion, Value: c.fw.reported()},
			{Id: oidSerialNumber, Value: serialNumber},
			{Id: oidKeyPolicy, Value: []byte{s.pinPolicy, s.touchPolicy}},
		},
	}
	if c.fw.formFactor != 0 {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidFormFactor, Value: []byte{c.fw.formFactor}})
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, s.key.Public(), attestationKey())
	if err != nil {
		return nil, 0, err
	}
	return der, swOK, nil
}
