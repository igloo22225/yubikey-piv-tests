package collect

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

func (c lifeCard) generate(step string, slot, alg, pin, touch byte) (crypto.PublicKey, error) {
	wire := c.wire(step)
	pub, err := pivtest.New(wire).GenerateKey([]byte(lifeMgmt[:24]), slot, alg, pin, touch)
	if err != nil {
		// An algorithm/policy combination may be unsupported; an error in
		// the preceding management authentication or response parsing is not
		// evidence about that combination.
		if wire.lastINS == pivtest.InsGenerate {
			err = lifeOptional(err, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
		}
		return nil, fmt.Errorf("%s (slot %02x, alg %02x): %w", step, slot, alg, err)
	}
	return pub, nil
}

func lifeSignature(c lifeCard, alg, pin, touch byte) error {
	if err := c.provision(); err != nil {
		return err
	}
	const slot = pivtest.SlotSignature
	pub, err := c.generate("generate", slot, alg, pin, touch)
	if err != nil {
		return err
	}
	if touch == pivtest.TouchPolicyAlways {
		c.Fact("requested_touch_policy", "always")
		c.Fact("physical_touches", "unknown")
	}
	for i := 1; i <= 2; i++ {
		msg := []byte(fmt.Sprintf("PIV synthetic signature fixture %d", i))
		var ctx string
		switch alg {
		case pivtest.AlgECCP256:
			digest := sha256.Sum256(msg)
			msg = digest[:]
		case pivtest.AlgECCP384:
			digest := sha512.Sum384(msg)
			msg = digest[:]
		case pivtest.AlgMLDSA44, pivtest.AlgMLDSA65, pivtest.AlgMLDSA87:
			if i == 2 {
				ctx = "PIV conformance"
			}
		}
		if i == 1 || pin == pivtest.PINPolicyAlways {
			if err := c.at(fmt.Sprintf("verify_pin_%d", i)).VerifyPIN(lifePIN); err != nil {
				return err
			}
		}
		if _, err := c.at(fmt.Sprintf("sign_%d", i)).Sign(slot, alg, pub, msg, ctx); err != nil {
			return err
		}
		c.Fact("signatures_verified", i)
	}
	return nil
}

// Use a normal host-generated peer and the card's advertised public key.
// A successful status alone does not establish key agreement interoperability.
func lifeAgree(c lifeCard, alg byte) error {
	if err := c.provision(); err != nil {
		return err
	}
	const slot = pivtest.SlotKeyManagement
	pub, err := c.generate("generate", slot, alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return err
	}
	var cardPub *ecdh.PublicKey
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		cardPub, err = k.ECDH()
	case *ecdh.PublicKey:
		cardPub = k
	default:
		return fmt.Errorf("unexpected key agreement public key %T", pub)
	}
	if err != nil {
		return err
	}
	peer, err := cardPub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	want, err := peer.ECDH(cardPub)
	if err != nil {
		return err
	}
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	body := append(pivtest.EncodeTLV(0x82, nil), pivtest.EncodeTLV(0x85, peer.PublicKey().Bytes())...)
	data, err := c.cmd("agree", pivtest.InsAuthenticate, alg, slot, pivtest.EncodeTLV(0x7c, body))
	if err != nil {
		return lifeOptional(err, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	got, err := lifeField(data, 0x7c, 0x82)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, got) {
		return errors.New("card and host ECDH shared secrets differ")
	}
	c.Fact("agreement_verified", true)
	c.Fact("shared_secret_bytes", len(got))
	return nil
}

// lifeRSAFixture returns the single approved EMSA-PKCS1-v1_5/SHA-256 message
// (RFC 8017 §9.2) for a modulus of size bytes; em is nil if it cannot fit.
func lifeRSAFixture(size int) (em []byte, digest [32]byte) {
	digest = sha256.Sum256([]byte("PIV synthetic RSA signature fixture"))
	const digestInfoPrefix = "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
	if size < len(digestInfoPrefix)+len(digest)+11 {
		return nil, digest
	}
	em = bytes.Repeat([]byte{0xff}, size)
	em[0], em[1] = 0, 1
	delim := size - len(digest) - len(digestInfoPrefix) - 1
	em[delim] = 0
	copy(em[delim+1:], digestInfoPrefix)
	copy(em[size-len(digest):], digest[:])
	return em, digest
}

// YubiKey RSA GENERAL AUTHENTICATE expects a complete, already encoded message.
func lifeRSA(c lifeCard, bits int, alg byte) error {
	if err := c.provision(); err != nil {
		return err
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	const slot = pivtest.SlotSignature
	body := []byte{0x80, 1, alg, 0xaa, 1, pivtest.PINPolicyAlways, 0xab, 1, pivtest.TouchPolicyNever}
	data, err := c.cmd("generate", pivtest.InsGenerate, 0, slot, pivtest.EncodeTLV(0xac, body))
	if err != nil {
		return lifeOptional(err, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	n, err := lifeField(data, 0x7f49, 0x81)
	if err != nil {
		return err
	}
	e, err := lifeField(data, 0x7f49, 0x82)
	if err != nil {
		return err
	}
	exp := new(big.Int).SetBytes(e)
	mod := new(big.Int).SetBytes(n)
	if mod.BitLen() != bits || !exp.IsInt64() || exp.Int64() != 65537 {
		return fmt.Errorf("unexpected RSA public key: modulus %d bits, exponent %x", mod.BitLen(), e)
	}
	pub := rsa.PublicKey{N: mod, E: int(exp.Int64())}
	em, digest := lifeRSAFixture(pub.Size())
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	sig, err := c.at("sign").Sign(slot, alg, nil, em, "")
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(&pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("RSA signature verification: %w", err)
	}
	c.Fact("modulus_bits", bits)
	c.Fact("public_exponent", pub.E)
	c.Fact("signature_verified", true)
	return nil
}
