package collect

import (
	"crypto"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// The beta ML-KEM-768 client uses 7F49/88 for the encapsulation key, 7C/86
// for the ciphertext, and 7C/82 for the result. Use the same template for
// the 1024 candidate, preserving the card's actual GENERATE child layout.
func lifeMLKEM(c lifeCard, alg byte) error {
	const slot = pivtest.SlotKeyManagement
	if err := c.provision(); err != nil {
		return err
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	attrs := []byte{0x80, 1, alg, 0xaa, 1, pivtest.PINPolicyOnce, 0xab, 1, pivtest.TouchPolicyNever}
	data, err := c.cmd("generate", pivtest.InsGenerate, 0, slot, pivtest.EncodeTLV(0xac, attrs))
	if err != nil {
		if errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
			c.Skip(fmt.Sprintf("GENERATE returned 6a80 for algorithm %02x and requested policies; no key to test", alg))
			return nil
		}
		return lifeOptional(err, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	inner, err := lifeField(data, 0x7f49)
	if err != nil {
		return fmt.Errorf("GENERATE response: %w", err)
	}
	children, err := idParseTLVs(inner)
	if err != nil {
		return fmt.Errorf("GENERATE 7f49 children: %w", err)
	}
	c.Fact("generate_7f49_children", idShape(children))
	pub, err := lifeField(inner, 0x88)
	if err != nil {
		return fmt.Errorf("GENERATE succeeded but the encapsulation key field could not be decoded: %w", err)
	}
	var peer crypto.Encapsulator
	switch alg {
	case 0xe6:
		peer, err = mlkem.NewEncapsulationKey768(pub)
	case 0xe7:
		peer, err = mlkem.NewEncapsulationKey1024(pub)
	default:
		return fmt.Errorf("no ML-KEM fixture for %02x", alg)
	}
	if err != nil {
		return fmt.Errorf("parse card's encapsulation key: %w", err)
	}
	secret, ciphertext := peer.Encapsulate()
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	body := append(pivtest.EncodeTLV(0x82, nil), pivtest.EncodeTLV(0x86, ciphertext)...)
	body = pivtest.EncodeTLV(0x7c, body)
	// Preserve the authenticated request as one extended APDU so the guard
	// can inspect the entire template and ciphertext length before forwarding.
	cmd := binary.BigEndian.AppendUint16([]byte{0, pivtest.InsAuthenticate, alg, slot, 0}, uint16(len(body)))
	data, sw, err := idRead(c.Session, "decapsulate", append(cmd, body...))
	if err != nil {
		return err
	}
	if sw != pivtest.SWOK {
		return fmt.Errorf("extended decapsulation APDU returned %04x", sw)
	}
	got, err := lifeField(data, 0x7c, 0x82)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, secret) != 1 {
		return errors.New("ML-KEM card and host shared secrets differ")
	}
	c.Fact("ciphertext_bytes", len(ciphertext))
	c.Fact("shared_secret_bytes", len(got))
	c.Fact("decapsulation_verified", true)
	return nil
}
