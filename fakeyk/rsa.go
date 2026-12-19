package fakeyk

import (
	"crypto/rsa"
	"math/big"
)

// signRSA handles GENERAL AUTHENTICATE with the RSA key k in slot s (key
// reference key), where msg is the value of tag 81. The card applies the raw
// RSA private key operation to msg, a block of exactly the modulus size, and
// returns 7C{82 <result>} with the result left-padded to the modulus size.
//
// Hardware was measured only with modulus-sized PKCS #1 v1.5 signature
// blocks, not with inputs of another length or not below the modulus, so
// those fail closed.
func (c *Card) signRSA(key byte, s *slot, k *rsa.PrivateKey, msg []byte) ([]byte, uint16, error) {
	size := k.Size()
	if len(msg) != size {
		return nil, 0, notModeled("RSA-%d private key operation with %d bytes", k.N.BitLen(), len(msg))
	}
	m := new(big.Int).SetBytes(msg)
	if m.Cmp(k.N) >= 0 {
		return nil, 0, notModeled("RSA-%d private key operation with an input not below the modulus", k.N.BitLen())
	}
	if sw, err := c.authorizeKeyOp(key, s); err != nil || sw != swOK {
		return nil, sw, err
	}
	out := new(big.Int).Exp(m, k.D, k.N).FillBytes(make([]byte, size))
	return encodeTLV(0x7c, encodeTLV(0x82, out)), swOK, nil
}
