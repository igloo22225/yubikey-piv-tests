package fakeyk

import (
	"crypto/ecdh"
	"crypto/ecdsa"
)

// ecdhAgreement handles GENERAL AUTHENTICATE key agreement with the key in
// slot s (key reference key), where peer is the value of tag 85: an
// uncompressed P-256 or P-384 point, or an X25519 u-coordinate. The response
// is 7C{82 <shared secret>}.
//
// Hardware was measured only with valid peer keys, so a peer key that
// crypto/ecdh rejects (wrong length, compressed, off-curve, or low-order)
// returns ErrNotModeled. Like every unmodeled input, it is rejected before
// the touch and PIN checks.
func (c *Card) ecdhAgreement(key byte, s *slot, peer []byte) ([]byte, uint16, error) {
	switch c.fw.ecdh {
	case featureSupported:
	case featureUnsupported:
		return nil, swIncorrectData, nil
	default:
		return nil, 0, notModeled("key agreement on firmware %v", c.fw)
	}

	var priv *ecdh.PrivateKey
	switch k := s.key.(type) {
	case *ecdsa.PrivateKey:
		var err error
		if priv, err = k.ECDH(); err != nil {
			return nil, 0, err
		}
	case *ecdh.PrivateKey:
		priv = k
	default:
		return nil, 0, notModeled("key agreement with %T", s.key)
	}
	pub, err := priv.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, 0, notModeled("key agreement with an invalid %d-byte peer public key", len(peer))
	}
	// crypto/ecdh rejects low-order X25519 points only when computing the
	// secret, so compute it before authorizing.
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, 0, notModeled("key agreement with a low-order peer public key")
	}

	if sw, err := c.authorizeKeyOp(key, s); err != nil || sw != swOK {
		return nil, sw, err
	}
	return encodeTLV(0x7c, encodeTLV(0x82, secret)), swOK, nil
}
