package fakeyk

import (
	"bytes"
	"crypto/cipher"
)

// setPINRetries handles SET PIN RETRIES (INS FA) with p1 PIN tries and p2 PUK
// tries, gated on Firmware.setPINRetries.
//
// Hardware (C.set_pin_retries) was measured with no data, 4 PIN and 5 PUK
// tries, and both the management key and the PIN authenticated (on 5.7.4
// FIPS, with all three credentials changed). Where it is supported, the PIN
// and PUK revert to their factory values with the new retry limits, which
// VERIFY and CHANGE REFERENCE DATA then report; where it is denied, it returns
// SW 6985 and changes nothing. The fake accepts any counts that fit the 4-bit
// retry counter of SW 63Cx (1 through 15). Zero or larger counts, command
// data, missing authentication, a verified PIN that became blocked, any
// factory credential under Firmware.fipsApprovedGate, and later GET METADATA
// of the PIN or PUK fail closed.
func (c *Card) setPINRetries(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	switch c.fw.setPINRetries {
	case featureSupported, featureDenied:
	case featureUnsupported:
		return nil, swInsNotSupported, nil
	default:
		return nil, 0, notModeled("SET PIN RETRIES on firmware %v", c.fw)
	}
	switch {
	case len(data) != 0:
		return nil, 0, notModeled("SET PIN RETRIES with %d bytes of data", len(data))
	case c.verifiedPINBlocked():
		return nil, 0, notModeled("SET PIN RETRIES after a verified PIN became blocked")
	case !c.managementAuth || !c.pinVerified:
		return nil, 0, notModeled("SET PIN RETRIES without both management key and PIN verification")
	case p1 == 0 || p2 == 0 || p1 > 15 || p2 > 15:
		return nil, 0, notModeled("SET PIN RETRIES with counts %d, %d", p1, p2)
	case !c.fipsApproved():
		return nil, 0, notModeled("SET PIN RETRIES with factory credentials on firmware %v", c.fw)
	}
	if c.fw.setPINRetries == featureDenied {
		return nil, swConditionsNotMet, nil
	}
	c.pin, c.puk = defaultPIN, defaultPUK
	c.pinMaxTries, c.pinTries = int(p1), int(p1)
	c.pukMaxTries, c.pukTries = int(p2), int(p2)
	c.customRetries = true
	// Verification of the replaced PIN does not carry over to the factory
	// PIN; this fails closed, as hardware was not observed either way. Its
	// next command was a wrong VERIFY, which clears verification only on
	// firmware with wrongPINForgets, and no PIN status check followed.
	c.pinVerified = false
	c.pinAge = pinStale
	return nil, swOK, nil
}

// completeOneWayAuth handles step 2 of one-way management key authentication
// (7C{82 response}), gated on Firmware.oneWayMgmtAuth: response is the host's
// encryption with block, the cipher of the current management key, of
// challenge, the challenge returned by the immediately preceding command (nil
// if there is none).
//
// Hardware (D.one_way) was measured only answering a pending challenge
// correctly, which authenticates with an empty 9000. Every other case fails
// closed.
func (c *Card) completeOneWayAuth(block cipher.Block, challenge, response []byte) ([]byte, uint16, error) {
	switch c.fw.oneWayMgmtAuth {
	case featureSupported:
	case featureUnsupported:
		return nil, swIncorrectData, nil
	default:
		return nil, 0, notModeled("one-way management key authentication on firmware %v", c.fw)
	}
	if challenge == nil || len(response) != block.BlockSize() {
		return nil, 0, notModeled("one-way management key authentication without matching challenge")
	}
	want := make([]byte, block.BlockSize())
	block.Encrypt(want, challenge)
	if !bytes.Equal(response, want) {
		return nil, 0, notModeled("one-way management key authentication with a wrong response")
	}
	c.managementAuth = true
	return nil, swOK, nil
}
