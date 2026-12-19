package fakeyk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
)

// deleteKey is the MOVE KEY destination (P1) that deletes the source key.
const deleteKey = 0xff

// importKey handles IMPORT ASYMMETRIC KEY (INS FE) of a key of algorithm p1
// into slot p2, gated on Firmware.importKey.
//
// Only the measured import is modeled: a P-256 private scalar (06) followed by
// explicit PIN (AA) and touch (AB) policies. Other algorithms, other templates,
// and import under the FIPS factory-credential gate fail with ErrNotModeled.
func (c *Card) importKey(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	switch c.fw.importKey {
	case featureSupported:
	case featureUnsupported:
		return nil, swInsNotSupported, nil
	default:
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY on firmware %v", c.fw)
	}
	if !validSlot(p2) {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY in %#02x", p2)
	}
	if !c.managementAuth {
		return nil, swSecurityStatus, nil
	}
	if !c.fipsApproved() {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY with factory credentials on firmware %v", c.fw)
	}
	if p1 != algECCP256 {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY with algorithm %#02x", p1)
	}
	objs, err := parseTLVs(data)
	if err != nil || len(objs) != 3 || objs[0].tag != 0x06 || objs[1].tag != 0xaa || objs[2].tag != 0xab {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY without exactly a scalar (06), a PIN policy (AA), and a touch policy (AB)")
	}
	scalar, pinPolicy, touchPolicy := objs[0].value, objs[1].value, objs[2].value
	if len(pinPolicy) != 1 || pinPolicy[0] < pinPolicyNever || pinPolicy[0] > pinPolicyAlways ||
		len(touchPolicy) != 1 || touchPolicy[0] < touchPolicyNever || touchPolicy[0] > touchPolicyCached {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY with policies %x and %x", pinPolicy, touchPolicy)
	}
	if pinPolicy[0] == pinPolicyNever && !c.fw.pinPolicyNever {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY with PIN policy never on firmware %v", c.fw)
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, 0, notModeled("IMPORT ASYMMETRIC KEY with an invalid %d-byte P-256 scalar", len(scalar))
	}
	c.clearTouchCache(p2)
	c.slots[p2] = &slot{
		alg:         algECCP256,
		pinPolicy:   pinPolicy[0],
		touchPolicy: touchPolicy[0],
		origin:      originImported,
		key:         key,
	}
	return nil, swOK, nil
}

// moveDeleteKey handles MOVE KEY (INS F6) from slot p2 to slot p1, and DELETE
// KEY of slot p2 when p1 is FF, gated on Firmware.moveDelete.
//
// Only the measured paths are modeled: moving a key into an empty slot and
// deleting a key, with no certificate stored for either slot. Moving from an
// empty slot, onto an occupied one, or with a stored certificate, and moving
// or deleting under the FIPS factory-credential gate, fail with
// ErrNotModeled. A moved key can sign and be deleted, but its metadata and
// attestation fail closed (see slot.moved).
func (c *Card) moveDeleteKey(p1, p2 byte, data []byte) ([]byte, uint16, error) {
	switch c.fw.moveDelete {
	case featureSupported:
	case featureUnsupported:
		return nil, swInsNotSupported, nil
	default:
		return nil, 0, notModeled("MOVE KEY on firmware %v", c.fw)
	}
	if len(data) != 0 || !validSlot(p2) || (p1 != deleteKey && !validSlot(p1)) {
		return nil, 0, notModeled("MOVE KEY with parameters %#02x %#02x and %d bytes of data", p1, p2, len(data))
	}
	if !c.managementAuth {
		return nil, swSecurityStatus, nil
	}
	if !c.fipsApproved() {
		return nil, 0, notModeled("MOVE KEY with factory credentials on firmware %v", c.fw)
	}
	src := c.slots[p2]
	switch {
	case src == nil:
		return nil, 0, notModeled("MOVE KEY from empty slot %#02x", p2)
	case c.hasCertificate(p2):
		return nil, 0, notModeled("MOVE KEY from slot %#02x with a stored certificate", p2)
	case p1 == deleteKey:
		delete(c.slots, p2)
	case c.slots[p1] != nil:
		return nil, 0, notModeled("MOVE KEY onto occupied slot %#02x", p1)
	case c.hasCertificate(p1):
		return nil, 0, notModeled("MOVE KEY onto slot %#02x with a stored certificate", p1)
	default:
		moved := *src
		moved.moved = true
		c.slots[p1] = &moved
		delete(c.slots, p2)
		c.clearTouchCache(p1)
	}
	c.clearTouchCache(p2)
	return nil, swOK, nil
}

// hasCertificate reports whether the certificate data object of the key in
// slot ref, which must be valid, is stored.
func (c *Card) hasCertificate(ref byte) bool {
	var id uint32
	switch ref {
	case 0x9a:
		id = 0x5fc105
	case 0x9c:
		id = 0x5fc10a
	case 0x9d:
		id = 0x5fc10b
	case 0x9e:
		id = 0x5fc101
	default:
		id = 0x5fc10d + uint32(ref-0x82)
	}
	_, ok := c.objects[id]
	return ok
}
