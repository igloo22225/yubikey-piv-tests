package collect

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Only the four standard key slots and the twenty retired key-management
// slots. The management and factory attestation keys are never pool members.
var residentSlots = [...]byte{
	0x9a, 0x9c, 0x9d, 0x9e,
	0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
	0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
}

func residentProbes() []Probe {
	run := func(test lifeTest) func(*Session) {
		return func(s *Session) {
			if err := test(lifeCard{s}); errors.Is(err, errors.ErrUnsupported) {
				s.Unsupported(err.Error())
			} else if err != nil {
				s.Fail(err.Error())
			}
		}
	}
	return []Probe{
		{ID: "E.resident_slots", Group: "E", Mutates: true, Slow: true, Run: run(func(c lifeCard) error { return residentMeasure(c, []byte{pivtest.AlgECCP256}) })},
		{ID: "G.resident_rsa_capacity", Group: "G", Mutates: true, Slow: true, Run: run(residentRSACapacity)},
		{ID: "E.slot_objects", Group: "E", Mutates: true, Slow: true, Run: run(residentSlotObjects)},
	}
}

type residentPublicKey interface{ Equal(crypto.PublicKey) bool }

func residentRSACapacity(c lifeCard) error {
	return residentMeasure(c, []byte{0x16, 0x05, 0x07}) // RSA-4096, RSA-3072, RSA-2048
}

func residentPopulate(c lifeCard, algs []byte) ([]residentPublicKey, byte, error) {
	if err := c.provision(); err != nil {
		return nil, 0, err
	}
	var keys []residentPublicKey // GENERATE responses, retained in slot order, never re-read
	for len(keys) < len(residentSlots) {
		slot, alg := residentSlots[len(keys)], algs[0]
		if c.Notice != nil {
			c.Notice(fmt.Sprintf("Generating resident key %d/%d in slot %02x (algorithm %02x)", len(keys)+1, len(residentSlots), slot, alg))
		}
		pub, err := residentGenerate(c, slot, alg)
		// Only an explicit GENERATE rejection on the first slot permits a
		// smaller RSA size. Never mix sizes or downgrade after a pool fills.
		var refused pivtest.SWError
		if len(keys) == 0 && deviceResidentRSA(alg) && c.result.Status == "ok" && errors.Is(err, errors.ErrUnsupported) && errors.As(err, &refused) {
			c.Fact(fmt.Sprintf("rsa_%d_generate_refusal_sw", deviceRSASize(alg)*8), fmt.Sprintf("%04x", uint16(refused)))
			if len(algs) > 1 {
				algs = algs[1:]
				continue
			}
		}
		if err != nil {
			return nil, 0, fmt.Errorf("generate slot %02x algorithm %02x: %w", slot, alg, err)
		}
		for j, prior := range keys {
			if pub.Equal(prior) {
				return nil, 0, fmt.Errorf("slots %02x and %02x returned the same public key", residentSlots[j], slot)
			}
		}
		keys = append(keys, pub)
		c.Fact("distinct_generated_keys", len(keys))
		if len(keys) == 1 {
			if alg == pivtest.AlgECCP256 {
				c.Fact("public_key_algorithm", "ECDSA")
				c.Fact("curve", "P-256")
			} else {
				c.Fact("public_key_algorithm", "RSA")
				c.Fact("modulus_bits", deviceRSASize(alg)*8)
				c.Fact("public_exponent", 65537)
			}
		}
	}
	return keys, algs[0], nil
}

func residentMeasure(c lifeCard, algs []byte) error {
	keys, alg, err := residentPopulate(c, algs)
	if err != nil {
		return err
	}
	if err := residentVerify(c, alg, keys, "before_storage"); err != nil {
		return err
	}
	c.Fact("distinct_resident_keys", len(keys))
	if c.Notice != nil {
		c.Notice("Measuring object capacity with all 24 verified keys resident")
	}
	storageCapacityWithKey(c.Session, []byte(lifeMgmt[:24]))
	if c.result.Status != "ok" {
		return nil // capacity stopped; do not continue on an uncertain handle
	}
	if err := residentVerify(c, alg, keys, "after_storage"); err != nil {
		return err
	}
	if alg == pivtest.AlgECCP256 {
		return residentAttest(c, keys)
	}
	return nil
}

func residentAttest(c lifeCard, keys []residentPublicKey) error {
	issuer, err := c.issuerCert()
	if errors.Is(err, pivtest.ErrNotFound) {
		return fmt.Errorf("%w: no device attestation certificate", errors.ErrUnsupported)
	}
	if err != nil {
		return err
	}
	for i, pub := range keys {
		slot := residentSlots[i]
		prefix := fmt.Sprintf("slot_%02x", slot)
		cert, err := c.at(prefix + ".attest").Attest(slot)
		if err != nil {
			return fmt.Errorf("%s attestation: %w", prefix, lifeOptional(err, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported))
		}
		idSlotCertificateFacts(c.Session, slot, prefix+".attest.1", cert)
		if cert.Subject.CommonName != fmt.Sprintf("YubiKey PIV Attestation %02x", slot) || !pub.Equal(cert.PublicKey) {
			return fmt.Errorf("%s: attested subject or key differs from generated slot", prefix)
		}
		var policies []byte
		for _, ext := range cert.Extensions {
			if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}) {
				policies = ext.Value
			}
		}
		if !bytes.Equal(policies, []byte{pivtest.PINPolicyOnce, pivtest.TouchPolicyNever}) {
			return fmt.Errorf("%s: attested policies differ from requested PIN/touch policies", prefix)
		}
		if err := issuer.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
			return fmt.Errorf("%s device attestation signature: %w", prefix, err)
		}
		c.Fact("slot_attestations_verified", i+1)
	}
	for i, pub := range keys {
		slot := residentSlots[i]
		wire := c.wire(fmt.Sprintf("slot_%02x.metadata", slot))
		m, err := pivtest.New(wire).KeyMetadata(slot)
		if i == 0 && c.result.Status == "ok" && wire.lastINS == pivtest.InsGetMetadata && errors.Is(err, errors.ErrUnsupported) {
			// KeyMetadata maps these two SWs to ErrUnsupported. Preserve the
			// observed code, independent of any reported firmware version.
			sw := c.result.Observations[len(c.result.Observations)-1].SW
			if sw == "6a81" || sw == "6d00" {
				c.Fact("metadata_refusal_sw", sw)
				c.Fact("metadata_supported", false)
				return nil
			}
		}
		if err != nil {
			return fmt.Errorf("slot %02x metadata: %w", slot, err)
		}
		if m.Alg != pivtest.AlgECCP256 || !pub.Equal(m.Pub) || m.PINPolicy != pivtest.PINPolicyOnce || m.TouchPolicy != pivtest.TouchPolicyNever {
			return fmt.Errorf("slot %02x: metadata differs from generated key or requested policies", slot)
		}
		c.Fact("metadata_supported", true)
		c.Fact("slot_metadata_verified", i+1)
	}
	return nil
}

// These are opaque synthetic slot/length markers, as in TestAll24Slots, not
// X.509 certificates. Each occupies one short PUT DATA command.
func residentObjectValue(slot byte) []byte {
	return append(fmt.Appendf(nil, "slot %02x:", slot), bytes.Repeat([]byte{slot}, slices.Index(residentSlots[:], slot)+1)...)
}

func residentObjectCommand(slot byte) []byte {
	body := append(storageSelector(pivtest.SlotObjectID(slot)), pivtest.EncodeTLV(0x53, residentObjectValue(slot))...)
	return idShortCommand(0, pivtest.InsPutData, 0x3f, 0xff, body)
}

func residentSlotObjects(c lifeCard) error {
	keys, alg, err := residentPopulate(c, []byte{pivtest.AlgECCP256})
	if err != nil {
		return err
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	for _, slot := range residentSlots {
		prefix := fmt.Sprintf("slot_%02x", slot)
		_, err := c.at(prefix + ".object_empty").GetObject(pivtest.SlotObjectID(slot))
		if err == nil {
			c.Skip(prefix + ": certificate object already present")
			return nil
		}
		if !errors.Is(err, pivtest.ErrNotFound) {
			return fmt.Errorf("%s initial object: %w", prefix, err)
		}
		step := prefix + ".put_object"
		_, sw, err := c.at(step).Transmit(residentObjectCommand(slot))
		if !storageRequireSW(c.Session, step, sw, err, pivtest.SWOK) {
			return nil
		}
	}
	// Only read after all objects have been appended. Cleanup is the runner's
	// isolated reset; no replacement or deletion of older allocations.
	for i, slot := range residentSlots {
		prefix := fmt.Sprintf("slot_%02x", slot)
		got, err := c.at(prefix + ".read_object").GetObject(pivtest.SlotObjectID(slot))
		if err != nil {
			return fmt.Errorf("%s final object: %w", prefix, err)
		}
		if !bytes.Equal(got, residentObjectValue(slot)) {
			return fmt.Errorf("%s: final object differs from fixture", prefix)
		}
		c.Fact(prefix+".object_payload_bytes", len(got))
		c.Fact("simultaneously_verified_objects", i+1)
	}
	if err := residentVerify(c, alg, keys, "after_storage"); err != nil {
		return err
	}
	c.Fact("distinct_resident_keys", len(keys))
	return nil
}

func residentGenerate(c lifeCard, slot, alg byte) (residentPublicKey, error) {
	step := fmt.Sprintf("slot_%02x.generate_%02x", slot, alg)
	if alg == pivtest.AlgECCP256 {
		pub, err := c.generate(step, slot, alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err != nil {
			return nil, err
		}
		return pub.(*ecdsa.PublicKey), nil // pivtest parses and validates the P-256 point
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return nil, err
	}
	body := []byte{0x80, 1, alg, 0xaa, 1, pivtest.PINPolicyOnce, 0xab, 1, pivtest.TouchPolicyNever}
	wire := c.wire(step)
	data, sw, err := pivtest.New(wire).Transmit(idShortCommand(0, pivtest.InsGenerate, 0, slot, pivtest.EncodeTLV(0xac, body)))
	if err != nil {
		return nil, err
	}
	if sw != pivtest.SWOK {
		err = pivtest.SWError(sw)
		if wire.lastINS == pivtest.InsGenerate {
			err = lifeOptional(err, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
		}
		return nil, err
	}
	n, err := lifeField(data, 0x7f49, 0x81)
	if err != nil {
		return nil, err
	}
	e, err := lifeField(data, 0x7f49, 0x82)
	if err != nil {
		return nil, err
	}
	mod := new(big.Int).SetBytes(n)
	if mod.BitLen() != deviceRSASize(alg)*8 || !bytes.Equal(bytes.TrimLeft(e, "\x00"), []byte{1, 0, 1}) {
		return nil, errors.New("unexpected RSA modulus size or exponent")
	}
	return &rsa.PublicKey{N: mod, E: 65537}, nil
}

func residentDigest(slot byte, phase string) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "PIV resident signature fixture: slot %02x %s", slot, phase))
}

func residentVerify(c lifeCard, alg byte, keys []residentPublicKey, phase string) error {
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	for i, pub := range keys {
		slot := residentSlots[i]
		step := fmt.Sprintf("slot_%02x.%s.sign", slot, phase)
		var err error
		switch pub := pub.(type) {
		case *ecdsa.PublicKey:
			digest := residentDigest(slot, phase)
			_, err = c.at(step).Sign(slot, alg, pub, digest[:], "")
		case *rsa.PublicKey:
			em, digest := lifeRSAFixture(pub.Size())
			var sig []byte
			sig, err = c.at(step).Sign(slot, alg, nil, em, "")
			if err == nil {
				err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
			}
		default:
			return fmt.Errorf("%s: unexpected public key type %T", step, pub)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
		c.Fact("signatures_verified_"+phase, i+1)
	}
	return nil
}
