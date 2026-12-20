package collect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

func (c lifeCard) issuerCert() (*x509.Certificate, error) {
	obj, err := c.at("read_attestation_certificate").GetObject(0x5fff01)
	if err != nil {
		return nil, err
	}
	der, err := lifeField(obj, 0x70)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func lifeAttest(c lifeCard) error {
	issuer, err := c.issuerCert()
	if errors.Is(err, pivtest.ErrNotFound) {
		return fmt.Errorf("%w: device has no attestation certificate", errors.ErrUnsupported)
	}
	if err != nil {
		return err
	}
	if err := c.provision(); err != nil {
		return err
	}
	const slot = pivtest.SlotAuthentication
	pub, err := c.generate("generate", slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return err
	}
	leaf, err := c.at("attest").Attest(slot)
	if err != nil {
		return lifeOptional(err, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	idSlotCertificateFacts(c.Session, slot, "attest.1", leaf)
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !key.Equal(pub) {
		return errors.New("attestation does not contain the generated key")
	}
	// This tests the leaf signature with the device certificate only. It does
	// not establish a chain to a trusted Yubico root or check its validity dates.
	if err := issuer.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return fmt.Errorf("attestation signature: %w", err)
	}
	c.Fact("device_signature_and_slot_key_verified", true)
	return nil
}

func lifeCert(c lifeCard) error {
	if err := c.provision(); err != nil {
		return err
	}
	const slot = 0x82 // certificate object 5fc10d is a collector fixture
	pub, err := c.generate("generate", slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return err
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Synthetic PIV issuer"}}
	fixture := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Synthetic PIV credential"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, fixture, parent, pub, issuer)
	if err != nil {
		return err
	}
	if err := lifePutCertificate(c, slot, der); err != nil {
		return err
	}
	got, err := c.at("read_certificate").Certificate(slot)
	if err != nil {
		return err
	}
	if !bytes.Equal(got.Raw, der) {
		return errors.New("slot certificate did not round-trip")
	}
	if err := c.at("delete_certificate").DeleteObject([]byte(lifeMgmt[:24]), pivtest.SlotObjectID(slot)); err != nil {
		return err
	}
	if _, err := c.at("read_deleted_certificate").Certificate(slot); !errors.Is(err, pivtest.ErrNotFound) {
		return fmt.Errorf("expected empty certificate object, got %v", err)
	}
	// A certificate object and its private key have independent lifecycles.
	if err := lifeCheckSign(c, "after_certificate_delete", slot, pub.(*ecdsa.PublicKey)); err != nil {
		return err
	}
	c.Fact("certificate_roundtrip_and_independent_deletion_verified", true)
	return nil
}

// Write a normal PIV certificate container with short APDUs (including on
// readers that lack extended APDUs). A continuation must never look like an
// object selector on its own, even if the card forgot the previous fragment.
func lifePutCertificate(c lifeCard, slot byte, der []byte) error {
	id := pivtest.SlotObjectID(slot)
	selector := []byte{0x5c, 3, byte(id >> 16), byte(id >> 8), byte(id)}
	cert := append(pivtest.EncodeTLV(0x70, der), 0x71, 1, 0, 0xfe, 0)
	body := append(selector, pivtest.EncodeTLV(0x53, cert)...)
	if err := c.at("authorize_certificate").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	for i := 1; len(body) > 255; i++ {
		n := 255
		for n > 0 && body[n] == 0x5c {
			n--
		}
		// Keep the entire selector and the outer TLV header together in the
		// first fragment. There is no reason to send an ambiguous fixture.
		if n < 9 {
			return errors.New("no safe short-APDU split in certificate fixture")
		}
		cmd := append([]byte{0x10, pivtest.InsPutData, 0x3f, 0xff, byte(n)}, body[:n]...)
		data, sw, err := c.Exchange(fmt.Sprintf("put_certificate.part_%d", i), cmd)
		if err != nil {
			return err
		}
		if sw != pivtest.SWOK || len(data) != 0 {
			return fmt.Errorf("PUT DATA intermediate response: %04x with %d data bytes", sw, len(data))
		}
		body = body[n:]
	}
	_, err := c.cmd("put_certificate.final", pivtest.InsPutData, 0x3f, 0xff, body)
	return err
}

func lifeDefaultPolicies(c lifeCard) error {
	if err := c.provision(); err != nil {
		return err
	}
	// Exercise each standard slot and two representative retired slots. Do
	// not invoke keys with unknown default touch policies in an unattended run.
	for _, slot := range []byte{0x9a, 0x9c, 0x9d, 0x9e, 0x82, 0x85} {
		prefix := fmt.Sprintf("slot_%02x", slot)
		pub, err := c.generate(prefix+".generate_defaults", slot, pivtest.AlgECCP256, 0, 0)
		if err != nil {
			return err
		}
		m, err := c.at(prefix + ".metadata").KeyMetadata(slot)
		var policy []byte
		var source string
		switch {
		case err == nil:
			if m.Alg != pivtest.AlgECCP256 || !pub.(*ecdsa.PublicKey).Equal(m.Pub) {
				return fmt.Errorf("%s: metadata doesn't match generated key", prefix)
			}
			policy, source = []byte{m.PINPolicy, m.TouchPolicy}, "metadata"
		case errors.Is(err, errors.ErrUnsupported):
			cert, err := c.at(prefix + ".attest").Attest(slot)
			if err != nil {
				return lifeOptional(err, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
			}
			idSlotCertificateFacts(c.Session, slot, prefix+".attest.1", cert)
			if !pub.(*ecdsa.PublicKey).Equal(cert.PublicKey) {
				return fmt.Errorf("%s: attestation doesn't match generated key", prefix)
			}
			for _, ext := range cert.Extensions {
				if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}) {
					policy, source = ext.Value, "attestation"
				}
			}
		default:
			return err
		}
		if len(policy) != 2 || policy[0] == 0 || policy[1] == 0 {
			return fmt.Errorf("%s: missing effective policy", prefix)
		}
		c.Fact(prefix, map[string]any{"source": source, "pin_policy": policy[0], "touch_policy": policy[1]})
	}
	return nil
}

func lifeCheckSign(c lifeCard, label string, slot byte, pub *ecdsa.PublicKey) error {
	if err := c.at(label + ".verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte("PIV slot check: " + label))
	_, err := c.at(label+".sign").Sign(slot, pivtest.AlgECCP256, pub, digest[:], "")
	return err
}

func lifeImport(c lifeCard) error {
	const slot = 0x82
	// Public, fixed synthetic fixture. Its expected public key is derived
	// locally, independent of what the card returns in GET METADATA.
	fixture := sha256.Sum256([]byte("collector public synthetic P-256 private key fixture"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), fixture[:])
	if err != nil {
		return err
	}
	if err := c.provision(); err != nil {
		return err
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	body := pivtest.EncodeTLV(0x06, fixture[:])
	body = append(body, 0xaa, 1, pivtest.PINPolicyOnce, 0xab, 1, pivtest.TouchPolicyNever)
	if _, err := c.cmd("import", 0xfe, pivtest.AlgECCP256, slot, body); err != nil {
		return lifeOptional(err, pivtest.SWInsNotSupported, pivtest.SWFunctionNotSupported)
	}
	if err := lifeCheckSign(c, "imported_key", slot, &key.PublicKey); err != nil {
		return err
	}
	c.Fact("imported_key_signature_verified", true)
	data, err := c.cmd("metadata", pivtest.InsGetMetadata, 0, slot, nil)
	if errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) || errors.Is(err, pivtest.SWError(pivtest.SWFunctionNotSupported)) {
		c.Fact("metadata_supported", false)
		return nil
	}
	if err != nil {
		return err
	}
	origin, err := lifeField(data, 0x03)
	if err != nil {
		return err
	}
	encoded, err := lifeField(data, 0x04, 0x86)
	if err != nil {
		return err
	}
	expected, err := key.PublicKey.Bytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(origin, []byte{2}) || !bytes.Equal(encoded, expected) {
		return errors.New("import metadata origin or public key differs from fixture")
	}
	c.Fact("metadata_origin_and_public_key_verified", true)
	return nil
}

func lifeMoveDelete(c lifeCard) error {
	const src, dst = 0x82, 0x83
	if err := c.provision(); err != nil {
		return err
	}
	pub, err := c.generate("generate_source", src, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return err
	}
	if err := c.at("management_auth_for_move").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	if _, err := c.cmd("move", 0xf6, dst, src, nil); err != nil {
		return lifeOptional(err, pivtest.SWInsNotSupported, pivtest.SWFunctionNotSupported)
	}
	if _, err := c.at("source_after_move").KeyMetadata(src); !errors.Is(err, pivtest.ErrNotFound) {
		return fmt.Errorf("expected empty source after move, got %v", err)
	}
	if err := lifeCheckSign(c, "moved_key", dst, pub.(*ecdsa.PublicKey)); err != nil {
		return err
	}
	c.Fact("moved_key_verified", true)
	if err := c.at("management_auth_for_delete").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	if _, err := c.cmd("delete", 0xf6, 0xff, dst, nil); err != nil {
		return err
	}
	if _, err := c.at("destination_after_delete").KeyMetadata(dst); !errors.Is(err, pivtest.ErrNotFound) {
		return fmt.Errorf("expected empty destination after delete, got %v", err)
	}
	c.Fact("deleted_slot_empty", true)
	return nil
}

func lifeFIPS(c lifeCard) error {
	v, err := c.at("version").Version()
	if err != nil {
		return err
	}
	if v.Major < 5 || v.Major == 5 && v.Minor < 7 {
		c.Skip("factory credential gate applies to 5.7+ FIPS")
		return nil
	}
	cert, err := c.issuerCert()
	if errors.Is(err, pivtest.ErrNotFound) {
		c.Skip("no device attestation certificate to identify a FIPS profile")
		return nil
	}
	if err != nil {
		return err
	}
	fips := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 10}) {
			fips = true
		}
	}
	if !fips {
		c.Skip("device attestation certificate has no FIPS indicator")
		return nil
	}
	const slot = pivtest.SlotAuthentication
	for _, state := range []string{"factory", "pin_changed", "pin_puk_changed"} {
		switch state {
		case "pin_changed":
			err = c.at("change_pin").ChangePIN(pivtest.DefaultPIN, lifePIN)
		case "pin_puk_changed":
			err = c.at("change_puk").ChangePUK(pivtest.DefaultPUK, lifePUK)
		}
		if err != nil {
			return err
		}
		if err := c.at(state + ".mutual").AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
			return err
		}
		body := []byte{0x80, 1, pivtest.AlgECCP256, 0xaa, 1, pivtest.PINPolicyOnce, 0xab, 1, pivtest.TouchPolicyNever}
		_, err = c.cmd(state+".generate", pivtest.InsGenerate, 0, slot, pivtest.EncodeTLV(0xac, body))
		if !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
			return fmt.Errorf("%s: expected GENERATE refusal 6985, got %v", state, err)
		}
		c.Fact(state+"_generation_refused", true)
	}
	if err := c.at("change_management").SetMgmtKey(pivtest.DefaultMgmtKey, []byte(lifeMgmt[:24])); err != nil {
		return err
	}
	pub, err := c.generate("all_changed.generate", slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return err
	}
	if err := lifeCheckSign(c, "all_changed", slot, pub.(*ecdsa.PublicKey)); err != nil {
		return err
	}
	c.Fact("all_changed_generation_and_signature_verified", true)
	// The 5.7 FIPS credential policy rejects restoring the six-byte factory
	// PIN and the prohibited factory PUK as replacement values.
	err = c.at("restore_factory_pin").ChangePIN(lifePIN, pivtest.DefaultPIN)
	if !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
		return fmt.Errorf("expected factory PIN restoration refusal 6985, got %v", err)
	}
	err = c.at("restore_factory_puk").ChangePUK(lifePUK, pivtest.DefaultPUK)
	if !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
		return fmt.Errorf("expected factory PUK restoration refusal 6985, got %v", err)
	}
	if err := c.at("verify_retained_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	if err := c.at("change_retained_puk").ChangePUK(lifePUK, lifeUnblockedPIN); err != nil {
		return err
	}
	c.Fact("factory_credential_restoration_refused", true)
	return nil
}
