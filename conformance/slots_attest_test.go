package conformance_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"testing"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Attestation certificate extensions.
var (
	oidYubicoFirmwareVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}
	oidYubicoSerialNumber    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 7}
	oidYubicoKeyPolicy       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	oidYubicoFormFactor      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 9}
	oidYubicoFIPSMode        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 10}
	oidX509BasicConstraints  = asn1.ObjectIdentifier{2, 5, 29, 19}
)

// objAttestationCert is the data object holding the device attestation
// certificate.
const objAttestationCert uint32 = 0x5fff01

// attestContainerTail follows the certificate TLV (70) in the device
// attestation certificate object of firmware that stores the full container,
// as measured on 5.7.4 FIPS hardware: an uncompressed certificate info TLV
// (71 01 00) and an empty error detection code TLV (FE 00).
var attestContainerTail = []byte{0x71, 0x01, 0x00, 0xfe, 0x00}

// readDeviceAttestCert returns the device attestation certificate and the raw
// object value it was read from: the certificate TLV (70), alone or followed
// by attestContainerTail.
func readDeviceAttestCert(t *testing.T, yk *pivtest.Conn) (*x509.Certificate, []byte) {
	t.Helper()
	obj, err := yk.GetObject(objAttestationCert)
	if err != nil {
		t.Fatalf("GetObject(%06x): %v", objAttestationCert, err)
	}
	tlvs, err := pivtest.ParseTLVs(obj)
	if err != nil || len(tlvs) == 0 || tlvs[0].Tag != 0x70 {
		t.Fatalf("GetObject(%06x) = %x (%v), want a certificate TLV (70) first", objAttestationCert, obj, err)
	}
	certTLV := pivtest.EncodeTLV(0x70, tlvs[0].Value)
	if !bytes.Equal(obj, certTLV) && !bytes.Equal(obj, slices.Concat(certTLV, attestContainerTail)) {
		t.Fatalf("GetObject(%06x) = %x, want a certificate TLV (70), alone or followed by % x", objAttestationCert, obj, attestContainerTail)
	}
	cert, err := x509.ParseCertificate(tlvs[0].Value)
	if err != nil {
		t.Fatalf("parsing %06x: %v", objAttestationCert, err)
	}
	return cert, obj
}

// certSignatureAlgorithms returns the DER of the signature algorithm
// identifiers of cert: the one in its TBSCertificate and the outer one.
func certSignatureAlgorithms(t *testing.T, cert *x509.Certificate) (tbs, outer []byte) {
	t.Helper()
	var c struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm asn1.RawValue
	}
	if _, err := asn1.Unmarshal(cert.Raw, &c); err != nil {
		t.Fatalf("parsing the certificate: %v", err)
	}
	var tbsCert struct {
		Version   int `asn1:"optional,explicit,default:0,tag:0"`
		Serial    asn1.RawValue
		Signature asn1.RawValue
	}
	if _, err := asn1.Unmarshal(cert.RawTBSCertificate, &tbsCert); err != nil {
		t.Fatalf("parsing the TBSCertificate: %v", err)
	}
	return tbsCert.Signature.FullBytes, c.SignatureAlgorithm.FullBytes
}

// sha256WithRSAEncryption algorithm identifiers, with and without the NULL
// parameters.
var (
	algSHA256WithRSA       = []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00}
	algSHA256WithRSANoNULL = []byte{0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}
)

// TestGenerateDefaultPolicies checks the PIN and touch policies a key gets
// when GENERATE ASYMMETRIC KEY PAIR omits both policy tags, and that
// unmodeled policy omissions fail closed.
func TestGenerateDefaultPolicies(t *testing.T) {
	for _, fw := range allFirmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			testGenerateDefaultPolicies(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
		})
	}
}

func testGenerateDefaultPolicies(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	if err := yk.AuthMgmt(testKey); err != nil {
		t.Fatal(err)
	}

	pin9e := pivtest.PINPolicyOnce
	if tg.pinPolicyNever() {
		pin9e = pivtest.PINPolicyNever
	}
	p256 := pivtest.EncodeTLV(0x80, []byte{pivtest.AlgECCP256})
	defaults := []struct{ slot, pinPolicy byte }{
		{pivtest.SlotAuthentication, pivtest.PINPolicyOnce},
		{pivtest.SlotSignature, pivtest.PINPolicyAlways},
		{pivtest.SlotKeyManagement, pivtest.PINPolicyOnce},
		{pivtest.SlotCardAuthentication, pin9e},
		{0x82, pivtest.PINPolicyOnce},
		{0x85, pivtest.PINPolicyOnce},
	}
	pubs := make(map[byte]*ecdsa.PublicKey, len(defaults))
	for _, d := range defaults {
		resp, sw, err := generateWithTemplate(yk, d.slot, p256)
		if err != nil || sw != pivtest.SWOK {
			t.Fatalf("GENERATE(%02x) without policies = %04x, %v", d.slot, sw, err)
		}
		if pubs[d.slot], err = parseGeneratedP256(resp); err != nil {
			t.Fatalf("GENERATE(%02x): %v", d.slot, err)
		}
	}

	for _, d := range defaults {
		pub := pubs[d.slot]
		if tg.atLeast(5, 3) {
			checkP256Metadata(t, yk, d.slot, d.pinPolicy, pivtest.TouchPolicyNever, pub)
		}
		cert, err := yk.Attest(d.slot)
		if err != nil {
			t.Errorf("Attest(%02x): %v", d.slot, err)
			continue
		}
		checkAttestExtension(t, fmt.Sprintf("Attest(%02x)", d.slot), cert, oidYubicoKeyPolicy, []byte{d.pinPolicy, pivtest.TouchPolicyNever})
		if !pub.Equal(cert.PublicKey) {
			t.Errorf("Attest(%02x) public key does not match the generated key", d.slot)
		}
	}

	digest := sha256.Sum256([]byte("default policies"))
	sign := func(slot byte) error {
		_, err := yk.Sign(slot, pivtest.AlgECCP256, pubs[slot], digest[:], "")
		return err
	}
	if verified(t, yk) {
		t.Fatal("PIN verified before any VERIFY")
	}
	err := sign(pivtest.SlotCardAuthentication)
	if tg.pinPolicyNever() && err != nil {
		t.Errorf("Sign(9e) without PIN: %v", err)
	}
	if !tg.pinPolicyNever() && !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("Sign(9e) without PIN: %v, want SW 6982", err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	if err := sign(pivtest.SlotSignature); err != nil {
		t.Errorf("Sign(9c) right after VERIFY: %v", err)
	}
	if err := sign(pivtest.SlotSignature); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Errorf("second Sign(9c) without VERIFY: %v, want SW 6982", err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	if err := sign(pivtest.SlotSignature); err != nil {
		t.Errorf("Sign(9c) right after a second VERIFY: %v", err)
	}
	if err := sign(pivtest.SlotCardAuthentication); err != nil {
		t.Errorf("Sign(9e) with PIN verified: %v", err)
	}

	pinOnce := pivtest.EncodeTLV(0xaa, []byte{pivtest.PINPolicyOnce})
	touchNever := pivtest.EncodeTLV(0xab, []byte{pivtest.TouchPolicyNever})
	for _, tc := range []struct {
		name string
		slot byte
		tmpl [][]byte
	}{
		{"no policies in retired slot 83", 0x83, [][]byte{p256}},
		{"only a PIN policy", pivtest.SlotAuthentication, [][]byte{p256, pinOnce}},
		{"only a touch policy", pivtest.SlotAuthentication, [][]byte{p256, touchNever}},
	} {
		if _, sw, err := generateWithTemplate(yk, tc.slot, tc.tmpl...); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("GENERATE with %s = %04x, %v, want ErrNotModeled", tc.name, sw, err)
		}
	}
	if _, err := yk.Attest(0x83); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("Attest(83) after unmodeled GENERATE: %v, want ErrNotFound", err)
	}
	if cert, err := yk.Attest(pivtest.SlotAuthentication); err != nil || !pubs[pivtest.SlotAuthentication].Equal(cert.PublicKey) {
		t.Errorf("Attest(9a) after unmodeled GENERATE: %v, want the original key", err)
	}
}

// generateWithTemplate sends GENERATE ASYMMETRIC KEY PAIR for slot as a raw
// APDU with the concatenated template objects tmpl wrapped in tag 0xac.
func generateWithTemplate(yk *pivtest.Conn, slot byte, tmpl ...[]byte) ([]byte, uint16, error) {
	data := pivtest.EncodeTLV(0xac, slices.Concat(tmpl...))
	return yk.Transmit(append([]byte{0x00, pivtest.InsGenerate, 0x00, slot, byte(len(data))}, data...))
}

// parseGeneratedP256 returns the P-256 public key in a GENERATE ASYMMETRIC KEY
// PAIR response (7F49 containing the 86 point).
func parseGeneratedP256(resp []byte) (*ecdsa.PublicKey, error) {
	outer, err := pivtest.ParseTLVs(resp)
	if err != nil || len(outer) != 1 || outer[0].Tag != 0x7f49 {
		return nil, fmt.Errorf("malformed GENERATE response %x", resp)
	}
	inner, err := pivtest.ParseTLVs(outer[0].Value)
	if err != nil || len(inner) != 1 || inner[0].Tag != 0x86 {
		return nil, fmt.Errorf("malformed GENERATE response %x", resp)
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), inner[0].Value)
}

// checkP256Metadata reports an error unless GET METADATA for slot describes
// the P-256 key wantPub with PIN policy wantPIN and touch policy wantTouch.
func checkP256Metadata(t *testing.T, yk *pivtest.Conn, slot, wantPIN, wantTouch byte, wantPub *ecdsa.PublicKey) {
	t.Helper()
	meta, err := yk.KeyMetadata(slot)
	if err != nil {
		t.Errorf("KeyMetadata(%02x): %v", slot, err)
		return
	}
	if meta.Alg != pivtest.AlgECCP256 || meta.PINPolicy != wantPIN || meta.TouchPolicy != wantTouch || !wantPub.Equal(meta.Pub) {
		t.Errorf("KeyMetadata(%02x) = alg %#02x, policies %#02x/%#02x, generated key %v; want alg %#02x, policies %#02x/%#02x, generated key true",
			slot, meta.Alg, meta.PINPolicy, meta.TouchPolicy, wantPub.Equal(meta.Pub), pivtest.AlgECCP256, wantPIN, wantTouch)
	}
}

// attestationProfile is the attestation certificate content expected from a
// fake firmware profile.
type attestationProfile struct {
	version    []byte // 1.3.6.1.4.1.41482.3.3 on 5FFF01 and slot certificates
	formFactor []byte // 1.3.6.1.4.1.41482.3.9 on slot certificates, nil if absent
	fipsMode   []byte // 1.3.6.1.4.1.41482.3.10 on 5FFF01, nil if absent
	ca         bool   // 5FFF01 has a critical BasicConstraints CA:TRUE, pathlen:0
	// fullContainer reports whether 5FFF01 follows the certificate TLV with
	// attestContainerTail.
	fullContainer bool
	// device is the 5FFF01 certificate measured on hardware, or nil.
	device *attestationDevice
}

// attestationDevice describes a device attestation certificate (5FFF01) as
// measured on hardware (testdata/hardware, A.attestation_certificate).
type attestationDevice struct {
	subject, issuer     string // common names; the issuer names the default CA
	notBefore, notAfter time.Time
	derBytes            int    // DER length when signed by the default CA
	sigAlg              []byte // signature algorithm identifier, with the default CA
}

// defaultAttestationDevice returns a measured device attestation certificate
// of derBytes bytes with fakeyk's default common names and validity, which
// the 5.2.4 and 5.4 keys share.
func defaultAttestationDevice(derBytes int) *attestationDevice {
	return &attestationDevice{
		subject:   "Yubico PIV Attestation",
		issuer:    "Yubico PIV Root CA Serial 263751",
		notBefore: time.Date(2016, 3, 14, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2052, 4, 17, 0, 0, 0, 0, time.UTC),
		derBytes:  derBytes,
		sigAlg:    algSHA256WithRSA,
	}
}

var attestationProfiles = map[*fakeyk.Firmware]attestationProfile{
	fakeyk.Firmware437:     {version: []byte{4, 3, 7}},
	fakeyk.Firmware524:     {version: []byte{5, 2, 4}, formFactor: []byte{0x01}, device: defaultAttestationDevice(746)},
	fakeyk.Firmware542FIPS: {version: []byte{5, 4, 2}, formFactor: []byte{0x84}, fipsMode: []byte{0x02, 0x01, 0x04}, ca: true, device: defaultAttestationDevice(785)},
	fakeyk.Firmware543FIPS: {version: []byte{5, 4, 3}, formFactor: []byte{0x84}, fipsMode: []byte{0x02, 0x01, 0x07}, ca: true, device: defaultAttestationDevice(785)},
	fakeyk.Firmware571:     {version: []byte{5, 7, 1}, formFactor: []byte{0x05}, ca: true},
	fakeyk.Firmware574: {version: []byte{5, 7, 4}, formFactor: []byte{0x03}, ca: true, device: &attestationDevice{
		subject:   "YubiKey PIV Attestation",
		issuer:    "Yubico PIV Attestation B 1",
		notBefore: time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		derBytes:  761,
		sigAlg:    algSHA256WithRSA,
	}},
	fakeyk.Firmware574FIPS: {version: []byte{5, 7, 4}, formFactor: []byte{0x84}, fipsMode: []byte{0x02, 0x01, 0x08}, ca: true, fullContainer: true, device: &attestationDevice{
		subject:   "Yubico PIV Attestation",
		issuer:    "Yubico PIV Attestation B 1",
		notBefore: time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		derBytes:  775,
		sigAlg:    algSHA256WithRSANoNULL,
	}},
	// Pre-release firmware reports version 0.0.1 from its applets.
	fakeyk.Firmware600Beta: {version: []byte{0, 0, 1}, formFactor: []byte{0x05}, ca: true},
}

// TestAttestExtensionsAndChain checks the device attestation certificate
// (5FFF01) and a slot attestation certificate against the attestation root,
// with both the default ephemeral CA and a custom CA.
func TestAttestExtensionsAndChain(t *testing.T) {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Custom PIV Attestation Root"},
		NotBefore:             time.Date(2016, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	for _, fw := range allFirmwares() {
		want, ok := attestationProfiles[fw]
		if !ok {
			t.Errorf("%v: no expected attestation profile", fw)
			continue
		}
		t.Run(fw.String()+"/DefaultCA", func(t *testing.T) {
			card := fakeyk.NewTest(t, fw, 12345678)
			if card.AttestationRoot() == nil {
				t.Fatal("AttestationRoot() = nil")
			}
			testAttestExtensionsAndChain(t, card, want, true)
		})
		t.Run(fw.String()+"/CustomCA", func(t *testing.T) {
			card := fakeyk.NewTest(t, fw, 12345678, fakeyk.WithAttestationCA(root, rootKey))
			if !card.AttestationRoot().Equal(root) {
				t.Fatal("AttestationRoot() is not the custom root")
			}
			testAttestExtensionsAndChain(t, card, want, false)
		})
	}
}

func testAttestExtensionsAndChain(t *testing.T, card *fakeyk.Card, want attestationProfile, defaultCA bool) {
	yk := targetForCard(t, card).open(t)
	setCredentials(t, yk)

	devCert, obj := readDeviceAttestCert(t, yk)
	wantObj := pivtest.EncodeTLV(0x70, devCert.Raw)
	if want.fullContainer {
		wantObj = append(wantObj, attestContainerTail...)
	}
	if !bytes.Equal(obj, wantObj) {
		t.Errorf("5FFF01 = %x, want %x", obj, wantObj)
	}
	if d := want.device; d != nil {
		if cn := devCert.Subject.CommonName; cn != d.subject {
			t.Errorf("5FFF01 subject = %q, want %q", cn, d.subject)
		}
		if !devCert.NotBefore.Equal(d.notBefore) || !devCert.NotAfter.Equal(d.notAfter) {
			t.Errorf("5FFF01 validity = %v to %v, want %v to %v", devCert.NotBefore, devCert.NotAfter, d.notBefore, d.notAfter)
		}
		if defaultCA {
			if cn := devCert.Issuer.CommonName; cn != d.issuer {
				t.Errorf("5FFF01 issuer = %q, want %q", cn, d.issuer)
			}
			if len(devCert.Raw) != d.derBytes {
				t.Errorf("5FFF01 certificate = %d bytes of DER, want %d", len(devCert.Raw), d.derBytes)
			}
			if tbs, outer := certSignatureAlgorithms(t, devCert); !bytes.Equal(tbs, d.sigAlg) || !bytes.Equal(outer, d.sigAlg) {
				t.Errorf("5FFF01 signature algorithms = %x (TBSCertificate) and %x, want %x", tbs, outer, d.sigAlg)
			}
		}
	}

	if _, sw, err := yk.Transmit([]byte{0x00, pivtest.InsAttest, pivtest.SlotKeyManagement, 0x00, 0x00}); err != nil || sw != pivtest.SWIncorrectData {
		t.Errorf("ATTEST(9d) on an empty slot = %04x, %v, want SW 6A80", sw, err)
	}
	pub, err := yk.GenerateKey(testKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyCached)
	if err != nil {
		t.Fatal(err)
	}
	slotCert, err := yk.Attest(pivtest.SlotAuthentication)
	if err != nil {
		t.Fatalf("Attest(9a): %v", err)
	}

	root := card.AttestationRoot()
	if !bytes.Equal(devCert.RawIssuer, root.RawSubject) {
		t.Errorf("5FFF01 issuer = %q, want root subject %q", devCert.Issuer, root.Subject)
	}
	if err := devCert.CheckSignatureFrom(root); err != nil {
		t.Errorf("5FFF01 signature from the root: %v", err)
	}
	if !bytes.Equal(slotCert.RawIssuer, devCert.RawSubject) {
		t.Errorf("slot certificate issuer = %q, want 5FFF01 subject %q", slotCert.Issuer, devCert.Subject)
	}
	if !slotCert.NotBefore.Equal(devCert.NotBefore) || !slotCert.NotAfter.Equal(devCert.NotAfter) {
		t.Errorf("slot certificate validity = %v to %v, want the 5FFF01 validity %v to %v",
			slotCert.NotBefore, slotCert.NotAfter, devCert.NotBefore, devCert.NotAfter)
	}
	// CheckSignature skips the CA constraint enforced by CheckSignatureFrom,
	// which 5FFF01 does not satisfy on firmware without an attestation CA.
	if err := devCert.CheckSignature(slotCert.SignatureAlgorithm, slotCert.RawTBSCertificate, slotCert.Signature); err != nil {
		t.Errorf("slot certificate signature from 5FFF01: %v", err)
	}
	bc, hasBC := attestExtension(devCert, oidX509BasicConstraints)
	if want.ca {
		if !hasBC || !bc.Critical || !devCert.BasicConstraintsValid || !devCert.IsCA || devCert.MaxPathLen != 0 || !devCert.MaxPathLenZero {
			t.Errorf("5FFF01 BasicConstraints present %v, critical %v, CA %v, MaxPathLen %d, MaxPathLenZero %v; want critical CA:TRUE, pathlen:0",
				hasBC, bc.Critical, devCert.IsCA, devCert.MaxPathLen, devCert.MaxPathLenZero)
		}
		if err := slotCert.CheckSignatureFrom(devCert); err != nil {
			t.Errorf("slot certificate CheckSignatureFrom(5FFF01): %v", err)
		}
		roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		intermediates.AddCert(devCert)
		chains, err := slotCert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil || len(chains) != 1 || len(chains[0]) != 3 {
			t.Errorf("slot certificate Verify = %d chains, %v; want one chain of 3 certificates", len(chains), err)
		}
	} else if hasBC || devCert.BasicConstraintsValid {
		t.Error("5FFF01 has BasicConstraints on firmware without an attestation CA")
	}

	checkAttestExtension(t, "5FFF01", devCert, oidYubicoFirmwareVersion, want.version)
	checkAttestExtension(t, "5FFF01", devCert, oidYubicoFIPSMode, want.fipsMode)
	checkAttestExtension(t, "slot certificate", slotCert, oidYubicoFirmwareVersion, want.version)
	checkAttestExtension(t, "slot certificate", slotCert, oidYubicoKeyPolicy, []byte{pivtest.PINPolicyOnce, pivtest.TouchPolicyCached})
	checkAttestExtension(t, "slot certificate", slotCert, oidYubicoFormFactor, want.formFactor)
	if ext, ok := attestExtension(slotCert, oidYubicoSerialNumber); !ok {
		t.Error("slot certificate: serial number extension missing")
	} else {
		var serial int64
		if rest, err := asn1.Unmarshal(ext.Value, &serial); err != nil || len(rest) != 0 || serial != int64(card.Serial()) {
			t.Errorf("slot certificate: serial number extension %x = %d, %v; want %d", ext.Value, serial, err, card.Serial())
		}
	}
	if cn := slotCert.Subject.CommonName; cn != "YubiKey PIV Attestation 9a" {
		t.Errorf("slot certificate CommonName = %q, want %q", cn, "YubiKey PIV Attestation 9a")
	}
	if !pub.(*ecdsa.PublicKey).Equal(slotCert.PublicKey) {
		t.Error("slot certificate public key does not match the generated key")
	}
}

// targetForCard wraps an existing fake card, for tests that need card options
// or accessors that fakeTarget does not expose.
func targetForCard(t *testing.T, card *fakeyk.Card) target {
	t.Helper()
	backend := fakeyk.NewBackend(card)
	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	fw := card.Firmware()
	return target{
		backend:  backend,
		reader:   readers[0],
		version:  fw.Version(),
		serial:   card.Serial(),
		fips:     fw.FIPS(),
		touches:  card.Touches,
		setTouch: card.SetTouch,
		wait:     card.Advance,
	}
}

// attestExtension returns the extension id of cert, if present.
func attestExtension(cert *x509.Certificate, id asn1.ObjectIdentifier) (pkix.Extension, bool) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(id) {
			return ext, true
		}
	}
	return pkix.Extension{}, false
}

// checkAttestExtension reports an error unless cert has extension id with
// value want, or lacks it if want is nil.
func checkAttestExtension(t *testing.T, what string, cert *x509.Certificate, id asn1.ObjectIdentifier, want []byte) {
	t.Helper()
	ext, ok := attestExtension(cert, id)
	switch {
	case ok && want == nil:
		t.Errorf("%s: extension %v = %x, want absent", what, id, ext.Value)
	case !ok && want != nil:
		t.Errorf("%s: extension %v missing, want %x", what, id, want)
	case !bytes.Equal(ext.Value, want):
		t.Errorf("%s: extension %v = %x, want %x", what, id, ext.Value, want)
	}
}

// TestAll24Slots fills every PIV key slot and its certificate object, then
// checks that no slot's key or object collides with another's.
func TestAll24Slots(t *testing.T) {
	for _, fw := range allFirmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			testAll24Slots(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
		})
	}
}

func testAll24Slots(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)

	slots := []byte{pivtest.SlotAuthentication, pivtest.SlotSignature, pivtest.SlotKeyManagement, pivtest.SlotCardAuthentication}
	for s := byte(0x82); s <= 0x95; s++ {
		slots = append(slots, s)
	}
	type slotKey struct {
		slot    byte
		pub     *ecdsa.PublicKey
		payload []byte
	}
	keys := make([]slotKey, 0, len(slots))
	for i, slot := range slots {
		key, err := yk.GenerateKey(testKey, slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err != nil {
			t.Fatalf("GenerateKey(%02x): %v", slot, err)
		}
		pub := key.(*ecdsa.PublicKey)
		for _, k := range keys {
			if k.pub.Equal(pub) {
				t.Fatalf("slots %02x and %02x generated the same key", k.slot, slot)
			}
		}
		// Distinct content and length per slot exposes overwrites and truncation.
		payload := append(fmt.Appendf(nil, "slot %02x:", slot), bytes.Repeat([]byte{slot}, i+1)...)
		if err := yk.PutObject(testKey, pivtest.SlotObjectID(slot), payload); err != nil {
			t.Fatalf("PutObject(%06x): %v", pivtest.SlotObjectID(slot), err)
		}
		keys = append(keys, slotKey{slot, pub, payload})
	}

	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if tg.atLeast(5, 3) {
			checkP256Metadata(t, yk, k.slot, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever, k.pub)
		}
		wantCN := fmt.Sprintf("YubiKey PIV Attestation %02x", k.slot)
		if cert, err := yk.Attest(k.slot); err != nil {
			t.Errorf("Attest(%02x): %v", k.slot, err)
		} else if cert.Subject.CommonName != wantCN || !k.pub.Equal(cert.PublicKey) {
			t.Errorf("Attest(%02x) = %q, generated key %v; want %q, generated key true", k.slot, cert.Subject.CommonName, k.pub.Equal(cert.PublicKey), wantCN)
		}
		digest := sha256.Sum256([]byte{k.slot})
		if _, err := yk.Sign(k.slot, pivtest.AlgECCP256, k.pub, digest[:], ""); err != nil {
			t.Errorf("Sign(%02x): %v", k.slot, err)
		}
		if got, err := yk.GetObject(pivtest.SlotObjectID(k.slot)); err != nil || !bytes.Equal(got, k.payload) {
			t.Errorf("GetObject(%06x) = %x, %v; want %x", pivtest.SlotObjectID(k.slot), got, err, k.payload)
		}
	}
}
