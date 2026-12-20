package collect

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

type idTLV struct {
	tag         string
	lengthBytes int
	value       []byte
}

// Parse the definite-length BER-TLV used by ISO 7816. Keep the wire tag and
// length width, including valid non-minimal lengths, for structural reports.
func idParseTLVs(b []byte) ([]idTLV, error) {
	var fields []idTLV
	for len(b) > 0 {
		tagEnd := 1
		if b[0]&0x1f == 0x1f {
			for {
				if tagEnd == len(b) {
					return nil, errors.New("truncated BER tag")
				}
				tagEnd++
				if b[tagEnd-1]&0x80 == 0 {
					break
				}
			}
		}
		if tagEnd == len(b) {
			return nil, errors.New("missing BER length")
		}
		tag := hex.EncodeToString(b[:tagEnd])
		n, width := int(b[tagEnd]), 1
		b = b[tagEnd+1:]
		if n >= 0x80 {
			count := n & 0x7f
			if count == 0 || count == 0x7f || count > len(b) {
				return nil, errors.New("invalid definite BER length")
			}
			n, width = 0, 1+count
			for _, octet := range b[:count] {
				if n > len(b)>>8 {
					return nil, errors.New("BER value exceeds response")
				}
				n = n<<8 | int(octet)
			}
			b = b[count:]
		}
		if n > len(b) {
			return nil, errors.New("truncated BER value")
		}
		fields = append(fields, idTLV{tag: tag, lengthBytes: width, value: b[:n]})
		b = b[n:]
	}
	return fields, nil
}

type idFieldShape struct {
	Tag         string `json:"tag"`
	LengthBytes int    `json:"length_octets"`
	ValueBytes  int    `json:"value_bytes"`
}

func idShape(fields []idTLV) []idFieldShape {
	shape := make([]idFieldShape, 0, len(fields))
	for _, f := range fields {
		shape = append(shape, idFieldShape{f.tag, f.lengthBytes, len(f.value)})
	}
	return shape
}

func idObjectCmd(id uint32) []byte {
	tag := []byte{byte(id >> 16), byte(id >> 8), byte(id)}
	tag = bytes.TrimLeft(tag, "\x00") // Discovery and BITGT have one- and two-byte identifiers.
	return idShortCommand(0, 0xcb, 0x3f, 0xff, pivtest.EncodeTLV(0x5c, tag))
}

func idObjects(s *Session) {
	ids := []uint32{0x7e, 0x5f0000, 0x5fa100, 0x5fff00, 0x5fff01, 0x5fffff}
	for id := uint32(0x5fc101); id <= 0x5fc121; id++ {
		ids = append(ids, id)
	}
	for _, id := range ids {
		if !idReadObject(s, id) {
			return
		}
	}
}

func idReadObject(s *Session, id uint32) bool {
	step := fmt.Sprintf("get_data.%x", id)
	b, sw, err := idRead(s, step, idObjectCmd(id))
	if err != nil || sw != 0x9000 {
		return err == nil
	}
	fields, err := idParseTLVs(b)
	if err != nil {
		s.Fail(step + ": " + err.Error())
		return true
	}
	s.Fact(step+".tlvs", idShape(fields))
	if id != 0x7e || len(fields) != 1 || fields[0].tag != "7e" {
		return true
	}
	fields, err = idParseTLVs(fields[0].value)
	if err != nil {
		s.Fail(step + ": " + err.Error())
		return true
	}
	s.Fact("discovery.tlvs", idShape(fields))
	for _, f := range fields {
		switch f.tag {
		case "4f":
			s.Fact("discovery.aid", hex.EncodeToString(f.value))
		case "5f2f":
			s.Fact("discovery.pin_usage_policy", hex.EncodeToString(f.value))
		}
	}
	return true
}

func idMetadata(s *Session) {
	_, sw, err := idRead(s, "verify_empty", []byte{0, 0x20, 0, 0x80, 0})
	if err == nil && sw&0xfff0 == 0x63c0 {
		s.Fact("pin_retries_reported", sw&0xf)
	}
	refs := []byte{0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0xf9}
	for ref := byte(0x82); ref <= 0x95; ref++ {
		refs = append(refs, ref)
	}
	for _, ref := range refs {
		if !idReadMetadata(s, ref) {
			return
		}
	}
}

func idReadMetadata(s *Session, ref byte) bool {
	step := fmt.Sprintf("ref_%02x", ref)
	b, sw, err := idRead(s, step, []byte{0, 0xf7, 0, ref, 0})
	if err != nil || sw != 0x9000 {
		return err == nil
	}
	fields, err := idParseTLVs(b)
	if err != nil {
		s.Fail(step + ": " + err.Error())
		return true
	}
	s.Fact(step+".tlvs", idShape(fields))
	for _, f := range fields {
		if name, ok := idMetadataNames[f.tag]; ok {
			s.Fact(step+"."+name, hex.EncodeToString(f.value))
		} else if f.tag == "04" {
			key, err := idParseTLVs(f.value)
			if err != nil {
				s.Fail(step + ": malformed public key TLVs")
			} else {
				s.Fact(step+".public_key_tlvs", idShape(key))
			}
		}
	}
	return true
}

var idMetadataNames = map[string]string{
	"01": "algorithm", "02": "policies", "03": "origin", "05": "default", "06": "retries",
}

func idAttestationCertificate(s *Session) {
	data, sw, err := idRead(s, "get_data.5fff01", idObjectCmd(0x5fff01))
	if err != nil {
		return
	}
	if sw != 0x9000 {
		s.Skip(fmt.Sprintf("GET DATA 5fff01 returned %04x", sw))
		return
	}
	idFactoryCertificateFacts(s, data)
}

// The offline reader uses the same container, compression and DER parser as
// the live GET DATA probe, after checking the recorded response boundaries.
func idFactoryCertificateFacts(s *Session, data []byte) {
	outer, err := idParseTLVs(data)
	if err != nil || len(outer) != 1 || outer[0].tag != "53" {
		s.Fail("attestation object has no single 53 wrapper")
		return
	}
	fields, err := idParseTLVs(outer[0].value)
	if err != nil {
		s.Fail("attestation object: " + err.Error())
		return
	}
	s.Fact("container_tlvs", idShape(fields))
	var der []byte
	var compression byte
	var haveCert, haveInfo bool
	for _, f := range fields {
		switch f.tag {
		case "70":
			if haveCert {
				s.Fail("duplicate certificate in attestation object")
				return
			}
			haveCert = true
			der = f.value
		case "71":
			if haveInfo || len(f.value) != 1 {
				s.Fail("invalid or duplicate CertInfo")
				return
			}
			haveInfo = true
			s.Fact("cert_info", hex.EncodeToString(f.value))
			compression = f.value[0] & 0x03
		}
	}
	if compression == 1 {
		r, err := gzip.NewReader(bytes.NewReader(der))
		if err != nil {
			s.Fail("invalid gzip certificate header")
			return
		}
		defer r.Close()
		der, err = io.ReadAll(io.LimitReader(r, 65537))
		if err != nil || len(der) > 65536 {
			s.Fail("invalid or oversized gzip certificate")
			return
		}
	} else if compression != 0 {
		s.Skip("unsupported certificate compression indicator")
		return
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		s.Fail("invalid DER certificate in 5fff01")
		return
	}
	s.Fact("der_bytes", len(der))
	s.Fact("version", cert.Version)
	s.Fact("subject_attribute_oids", idNameOIDs(cert.Subject))
	s.Fact("issuer_attribute_oids", idNameOIDs(cert.Issuer))
	s.Fact("basic_constraints_valid", cert.BasicConstraintsValid)
	s.Fact("is_ca", cert.IsCA)
	if cert.BasicConstraintsValid {
		s.Fact("max_path_length", cert.MaxPathLen)
	}
	s.Fact("subject_key_id_bytes", len(cert.SubjectKeyId))
	s.Fact("authority_key_id_bytes", len(cert.AuthorityKeyId))
	s.Fact("signature_algorithm", cert.SignatureAlgorithm.String())
	s.Fact("public_key_algorithm", cert.PublicKeyAlgorithm.String())
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		s.Fact("modulus_bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		s.Fact("curve", k.Curve.Params().Name)
	case ed25519.PublicKey:
		s.Fact("public_key_bytes", len(k))
	}
	s.Fact("extensions", idCertificateExtensions(cert))
	fips := false
	for _, ext := range cert.Extensions {
		if ext.Id.String() == yubicoPIVOID+"10" {
			fips = true
		}
	}
	s.Fact("fips_oid_present", fips)
}

const yubicoPIVOID = "1.3.6.1.4.1.41482.3."

func idCertificateExtensions(cert *x509.Certificate) []map[string]any {
	extensions := make([]map[string]any, 0, len(cert.Extensions))
	for _, ext := range cert.Extensions {
		oid := ext.Id.String()
		e := map[string]any{"oid": oid, "critical": ext.Critical, "value_bytes": len(ext.Value)}
		if publicAttestationValue(oid, ext.Value) {
			e["value_hex"] = hex.EncodeToString(ext.Value)
		}
		extensions = append(extensions, e)
	}
	return extensions
}

// Report name structure without copying CNs or serials supplied by a card.
func idNameOIDs(name pkix.Name) []string {
	oids := make([]string, 0, len(name.Names))
	for _, attr := range name.Names {
		oids = append(oids, attr.Type.String())
	}
	return oids
}
