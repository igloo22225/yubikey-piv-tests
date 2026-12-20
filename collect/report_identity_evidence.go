package collect

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Slot certificate shape is separate from proof of the signature or slot key.
// Encode neither the CN nor the serial, even in the new private parsed facts.
func idSlotCertificateFacts(s *Session, slot byte, step string, cert *x509.Certificate) {
	// pkix.Name.CommonName is lossy for a subject with multiple CNs. Only
	// a single, exact slot CN belongs in the recognized category.
	category, count := "other", 0
	for _, attr := range cert.Subject.Names {
		if attr.Type.String() == "2.5.4.3" {
			count++
		}
	}
	switch {
	case count == 0 && cert.Subject.CommonName == "":
		category = "absent"
	case count == 1 && cert.Subject.CommonName == fmt.Sprintf("YubiKey PIV Attestation %02x", slot):
		category = "slot_attestation"
	}
	facts := map[string]any{
		"source_step": step, "subject_cn_category": category,
		"not_before_year": cert.NotBefore.Year(), "not_after_year": cert.NotAfter.Year(),
		"extensions": idCertificateExtensions(cert),
	}
	// Length/prefix of the positive INTEGER's magnitude, excluding DER framing.
	if serial := cert.SerialNumber.Bytes(); cert.SerialNumber.Sign() > 0 && len(serial) <= 20 {
		facts["serial_bytes"] = len(serial)
		facts["serial_prefix_01"] = serial[0] == 1
	}
	s.Fact(fmt.Sprintf("slot_%02x.attestation", slot), facts)
}

func publicAttestationValue(oid string, v []byte) bool {
	switch oid {
	case yubicoPIVOID + "3": // raw firmware octets, including the prerelease sentinel
		return len(v) == 3 && (v[0] >= 4 && v[0] <= 6 || bytes.Equal(v, []byte{0, 0, 1}))
	case yubicoPIVOID + "8": // effective PIN (including match policies) and touch
		return len(v) == 2 && v[0] >= 1 && v[0] <= 5 && v[1] >= 1 && v[1] <= 3
	case yubicoPIVOID + "9": // known form factors with optional FIPS bit
		return len(v) == 1 && v[0]&0x7f >= 1 && v[0]&0x7f <= 7
	case yubicoPIVOID + "10": // canonical DER INTEGER; reviewed device FIPS codes
		return len(v) == 3 && v[0] == 2 && v[1] == 1 && (v[2] == 4 || v[2] == 7 || v[2] == 8)
	}
	return false // includes .3.7, even if its contents look like a safe value
}

func publicAttestationExtension(v any) any {
	out, ok := publicExtension(v).(map[string]any)
	if !ok {
		return nil
	}
	m := v.(map[string]any)
	oid, _ := out["oid"].(string)
	encoded := hexField(m["value_hex"], 1, 3)
	value, _ := hex.DecodeString(encoded)
	if out["critical"] != nil && out["value_bytes"] == len(value) && publicAttestationValue(oid, value) {
		out["value_hex"] = encoded
	}
	return out
}

// Each exported field is bound to the fixture that can actually produce it.
// For transcript-bearing reports replace each recoverable fact family with
// its recomputed value, so a partial chain or conflicting summary can neither
// supply a missing value nor keep a stale one. For public reports and live
// runs without transcripts, revalidate the typed projection itself.
func addPublicEvidence(id string, p ProbeResult, redacted bool, out map[string]any) {
	switch id {
	case "A.attestation_certificate", "A.read_config", "E.attest_generated", "E.resident_slots", "E.default_slot_policies", "F.touch_always", "F.touch_cached":
	default:
		return
	}
	facts := p.Facts
	if !redacted && slices.ContainsFunc(p.Observations, func(o Observation) bool { return o.CommandHex != "" || o.ResponseHex != "" }) {
		facts = recoverIdentityFacts(id, p)
		maps.DeleteFunc(out, func(name string, _ any) bool { return recoveredFact(id, name) })
		maps.Copy(out, publicFacts(facts))
	}
	switch id {
	case "A.attestation_certificate":
		if ext := publicList(normalizedFact(facts["extensions"]), publicAttestationExtension); ext != nil {
			out["extensions"] = ext
		}
	case "A.read_config":
		for name, value := range facts {
			page, field, _ := strings.Cut(name, ".")
			if publicPage.MatchString(page) {
				if clean := publicConfigMeasurement(field, value); clean != nil {
					out[name] = clean
				}
			}
		}
	case "F.touch_always", "F.touch_cached":
		out["physical_touches"] = "unknown" // PC/SC records no physical-touch events.
		policy, limit := "always", 2
		if id == "F.touch_cached" {
			policy, limit = "cached", 3
		}
		if facts["requested_touch_policy"] == policy {
			out["requested_touch_policy"] = policy
		}
		delete(out, "signatures_verified")
		if count := smallNumber(normalizedFact(facts["signatures_verified"]), 0, limit); count != nil {
			out["signatures_verified"] = count
		}
		delete(out, "cache_wait_seconds")
		if id == "F.touch_cached" && smallNumber(normalizedFact(facts["cache_wait_seconds"]), 20, 20) != nil {
			out["cache_wait_seconds"] = 20
		}
	default:
		for _, slot := range evidenceSlots(id) {
			name := fmt.Sprintf("slot_%02x.attestation", slot)
			if shape := publicSlotCertificate(normalizedFact(facts[name]), slotAttestStep(id, slot)+".1"); shape != nil {
				out[name] = shape
			}
		}
	}
}

// recoveredFact reports whether a transcript of probe id is the only source
// of the named fact, i.e. whether recoverIdentityFacts owns its family. The
// per-step APDU summaries (e.g. get_data.5fff01, page_0) are not rebuilt.
func recoveredFact(id, name string) bool {
	switch id {
	case "A.attestation_certificate": // as written by idFactoryCertificateFacts
		switch name {
		case "container_tlvs", "cert_info", "der_bytes", "version", "subject_attribute_oids", "issuer_attribute_oids",
			"basic_constraints_valid", "is_ca", "max_path_length", "subject_key_id_bytes", "authority_key_id_bytes",
			"signature_algorithm", "public_key_algorithm", "modulus_bits", "curve", "public_key_bytes", "extensions", "fips_oid_present":
			return true
		}
		return false
	case "A.read_config":
		page, field, _ := strings.Cut(name, ".")
		return field != "" && publicPage.MatchString(page)
	case "F.touch_always", "F.touch_cached":
		return name == "requested_touch_policy" || name == "signatures_verified" || name == "cache_wait_seconds"
	}
	slot, ok := strings.CutSuffix(name, ".attestation")
	return ok && slices.ContainsFunc(evidenceSlots(id), func(b byte) bool { return slot == fmt.Sprintf("slot_%02x", b) })
}

func evidenceSlots(id string) []byte {
	switch id {
	case "E.attest_generated":
		return []byte{0x9a}
	case "E.default_slot_policies":
		return []byte{0x9a, 0x9c, 0x9d, 0x9e, 0x82, 0x85}
	case "E.resident_slots":
		return residentSlots[:]
	}
	return nil
}

func slotAttestStep(id string, slot byte) string {
	if id == "E.attest_generated" {
		return "attest"
	}
	return fmt.Sprintf("slot_%02x.attest", slot)
}

func publicSlotCertificate(v any, step string) any {
	m, _ := v.(map[string]any)
	if m["source_step"] != step {
		return nil
	}
	out := map[string]any{"source_step": step}
	if category, _ := m["subject_cn_category"].(string); publicEnum(category, "slot_attestation", "absent", "other") != "" {
		out["subject_cn_category"] = category
	}
	start, startOK := smallNumber(m["not_before_year"], 1950, 9999).(int)
	end, endOK := smallNumber(m["not_after_year"], 1950, 9999).(int)
	if startOK && endOK && start <= end {
		out["not_before_year"], out["not_after_year"] = start, end
	}
	if n := smallNumber(m["serial_bytes"], 1, 20); n != nil {
		if prefix, ok := m["serial_prefix_01"].(bool); ok {
			out["serial_bytes"], out["serial_prefix_01"] = n, prefix
		}
	}
	if ext := publicList(m["extensions"], publicAttestationExtension); ext != nil {
		out["extensions"] = ext
	}
	return out
}

func publicConfigMeasurement(field string, value any) any {
	switch field {
	case "auto_eject_timeout_seconds":
		return smallNumber(normalizedFact(value), 0, 65535)
	case "challenge_response_timeout_seconds":
		return smallNumber(normalizedFact(value), 0, 255)
	case "iap_detection_code":
		return smallNumber(normalizedFact(value), 0, 1)
	case "pin_complexity", "nfc_restricted":
		if b, ok := value.(bool); ok {
			return b
		}
	case "fps_version", "stm_version":
		s, _ := value.(string)
		if len(s) > len("255.255.255") {
			return nil
		}
		parts := strings.Split(s, ".")
		if len(parts) != 3 {
			return nil
		}
		for _, part := range parts {
			n, err := strconv.ParseUint(part, 10, 8)
			if err != nil || strconv.FormatUint(n, 10) != part {
				return nil
			}
		}
		return s
	}
	return nil
}
