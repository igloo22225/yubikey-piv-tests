package collect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Publish only known labels and bounded, typed measurements. Filtering the
// names of sensitive fields is insufficient: reader strings, transport error
// messages, and raw certificate values can appear anywhere in imported JSON.
func publicEnum(s string, values ...string) string {
	if slices.Contains(values, s) {
		return s
	}
	return ""
}

var (
	publicVersion   = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-(alpha|beta|rc)\.[0-9]{1,3})?$`)
	publicGoVersion = regexp.MustCompile(`^go1\.[0-9]{1,2}(\.[0-9]{1,2})?$`)
	publicStack     = regexp.MustCompile(`^(PCSC\.framework|pcsc-lite( \(headers [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\))?)$`)
	publicHex       = regexp.MustCompile(`^[[:xdigit:]]+$`)
	publicOID       = regexp.MustCompile(`^(2\.5\.(4|29)|1\.3\.6\.1\.4\.1\.41482\.3)\.(0|[1-9][0-9]?)$`)
	publicPage      = regexp.MustCompile(`^page_[0-3]$`)
	publicRef       = regexp.MustCompile(`^ref_[0-9a-f]{2}$`)
	publicObject    = regexp.MustCompile(`^get_data\.(7e|7f61|5f0000|5fa100|5fff00|5fff01|5fffff|5fc1[0-2][0-9a-f])$`)
	// These probe-generated labels are also keys for structured APDU summaries.
	publicRead          = regexp.MustCompile(`^(version\.(case1|case2_extended|case2\.le_[0-9a-f]{2})|discovery\.(case3|case4_extended|case4\.le_[0-9a-f]{2}|ber_length_8[12]|other_parameters)|(version|serial|metadata_pin)\.nonzero_p[12])$`)
	publicMore          = regexp.MustCompile(`\.more\.[1-9][0-9]{0,2}$`)
	publicValidation    = regexp.MustCompile(`^(empty_certificate|printed_info|short_selector)\.(normal|invalid_params)$`)
	publicStorageObject = `(?:5fa1ff|5fc1(?:0[d-f]|1[0-9a-f]|20))`
	publicStorageID     = regexp.MustCompile("^" + publicStorageObject + "$")
	publicStorageStep   = regexp.MustCompile(`^(management_auth_[0-9]{1,2}|(` +
		`(initial_read|after_first_refusal|final_get|put)_` + publicStorageObject +
		`|restore_` + publicStorageObject + `_[0-9]{1,4}_(put|get)|last_` + publicStorageObject + `_[0-9]{1,4}(_get)?|size_[0-9]{1,4}_(put|get|prior_value)|` +
		`delete|after_delete|delete_absent|(recreate|control)_(put|get))_part_[0-9]{1,2})$`)
	publicLifecycleIndex   = regexp.MustCompile(`\.[0-9]{1,3}$`)
	publicResidentSlot     = `slot_(8[2-9a-f]|9[0-5acde])`
	publicResidentVariant  = regexp.MustCompile(`^` + publicResidentSlot + `\.(generate_(11|16|05|07)|(before_storage|after_storage)\.sign|object_empty|put_object|read_object)$`)
	publicSlotPayload      = regexp.MustCompile(`^` + publicResidentSlot + `\.object_payload_bytes$`)
	publicLifecycleVariant = regexp.MustCompile(`^(slot_[0-9a-f]{2}\.(metadata|attest|generate_defaults)|(after_certificate_delete|imported_key|moved_key|all_changed)\.(verify_pin|sign)|(factory|pin_changed|pin_puk_changed|all_changed)\.(mutual|generate)|(old_pin|verify_pin|sign)_[0-9]{1,2})$`)
	publicCertPart         = regexp.MustCompile(`^put_certificate\.part_[0-9]{1,2}$`)
	publicIdleStep         = regexp.MustCompile(`^(held_11s|closed_(0|2|5|8|11)s)\.(verify\.1|before|after|close|reopen|wait)$`)
	publicIdleFact         = regexp.MustCompile(`^(held_11s|closed_(0|2|5|8|11)s)_(pin_state|otp_serial_switch)$`)
)

func publicMatch(s string, re *regexp.Regexp) string {
	if re.MatchString(s) {
		return s
	}
	return ""
}

func publicReadName(s string) bool {
	switch s {
	case "select", "start", "restore_piv", "get_version", "piv_serial", "otp_serial", "select_otp", "select_management", "verify_empty", "read_certificate", "get_response.no_pending", "nonzero_p1", "nonzero_p2", "interrupt_with_version", "subsequent_get_response", "last_fragment", "first_fragment", "decapsulate":
		return true
	}
	return publicPage.MatchString(s) || publicRef.MatchString(s) || publicObject.MatchString(s) || publicRead.MatchString(s) || publicValidation.MatchString(s)
}

func publicStep(s string) string {
	base := publicMore.ReplaceAllString(s, "")
	if profilePublicStep(s) || publicReadName(base) || publicStorageStep.MatchString(s) || publicCertPart.MatchString(s) || publicIdleStep.MatchString(s) {
		return s
	}
	// The lifecycle recorder appends an exchange index to a fixed operation
	// name. Validate the complete stem, not substrings of untrusted labels.
	base = publicLifecycleIndex.ReplaceAllString(s, "")
	if base != s {
		switch base {
		case "set_pin", "set_puk", "set_management", "initial_status", "blocked_correct_pin", "blocked_status", "old_puk", "unblock", "unblocked_status", "verify_new_pin", "verified_status", "set_retries_4_5", "former_pin", "former_puk",
			"management_auth", "verify_pin", "factory_mutual", "active_algorithm", "new_mutual", "factory_algorithm", "set_key", "request_challenge", "answer_challenge", "confirm_rotated_key",
			"generate", "generate_source", "import", "agree", "sign", "attest", "metadata", "delete", "move", "read_attestation_certificate", "authorize_certificate", "put_certificate", "put_certificate.final", "read_certificate", "delete_certificate", "read_deleted_certificate",
			"management_auth_for_move", "management_auth_for_delete", "source_after_move", "destination_after_delete", "change_management", "change_pin", "change_puk", "version", "restore_factory_pin", "restore_factory_puk", "verify_retained_pin", "change_retained_puk":
			return s
		}
		if publicLifecycleVariant.MatchString(base) || publicResidentVariant.MatchString(base) {
			return s
		}
	}
	return publicEnum(s, "connect", "close", "version_in_transaction", "version_after_end", "version_after_peer_attempts", "verify_in_transaction", "pin_status_after_end")
}

func hexField(v any, minBytes, maxBytes int) string {
	s, _ := v.(string)
	if len(s)%2 != 0 || len(s) < 2*minBytes || len(s) > 2*maxBytes || !publicHex.MatchString(s) {
		return ""
	}
	return strings.ToLower(s)
}

func smallNumber(v any, min, max int) any {
	n, ok := v.(json.Number)
	if !ok {
		return nil
	}
	i, err := n.Int64()
	if err != nil || i < int64(min) || i > int64(max) {
		return nil
	}
	return int(i)
}

func pcscNumber(n uint64) bool { return n >= 0x80100000 && n <= 0x801000ff }

func publicObservation(o Observation) Observation {
	p := Observation{Step: publicStep(o.Step), SW: hexField(o.SW, 2, 2), Failure: o.Failure}
	if !knownFailure(p.Failure) {
		p.Failure = "error"
	}
	if o.ResponseBytes >= 0 && o.ResponseBytes <= 65536 {
		p.ResponseBytes = o.ResponseBytes
	}
	if n, err := strconv.ParseUint(o.PCSCCode, 0, 32); err == nil && pcscNumber(n) {
		p.PCSCCode = fmt.Sprintf("0x%08x", n)
		p.PCSCName = pcscNames[uint32(n)]
	}
	return p
}

func publicList(v any, item func(any) any) any {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]any, 0, len(list))
	for _, x := range list {
		if y := item(x); y != nil && y != "" {
			out = append(out, y)
		}
	}
	return out
}

func oidField(v any) any {
	s, _ := v.(string)
	return publicMatch(s, publicOID)
}

func publicExtension(v any) any {
	m, _ := v.(map[string]any)
	out := map[string]any{}
	if oid := oidField(m["oid"]); oid != "" {
		out["oid"] = oid
	}
	if c, ok := m["critical"].(bool); ok {
		out["critical"] = c
	}
	if n := smallNumber(m["value_bytes"], 0, 65536); n != nil {
		out["value_bytes"] = n
	}
	if len(out) == 0 {
		return nil
	}
	// Shape alone is safe even when the original operation is unknown.
	return out
}

func publicTLV(v any) any {
	m, _ := v.(map[string]any)
	tag := hexField(m["tag"], 1, 3)
	length := smallNumber(m["length_octets"], 1, 127)
	size := smallNumber(m["value_bytes"], 0, 65536)
	if tag == "" || length == nil || size == nil {
		return nil
	}
	return map[string]any{"tag": tag, "length_octets": length, "value_bytes": size}
}

func publicSize(v any) any { return smallNumber(v, 0, 65536) }

func publicSummary(v any) any {
	m, _ := v.(map[string]any)
	out := make(map[string]any)
	for _, k := range []string{"start_sw", "end_sw"} {
		if s := hexField(m[k], 2, 2); s != "" {
			out[k] = s
		}
	}
	if a := publicList(m["chunk_bytes"], publicSize); a != nil {
		out["chunk_bytes"] = a
	}
	if n := publicSize(m["bytes_remaining_after_start"]); n != nil {
		out["bytes_remaining_after_start"] = n
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func publicFact(key string, v any) any {
	s, _ := v.(string)
	base, suffix, _ := strings.Cut(key, ".")
	if publicSlotPayload.MatchString(key) {
		return smallNumber(v, 1, 32)
	}
	if publicPage.MatchString(base) {
		switch suffix {
		case "form_factor", "config_lock_flag":
			return smallNumber(v, 0, 255)
		case "fips", "empty_unadvertised":
			b, ok := v.(bool)
			if ok {
				return b
			}
			return nil
		case "version", "qualified_version":
			return publicMatch(s, publicVersion)
		case "release_iteration":
			if len(s) == 8 && strings.HasPrefix(s, "000000") {
				return hexField(v, 4, 4)
			}
			return hexField(v, 1, 2)
		case "usb_supported", "usb_enabled", "nfc_supported", "nfc_enabled", "fips_capable", "fips_approved", "device_flags", "more_data", "reset_blocked", "release_type":
			return hexField(v, 1, 2)
		case "tlvs", "qualifier_tlvs":
			return publicList(v, publicTLV)
		}
	}
	if publicRef.MatchString(base) {
		switch suffix {
		case "policies", "retries", "origin", "default", "algorithm":
			return hexField(v, 1, 2)
		case "tlvs", "public_key_tlvs":
			return publicList(v, publicTLV)
		}
	}
	if object, ok := strings.CutSuffix(key, ".tlvs"); ok && publicObject.MatchString(object) {
		return publicList(v, publicTLV)
	}
	if publicReadName(key) {
		return publicSummary(v)
	}
	if publicIdleFact.MatchString(key) {
		if strings.HasSuffix(key, "_pin_state") {
			return publicEnum(s, "verified", "not_verified", "blocked", "unknown")
		}
		if b, ok := v.(bool); ok {
			return b
		}
		return nil
	}
	switch key {
	case "idle_scope":
		return publicEnum(s, idleScope)
	case "idle_reopen_method":
		return publicEnum(s, idleMethod)
	case "idle_clock":
		return publicEnum(s, "monotonic_wall", "simulated")
	case "extensions":
		return publicList(v, publicExtension)
	case "issuer_attribute_oids", "subject_attribute_oids":
		return publicList(v, oidField)
	case "discovery.tlvs", "container_tlvs", "generate_7f49_children":
		return publicList(v, publicTLV)
	case "piv_version":
		return publicMatch(s, publicVersion)
	case "discovery.aid":
		return publicEnum(s, "a000000308", "a00000030800001000", "a000000308000010000100")
	case "public_key_algorithm", "signature_algorithm", "curve":
		return publicEnum(s, "RSA", "ECDSA", "Ed25519", "P-256", "P-384", "P-521", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "SHA256-RSA", "SHA384-RSA", "SHA512-RSA", "SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS")
	case "cert_info", "mutual_verified_algorithm", "discovery.pin_usage_policy":
		return hexField(v, 1, 2)
	case "delete_absent_sw", "smallest_rejected_sw", "start_sw", "pin_status_after_end_sw", "first_full_refusal_sw", "last_object_post_refusal_sw":
		return hexField(v, 2, 2)
	case "verified_value_sizes":
		return publicList(v, publicSize)
	case "max_path_length":
		return smallNumber(v, -1, 255)
	case "metadata_refusal_sw":
		return publicEnum(s, "6a81", "6d00")
	case "rsa_4096_generate_refusal_sw", "rsa_3072_generate_refusal_sw", "rsa_2048_generate_refusal_sw":
		return publicEnum(s, "6a80", "6a81", "6d00")
	case "distinct_generated_keys", "distinct_resident_keys", "signatures_verified_before_storage", "signatures_verified_after_storage", "slot_attestations_verified", "slot_metadata_verified":
		return smallNumber(v, 0, 24)
	case "version", "factory_pin_retries", "puk_retries_after_wrong_puk", "pin_retries_reported", "simultaneously_verified_objects", "signatures_verified", "full_retired_writes_before_refusal", "cache_wait_seconds":
		return smallNumber(v, 0, 255)
	case "public_exponent":
		return smallNumber(v, 0, 65537)
	case "slot_9a", "slot_9c", "slot_9d", "slot_9e", "slot_82", "slot_85":
		m, _ := v.(map[string]any)
		src, _ := m["source"].(string)
		src = publicEnum(src, "metadata", "attestation")
		pin, touch := smallNumber(m["pin_policy"], 0, 255), smallNumber(m["touch_policy"], 0, 255)
		if src != "" && pin != nil && touch != nil {
			return map[string]any{"source": src, "pin_policy": pin, "touch_policy": touch}
		}
	case "der_bytes", "subject_key_id_bytes", "authority_key_id_bytes", "public_key_bytes", "modulus_bits", "start_bytes", "shared_secret_bytes", "ciphertext_bytes",
		"test_ceiling_bytes", "largest_verified_bytes", "smallest_rejected_bytes", "payload_lower_bound_bytes",
		"per_object_control_bytes", "last_object_fit_bytes", "last_object_rejected_bytes", "last_object_prior_bytes":
		return publicSize(v)
	case "serials_match", "basic_constraints_valid", "is_ca", "fips_oid_present", "matches_unchained",
		"begin_succeeded", "end_succeeded", "version_preserved", "primary_still_usable", "pin_verified_after_end",
		"verified_after_unblock", "recovery_verified", "factory_values_and_retry_limits_verified", "one_way_authorized_rotation",
		"recreated_after_delete", "agreement_verified", "signature_verified", "decapsulation_verified", "device_signature_and_slot_key_verified",
		"certificate_roundtrip_and_independent_deletion_verified", "imported_key_signature_verified", "metadata_supported",
		"metadata_origin_and_public_key_verified", "moved_key_verified", "deleted_slot_empty", "factory_generation_refused",
		"pin_changed_generation_refused", "pin_puk_changed_generation_refused", "all_changed_generation_and_signature_verified",
		"factory_credential_restoration_refused":
		if b, ok := v.(bool); ok {
			return b
		}
	case "exclusive_with_exclusive_outcome", "shared_with_exclusive_outcome":
		return publicEnum(s, "refused_without_pcsc_code", "pcsc_error", "guard_rejected", "connected")
	case "exclusive_with_exclusive_pcsc_name", "shared_with_exclusive_pcsc_name":
		for _, name := range pcscNames {
			if s == name {
				return name
			}
		}
	case "exclusive_with_exclusive_pcsc_code", "shared_with_exclusive_pcsc_code":
		if n, ok := v.(json.Number); ok {
			i, err := n.Int64()
			if err == nil && pcscNumber(uint64(i)) {
				return n
			}
		}
	case "first_full_refusal_object":
		return publicMatch(s, publicStorageID)
	}
	return profilePublicFact(key, v)
}

func publicFacts(facts map[string]any) map[string]any {
	// The same allowlist applies to typed Go facts and to imported untyped
	// JSON. A malformed individual fact cannot erase its valid neighbors.
	out := make(map[string]any)
	for key, val := range facts {
		if clean := publicFact(key, normalizedFact(val)); clean != nil && clean != "" {
			out[key] = clean
		}
	}
	return out
}

func normalizedFact(val any) any {
	raw, err := reportJSON(val)
	if err != nil {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	return v
}

// RedactReport builds a detached public report. Only registered probe IDs,
// allowlisted metadata and structural observations survive. Run aliases are
// local to this export and cannot identify a device for resume or merge.
func RedactReport(r *Report) *Report {
	if r == nil {
		return nil
	}
	out := &Report{SchemaVersion: ReportSchemaVersion, Source: publicEnum(r.Source, "fake", "hardware"), Redacted: true,
		Device:  DeviceInfo{Firmware: publicMatch(r.Device.Firmware, publicVersion), FIPS: r.Device.FIPS},
		Cleanup: publicEnum(r.Cleanup, "unknown", "reset_pending", "factory_reset"), Probes: make(map[string]ProbeResult)}
	if r.CleanupError != nil {
		o := publicObservation(*r.CleanupError)
		out.CleanupError = &Observation{Failure: o.Failure, SW: o.SW, PCSCCode: o.PCSCCode, PCSCName: o.PCSCName}
	}
	runIDs := make(map[string]string)
	out.Runs = make(map[string]RunInfo)
	for i, id := range slices.Sorted(maps.Keys(r.Runs)) {
		alias := fmt.Sprintf("run-%08d", i+1)
		runIDs[id] = alias
		run := r.Runs[id]
		out.Runs[alias] = RunInfo{
			OS:        publicEnum(run.OS, "linux", "darwin", "windows", "freebsd", "openbsd", "netbsd"),
			Arch:      publicEnum(run.Arch, "amd64", "arm64", "386", "arm", "riscv64", "ppc64le", "s390x"),
			GoVersion: publicMatch(run.GoVersion, publicGoVersion), Backend: publicEnum(run.Backend, "fakeyk", "pcsc"),
			Protocol: publicEnum(run.Protocol, "T=0", "T=1"), StackVersion: publicMatch(run.StackVersion, publicStack),
		}
	}
	out.RunID = runIDs[r.RunID]
	for _, probe := range Probes() {
		p, ok := r.Probes[probe.ID]
		if !ok {
			continue
		}
		status := publicEnum(p.Status, "ok", "skipped", "unsupported", "unmodeled", "guard_rejected", "failed_transport", "error", "interrupted", "crash_recovered", "crash_needs_replug")
		if status == "" {
			status = "unknown"
		}
		result := ProbeResult{Status: status, Facts: publicFacts(p.Facts)}
		addPublicEvidence(probe.ID, p, r.Redacted, result.Facts)
		for _, o := range p.Observations {
			result.Observations = append(result.Observations, publicObservation(o))
		}
		for _, id := range p.RunIDs {
			if alias, ok := runIDs[id]; ok {
				result.RunIDs = append(result.RunIDs, alias)
			}
		}
		out.Probes[probe.ID] = result
	}
	for id, p := range r.Probes {
		op, size, ok := FragileTrialID(id)
		if !ok {
			continue
		}
		result := fragilePublicResult(op, size, p, r.Redacted)
		if r.Redacted && !fragilePublicVersionMatches(result, out.Device.Firmware) {
			result = fragileUnknownPublic(op, size)
		}
		if !r.Redacted && (result.Facts["outcome"] == "clean" || result.Facts["outcome"] == "crash" || result.Facts["outcome"] == "response_lost") {
			if _, err := checkFragileTrial(r, fragileTrial{op, size}, p); err != nil {
				result = fragileUnknownPublic(op, size)
			}
		}
		result.RunIDs = nil
		for _, rid := range p.RunIDs {
			if alias, ok := runIDs[rid]; ok {
				result.RunIDs = append(result.RunIDs, alias)
			}
		}
		out.Probes[id] = result
	}
	return out
}
