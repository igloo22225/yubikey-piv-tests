package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

// checkReport is offline: the serial names the report to certify, not a card
// to open. Check individual experiments, including the operator-only ones.
func checkReport(args []string, out, log io.Writer) error {
	ordinary := collect.Probes()
	f := flag.NewFlagSet("check", flag.ContinueOnError)
	f.SetOutput(log)
	serial := f.Uint64("serial", 0, "expected physical device serial")
	scope := f.String("scope", "current", fmt.Sprintf("coverage: current (%d probes), fragile (isolated G.3), or upstream (both)", len(ordinary)))
	if err := f.Parse(args); err != nil {
		return err
	}
	if *serial == 0 || *serial > 0xffffffff || f.NArg() != 1 {
		return errors.New("usage: piv-collect check -serial N [-scope current|fragile|upstream] PRIVATE-REPORT")
	}
	var probes []collect.Probe
	switch *scope {
	case "current", "upstream":
		probes = ordinary
	case "fragile": // checked separately below: adaptive trials are not part of the ordinary registry
	default:
		return fmt.Errorf("unknown check scope %q", *scope)
	}
	r, err := collect.LoadReport(f.Arg(0))
	if err != nil {
		return err
	}
	if r.Redacted || r.Source != "hardware" || uint64(r.Device.Serial) != *serial || r.Device.Firmware == "" {
		return errors.New("expected a private hardware report for the specified serial")
	}
	if r.ActiveProbe != "" || r.Cleanup != "factory_reset" || r.CleanupError != nil {
		return errors.New("device cleanup is not confirmed")
	}
	for _, run := range r.Runs {
		if run.Backend != "pcsc" || run.OS != "linux" || !validSHA256(run.ExecutableSHA256) || run.Protocol == "" || run.ATRHex == "" {
			return errors.New("expected Linux PC/SC and collector provenance for this first-pass roster")
		}
	}
	fmt.Fprintf(out, "%d firmware=%s fips=%t cleanup=%s scope=%s\n", r.Device.Serial, r.Device.Firmware, r.Device.FIPS, r.Cleanup, *scope)
	missing := 0
	for _, probe := range probes {
		result, present := r.Probes[probe.ID]
		label, done := probeCoverage(probe, result, present, r.Device)
		if done && probe.ID == "A.version_serial" {
			if err := collect.CheckProfileIdentity(r); err != nil {
				label, done = err.Error(), false
			}
		}
		fmt.Fprintf(out, "%s\t%s\n", probe.ID, label)
		if !done {
			missing++
		}
	}
	var incomplete error
	if missing != 0 {
		incomplete = fmt.Errorf("%d functional checks still open", missing)
	}
	if *scope == "fragile" || *scope == "upstream" {
		lines, err := collect.CheckFragileEvidence(r)
		for _, line := range lines {
			fmt.Fprintln(out, line)
		}
		incomplete = errors.Join(incomplete, err)
	}
	if incomplete != nil {
		return incomplete
	}
	switch *scope {
	case "current":
		fmt.Fprintf(out, "Scope: %d probes. Isolated storage crash/recovery (G.3) is checked separately with -scope fragile.\n", len(probes))
		fmt.Fprintln(out, "Current collection complete, including populated protected-object readback.")
	case "fragile":
		fmt.Fprintln(out, "Isolated storage characterization complete for the tested layouts.")
	case "upstream":
		fmt.Fprintf(out, "%d-probe collection and isolated storage characterization complete for the tested layouts.\n", len(probes))
	}
	return nil
}

func probeCoverage(probe collect.Probe, result collect.ProbeResult, present bool, device collect.DeviceInfo) (string, bool) {
	if !present {
		if probe.Interactive {
			return "awaiting operator action", false
		}
		return "missing", false
	}
	if result.Status == "error" || result.Status == "guard_rejected" || result.Status == "failed_transport" || result.Status == "interrupted" {
		return result.Status + ": " + result.Detail, false
	}
	if probe.Group == "P" {
		if err := collect.CheckProfileEvidence(probe.ID, result); err != nil {
			return err.Error(), false
		}
		// Report the distinction between a completed fixture and a policy
		// conclusion. For example an absent object cannot prove read support.
		if probe.ID == "P.provisioning" {
			return fmt.Sprintf("measured: generation=%s, protected read (object as found after reset)=%s", result.Facts["generation_transition"], result.Facts["protected_read_transition"]), true
		}
		if probe.ID == "P.protected_object" {
			return "measured: populated Printed Information before and after PIN verification at all four stages; final marker verified", true
		}
		if probe.ID == "P.explicit_never" && result.Facts["explicit_never.policy_source"] == "not_established" {
			return "generation measured; effective policy not established", true
		}
		return "measured", true
	}
	for _, o := range result.Observations {
		if err := o.CheckTranscript(); err != nil {
			return err.Error(), false
		}
	}
	if len(result.Observations) == 0 {
		return "no transcript evidence", false
	}
	last := result.Observations[len(result.Observations)-1]
	if result.Status == "skipped" && probe.ID == "C.fips_factory_credentials" {
		version := result.Observations[0]
		raw, _ := hex.DecodeString(version.ResponseHex)
		if !device.FIPS || strings.HasPrefix(version.CommandHex, "00fd0000") && version.SW == "9000" && len(raw) == 5 && raw[0] > 0 && (raw[0] < 5 || raw[0] == 5 && raw[1] < 7) {
			return "historical fixture skipped for this edition/version; no provisioning behavior inferred", true
		}
	}
	if result.Status == "unsupported" || result.Status == "skipped" && (probe.ID == "E.mlkem768" || probe.ID == "E.mlkem1024") {
		if fixtureRefused(probe.ID, last) {
			return fmt.Sprintf("unsupported for this fixture: %s SW %s", last.Step, last.SW), true
		}
	}
	if result.Status != "ok" {
		return result.Status + ": " + result.Detail, false
	}
	if err := functionalFacts(probe.ID, result); err != nil {
		return err.Error(), false
	}
	return "measured", true
}

// Match the refused operation, not just its SW. A refusal during setup or
// midway through a 24-slot pool must leave the corresponding check open.
func fixtureRefused(id string, o collect.Observation) bool {
	if o.ResponseBytes != 0 {
		return false
	}
	switch o.SW {
	case "6a80", "6a81", "6d00", "6985":
	default:
		return false
	}
	if k, ok := keyFixtures[id]; ok {
		// Key agreement can also refuse to use the key it just generated.
		return strings.HasPrefix(o.Step, "generate.") && o.CommandHex == "00"+k.generate() ||
			k.use == "agree" && o.Step == "agree.1" && strings.HasPrefix(o.CommandHex, "00"+k.auth())
	}
	switch id {
	case "C.set_pin_retries":
		return o.Step == "set_retries_4_5.1" && o.CommandHex == "00fa040500"
	case "E.move_delete":
		return o.Step == "move.1" && o.CommandHex == "00f6838200"
	case "E.import_p256":
		return o.Step == "import.1" && strings.HasPrefix(o.CommandHex, "00fe1182")
	case "E.attest_generated":
		return o.Step == "attest.1" && strings.HasPrefix(o.CommandHex, "00f99a00")
	}
	if rotation, ok := strings.CutPrefix(id, "D.rotate_"); ok && rotateHeaders[rotation] != "" {
		return o.Step == "set_key.1" && strings.HasPrefix(o.CommandHex, "00ffffff"+rotateHeaders[rotation])
	}
	return false
}

// SET MANAGEMENT KEY Lc, algorithm, key reference and key length.
var rotateHeaders = map[string]string{"3des": "1b039b18", "aes128": "13089b10", "aes192": "1b0a9b18", "aes256": "230c9b20"}

// keyFixture is the key a probe generates, the GENERAL AUTHENTICATE step
// (sign, agree or decapsulate) that must use it, and the facts recorded only
// after the host verified the card's result.
type keyFixture struct{ slot, alg, pin, use, facts string }

// generate is the expected GENERATE after CLA: PIN policy pin, touch never.
func (k keyFixture) generate() string {
	return "4700" + k.slot + "0bac098001" + k.alg + "aa01" + k.pin + "ab0101"
}

// auth is GENERAL AUTHENTICATE with the generated key, after CLA.
func (k keyFixture) auth() string { return "87" + k.alg + k.slot }

var keyFixtures = map[string]keyFixture{
	"E.sign_rsa1024": {"9c", "06", "03", "sign", "signature_verified=true modulus_bits=1024"},
	"E.sign_rsa2048": {"9c", "07", "03", "sign", "signature_verified=true modulus_bits=2048"},
	"E.sign_rsa3072": {"9c", "05", "03", "sign", "signature_verified=true modulus_bits=3072"},
	"E.sign_rsa4096": {"9c", "16", "03", "sign", "signature_verified=true modulus_bits=4096"},
	"E.sign_p256":    {"9c", "11", "02", "sign_2", "signatures_verified=2"},
	"E.sign_p384":    {"9c", "14", "02", "sign_2", "signatures_verified=2"},
	"E.sign_ed25519": {"9c", "e0", "02", "sign_2", "signatures_verified=2"},
	"E.sign_mldsa44": {"9c", "e2", "02", "sign_2", "signatures_verified=2"},
	"E.sign_mldsa65": {"9c", "e3", "02", "sign_2", "signatures_verified=2"},
	"E.sign_mldsa87": {"9c", "e4", "02", "sign_2", "signatures_verified=2"},
	"E.agree_p256":   {"9d", "11", "02", "agree", "agreement_verified=true"},
	"E.agree_p384":   {"9d", "14", "02", "agree", "agreement_verified=true"},
	"E.agree_x25519": {"9d", "e1", "02", "agree", "agreement_verified=true"},
	"E.mlkem768":     {"9d", "e6", "02", "decapsulate", "decapsulation_verified=true"},
	"E.mlkem1024":    {"9d", "e7", "02", "decapsulate", "decapsulation_verified=true"},
}

// evidence pins an ok result to its own operation: a frame of step (or of
// its numbered continuations) whose command after CLA starts with header,
// and facts the collector records only after verifying the outcome, each
// "name" (present) or "name=value".
type evidence struct{ step, header, facts string }

var okEvidence = map[string]evidence{
	"A.version_serial":                 {"piv_serial", "f8", ""},
	"A.read_config":                    {"page_0", "1d00", ""},
	"A.objects":                        {"get_data.7e", "cb3fff", ""},
	"A.objects.bitgt":                  {"get_data.7f61", "cb3fff", ""},
	"A.attestation_certificate":        {"get_data.5fff01", "cb3fff", "der_bytes"},
	"A.metadata":                       {"ref_80", "f70080", ""},
	"B.framing":                        {"version.case1", "fd", ""},
	"B.discovery.command_chaining":     {"first_fragment", "cb3fff", ""},
	"B.response_chaining":              {"read_certificate", "cb3fff", ""},
	"B.pending.nonzero_p1":             {"nonzero_p1", "c001", ""},
	"B.pending.nonzero_p2":             {"nonzero_p2", "c00001", ""},
	"B.pending.interrupt_with_version": {"interrupt_with_version", "fd", ""},
	"C.pin_puk_recovery":               {"unblock", "2c0080", "recovery_verified=true"},
	"C.set_pin_retries":                {"set_retries_4_5", "fa0405", "factory_values_and_retry_limits_verified=true"},
	"C.fips_factory_credentials":       {"all_changed.generate", "47009a", "all_changed_generation_and_signature_verified=true factory_credential_restoration_refused=true"},
	"D.one_way":                        {"answer_challenge", "87", "one_way_authorized_rotation=true"},
	"E.default_slot_policies":          {"slot_85.generate_defaults", "470085", "slot_9a slot_9c slot_9d slot_9e slot_82 slot_85"},
	"E.attest_generated":               {"attest", "f99a00", "device_signature_and_slot_key_verified=true"},
	"E.slot_certificate":               {"put_certificate.final", "db3fff", "certificate_roundtrip_and_independent_deletion_verified=true"},
	"E.import_p256":                    {"import", "fe1182", "imported_key_signature_verified=true"},
	"E.move_delete":                    {"move", "f68382", "moved_key_verified=true deleted_slot_empty=true"},
	"F.pin_always":                     {"sign_2", "87119c", "signatures_verified=2"},
	"G.object_lifecycle":               {"recreate_put_part_1", "db3fff", "recreated_after_delete=true"},
	"H.transaction":                    {"version_after_end", "fd", "version_preserved=true"},
	"H.share_modes":                    {"version_after_peer_attempts", "fd", "primary_still_usable=true"},
	"I.get_data_validation":            {"short_selector.invalid_params", "cb0000", ""},
	// Verified by functionalFacts from counts or the recorded exchanges.
	"E.resident_slots": {}, "E.slot_objects": {}, "G.resident_rsa_capacity": {}, "G.capacity": {},
	"G.single_object_boundary": {}, "F.touch_always": {}, "F.touch_cached": {}, "H.idle_lifecycle": {},
}

// framingINS covers the single-command B.<kind>.<variant> probes.
var framingINS = map[string]string{"version": "fd", "serial": "f8", "discovery": "cb", "metadata_pin": "f7", "get_response": "c0"}

func evidenceFor(id string) (evidence, bool) {
	if e, ok := okEvidence[id]; ok {
		return e, true
	}
	if k, ok := keyFixtures[id]; ok {
		return evidence{k.use, k.auth(), k.facts}, true
	}
	if rotation, ok := strings.CutPrefix(id, "D.rotate_"); ok && rotateHeaders[rotation] != "" {
		header := rotateHeaders[rotation]
		return evidence{"set_key", "ffffff" + header, "mutual_verified_algorithm=" + header[2:4]}, true
	}
	group, name, _ := strings.Cut(id, ".")
	kind, variant, _ := strings.Cut(name, ".")
	switch {
	case group == "A" && kind == "select":
		return evidence{"select", "a4", ""}, true
	case group == "A" && kind == "metadata":
		return evidence{"ref_" + variant, "f700" + variant, ""}, true
	case group == "B" && framingINS[kind] != "":
		return evidence{name, framingINS[kind], ""}, true
	}
	return evidence{}, false
}

// operationEvidence rejects an ok result whose transcript does not show its
// own operation, such as a valid but unrelated GET VERSION exchange.
func operationEvidence(id string, p collect.ProbeResult) error {
	e, ok := evidenceFor(id)
	if !ok {
		return errors.New("no evidence rule for this probe")
	}
	if k, ok := keyFixtures[id]; ok && !exchanged(p, "generate", k.generate()) {
		return errors.New("missing generation of the expected key")
	}
	if e.step != "" && !exchanged(p, e.step, e.header) {
		return fmt.Errorf("missing %s exchange", e.step)
	}
	for _, fact := range strings.Fields(e.facts) {
		name, want, exact := strings.Cut(fact, "=")
		if got := p.Facts[name]; got == nil || exact && fmt.Sprint(got) != want {
			return fmt.Errorf("missing verified %s", fact)
		}
	}
	return nil
}

// Callers have checked every transcript, so each command has a CLA byte.
func exchanged(p collect.ProbeResult, step, header string) bool {
	for _, o := range p.Observations {
		if (o.Step == step || strings.HasPrefix(o.Step, step+".")) && strings.HasPrefix(o.CommandHex[2:], header) {
			return true
		}
	}
	return false
}

// The functional pass requires these positive results; counting probe IDs
// alone cannot distinguish sampling six slots from verifying 24 live keys.
func functionalFacts(id string, p collect.ProbeResult) error {
	if err := operationEvidence(id, p); err != nil {
		return err
	}
	count := func(name string) int {
		v, err := strconv.Atoi(fmt.Sprint(p.Facts[name]))
		if err != nil {
			return -1
		}
		return v
	}
	switch id {
	case "E.slot_objects":
		if count("distinct_resident_keys") != 24 || count("simultaneously_verified_objects") != 24 || count("signatures_verified_after_storage") != 24 {
			return errors.New("missing 24 distinct resident keys, slot-object readbacks or signatures")
		}
	case "E.resident_slots", "G.resident_rsa_capacity":
		if count("distinct_resident_keys") != 24 || count("signatures_verified_before_storage") != 24 || count("signatures_verified_after_storage") != 24 {
			return errors.New("missing proof of all 24 resident keys before and after storage")
		}
		if id == "E.resident_slots" {
			if count("slot_attestations_verified") != 24 {
				return errors.New("missing 24 verified slot attestations")
			}
			if count("slot_metadata_verified") != 24 {
				refused := false
				for _, o := range p.Observations {
					if o.CommandHex == "00f7009a00" && (o.SW == "6a81" || o.SW == "6d00") {
						refused = true
						break
					}
				}
				if !refused {
					return errors.New("missing slot metadata evidence")
				}
			}
		}
		fallthrough
	case "G.capacity":
		if count("simultaneously_verified_objects") < 1 || count("payload_lower_bound_bytes") < 1 {
			return errors.New("coexisting storage readback missing")
		}
	case "G.single_object_boundary":
		return collect.CheckStorageBoundaryEvidence(p)
	case "F.touch_always", "F.touch_cached":
		return collect.CheckTouchEvidence(id, p)
	case "H.idle_lifecycle":
		for _, trial := range []string{"held_11s", "closed_0s", "closed_2s", "closed_5s", "closed_8s", "closed_11s"} {
			if p.Facts[trial+"_pin_state"] == nil || p.Volatile[trial+"_wait_wall_us"] == nil {
				return fmt.Errorf("missing %s idle trial", trial)
			}
		}
	}
	return nil
}
