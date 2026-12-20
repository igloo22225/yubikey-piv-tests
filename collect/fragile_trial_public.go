package collect

import (
	"encoding/hex"
	"slices"
	"strings"
)

// Build the isolated public schema from scratch. There is no APDU, reader,
// serial, error text, timestamp, runtime/provenance or arbitrary label in it.
// Public facts are an export summary; validateFragileTrial never accepts this
// representation as evidence. Re-exporting a summary applies the same types
// and bounds rather than trusting its existing map or its redacted flag.
func fragilePublicResult(op string, size int, p ProbeResult, publicInput bool) ProbeResult {
	out := ProbeResult{Status: "unknown", Facts: map[string]any{}}
	if !fragileArgs(op, size) {
		return out
	}
	f := out.Facts
	f["operation"], f["newer_bytes"] = op, size
	status := publicEnum(p.Status, "ok", "skipped", "unsupported", "unmodeled", "guard_rejected", "failed_transport", "error", "interrupted", "crash_recovered", "crash_needs_replug", fragileResponseLost)
	if status != "" {
		out.Status = status
	}
	enum := func(key string, labels ...string) {
		x, _ := p.Facts[key].(string)
		if v := publicEnum(x, labels...); v != "" {
			f[key] = v
		}
	}
	for _, stage := range []string{"after", "resume"} {
		enum(stage+"_a", "absent", "original", "replacement", "changed", "unknown")
		enum(stage+"_b", "absent", "intact", "changed", "unknown")
	}
	enum("recovery", "automatic", "during_polling", "incomplete", "on_resume")
	if x, ok := p.Facts["resume_attempted"].(bool); ok {
		f["resume_attempted"] = x
	}
	for _, name := range []string{"trigger", "old_version"} {
		enum(name+"_kind", "pcsc", "simulated_crash", "guard_rejected", "unmodeled", "other_failure")
		if sw := hexField(p.Facts[name+"_sw"], 2, 2); sw != "" {
			f[name+"_sw"] = sw
		}
		if n, ok := fragileCodeFact(p.Facts[name+"_pcsc_code"]); ok {
			f[name+"_pcsc_code"] = n
		}
	}
	for _, key := range fragileBrackets {
		if n, ok := fragileNumber(p.Facts[key], 0, fragileMaxElapsedMS); ok {
			f[key] = n
		}
	}
	var calls []fragileTimedCall
	if i := slices.IndexFunc(p.Observations, func(o Observation) bool { return o.Step == "timed_recovery" }); i >= 2 {
		times, timesOK := fragileTimes(p.Volatile["reader_sample_ms"])
		code, codeOK := fragilePCSC(p.Observations[i-1])
		if timesOK && codeOK && p.Observations[i-2] == (Observation{Step: "reader_present"}) && p.Observations[i-1].Step == "trigger_part_1" {
			r := fragileRecord{remaining: p.Observations[i+1:]}
			calls, _ = r.timedCalls(p, times, code)
		}
	} else if publicInput && len(p.Observations) == 0 {
		calls = fragilePublicCalls(p.Facts["recovery_calls"])
	}
	if len(calls) > 0 {
		f["recovery_calls"] = calls
		f["timing_reference"] = "pre_trigger_reader_sample_start"
	}
	// A clean summary has only operation, newer_bytes and the three measured
	// fields checked below, apart from the runner's subsequent cleanup facts.
	cleanFields := len(f) == 5
	enum("post_trial_reset", "succeeded", "failed", "succeeded_on_resume")
	if f["post_trial_reset"] == "failed" || f["post_trial_reset"] == "succeeded_on_resume" {
		enum("post_trial_reset_first_failure", "guard_rejected", "failed_transport", "error", "unmodeled", "interrupted")
		if f["post_trial_reset_first_failure"] != nil {
			if sw := hexField(p.Facts["post_trial_reset_first_sw"], 2, 2); sw != "" {
				f["post_trial_reset_first_sw"] = sw
			}
			if code, ok := fragileCodeFact(p.Facts["post_trial_reset_first_pcsc_code"]); ok {
				f["post_trial_reset_first_pcsc_code"] = code
			}
		}
	}
	outcome := "unknown"
	if len(p.Observations) > 0 {
		outcome, _ = validateFragileTrial(op, size, p)
	} else if _, ok := fragileNumber(p.Facts["newer_bytes"], size, size); publicInput && ok && p.Facts["operation"] == op {
		// A stripped presentation can round-trip; it cannot certify a run.
		x, _ := p.Facts["outcome"].(string)
		switch x {
		case "clean":
			if status == "ok" && cleanFields && f["trigger_sw"] == "9000" && f["after_a"] == fragileExpectedA(op) && f["after_b"] == "intact" {
				outcome = "clean"
			}
		case "crash":
			if status == "crash_recovered" && fragilePublicRecovery(f) && (p.Facts["recovery_calls"] == nil || len(calls) != 0) {
				outcome = "crash"
			}
		case fragileResponseLost:
			if status == fragileResponseLost && classifyFragileCalls(f, calls) == fragileResponseLost && fragileLostReplyReadbacks(f) {
				outcome = fragileResponseLost
			}
		}
	}
	f["outcome"] = outcome
	if outcome == fragileResponseLost {
		out.Status = fragileResponseLost
		f["measurement"] = op + "_acknowledgement_not_received"
		f["evidence_basis"] = "fresh_serial_verified_a_" + f["after_a"].(string) + "_b_intact"
	}
	if outcome == "crash" {
		out.Status = "crash_recovered" // the verified result, even for a historical refusal
		// The scheduler uses a binary crash/clean outcome. Name what was
		// actually observed as well, particularly for a delete where an
		// absent A cannot distinguish a committed write from target loss.
		if len(calls) > 0 {
			f["evidence_basis"] = classifyFragileCalls(f, calls)
			f["measurement"] = "fixture_associated_transport_disruption"
		} else if f["trigger_kind"] == "pcsc" {
			f["evidence_basis"] = "observed_transport_disruption_and_recovered_layout"
		} else {
			f["evidence_basis"] = "fakeyk_err_crashed"
		}
	}
	if outcome == "unknown" && (status == "ok" || status == "crash_recovered" || status == fragileResponseLost) {
		// The probe claimed a closed result but its evidence did not check.
		// None of its asserted diagnostic/survivor fields are verified.
		return fragileUnknownPublic(op, size)
	}
	return out
}

func fragileUnknownPublic(op string, size int) ProbeResult {
	return ProbeResult{Status: "unknown", Facts: map[string]any{"operation": op, "newer_bytes": size, "outcome": "unknown"}}
}

// fragileVersionMatches binds a raw three-byte GET VERSION payload to the
// report firmware. The PIV applet of qualified prerelease firmware (such as
// 6.0.0-beta.1) answers 0.0.1; GA firmware answers its major.minor.patch.
func fragileVersionMatches(version []byte, firmware string) bool {
	if strings.Contains(firmware, "-") {
		firmware = "0.0.1"
	}
	return len(version) == 3 && idVersionString(version) == firmware
}

// GET VERSION is the only timed response payload retained in a public trial.
// Compare its three bytes to the enclosing firmware after rebuilding the calls.
func fragilePublicVersionMatches(p ProbeResult, firmware string) bool {
	calls, _ := p.Facts["recovery_calls"].([]fragileTimedCall)
	for _, c := range calls {
		if c.Step != "old_version_returned_version" {
			continue
		}
		version, err := hex.DecodeString(c.VersionHex)
		if err != nil || !fragileVersionMatches(version, firmware) {
			return false
		}
	}
	return true
}

// Rebuild each diagnostic from permitted event names and bounded numbers;
// don't export a caller-supplied object even on a second public export.
func fragilePublicCalls(v any) []fragileTimedCall {
	var calls []fragileTimedCall
	switch list := v.(type) {
	case []fragileTimedCall:
		if len(list) > 5+2*fragileFreshAttempts {
			return nil
		}
		calls = slices.Clone(list)
	case []any:
		if len(list) > 5+2*fragileFreshAttempts {
			return nil
		}
		for _, item := range list {
			m, _ := item.(map[string]any)
			s, ok := fragileNumber(m["start_ms"], 0, fragileMaxElapsedMS)
			e, endOK := fragileNumber(m["end_ms"], s, fragileMaxElapsedMS)
			if !ok || !endOK {
				return nil
			}
			step, _ := m["event"].(string)
			var code uint32
			// Older json/v2 exports wrote a zero for successful calls under
			// omitempty. Zero means no error code; never infer one from it.
			_, zero := fragileNumber(m["pcsc_code"], 0, 0)
			if m["pcsc_code"] != nil && !zero {
				code, ok = fragileCodeFact(m["pcsc_code"])
				if !ok {
					return nil
				}
			}
			version := hexField(m["version_hex"], 3, 3)
			if m["version_hex"] != nil && version == "" {
				return nil
			}
			calls = append(calls, fragileTimedCall{Step: step, Start: s, End: e, Code: code, VersionHex: version})
		}
	default:
		return nil
	}
	for i, c := range calls {
		if c.VersionHex != "" && (c.Step != "old_version_returned_version" || c.Code != 0 || hexField(c.VersionHex, 3, 3) != c.VersionHex) {
			return nil
		}
		if publicEnum(c.Step, "reader_present", "reader_absent", "reader_unknown", "trigger", "old_version", "old_version_returned_version", "old_version_other_result", "close_old", "fresh_identity_attempt_failed", "fresh_identity_attempt_other_failure", "fresh_serial_admitted_same_reader", "fresh_serial_admitted_different_reader") == "" || c.Start < 0 || c.End < c.Start || c.End > fragileMaxElapsedMS || i > 0 && c.Start < calls[i-1].End || c.Code != 0 && !pcscNumber(uint64(c.Code)) {
			return nil
		}
	}
	return calls
}

// Presentation consistency only; a public summary cannot certify a trial.
func fragilePublicRecovery(f map[string]any) bool {
	phase := "after"
	switch f["recovery"] {
	case "during_polling":
		calls, _ := f["recovery_calls"].([]fragileTimedCall)
		if f["resume_attempted"] != nil || f["resume_a"] != nil || f["resume_b"] != nil {
			return fragileHistoricalRebound(f, calls, classifyFragileCalls(f, calls))
		}
	case "automatic":
		if f["resume_attempted"] != nil || f["resume_a"] != nil || f["resume_b"] != nil {
			return false
		}
	case "on_resume":
		if f["resume_attempted"] != true || f["after_a"] != nil || f["after_b"] != nil {
			return false
		}
		phase = "resume"
	default:
		return false
	}
	if (f[phase+"_a"] != "absent" && f[phase+"_a"] != "changed") || f[phase+"_b"] != "intact" {
		return false
	}
	if f["old_version_kind"] != f["trigger_kind"] || f["trigger_sw"] != nil || f["old_version_sw"] != nil {
		return false
	}
	switch f["trigger_kind"] {
	case "simulated_crash":
		if f["recovery_calls"] != nil || f["recovery"] == "during_polling" {
			return false
		}
		for _, k := range fragileBrackets {
			if f[k] != nil {
				return false
			}
		}
		return f["trigger_pcsc_code"] == nil && f["old_version_pcsc_code"] == nil
	case "pcsc":
		if calls, ok := f["recovery_calls"].([]fragileTimedCall); ok {
			return fragileTimedBasis(f, calls) != ""
		}
		if f["recovery"] == "during_polling" {
			return false
		}
		code, ok := fragileCodeFact(f["trigger_pcsc_code"])
		old, oldOK := fragileCodeFact(f["old_version_pcsc_code"])
		if !ok || !fragileCrashCode(code) || !oldOK || !fragileStaleHandleCode(old) {
			return false
		}
		var b [4]int
		for i, k := range fragileBrackets {
			var ok bool
			b[i], ok = fragileNumber(f[k], 0, fragileMaxElapsedMS)
			if !ok {
				return false
			}
		}
		return b[0] <= b[1] && b[0] <= b[2] && b[1] <= b[3] && b[2] <= b[3]
	}
	return false
}
