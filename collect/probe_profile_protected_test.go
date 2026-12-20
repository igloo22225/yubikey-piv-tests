package collect

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const protectedTestID = "P.protected_object"

func runProtectedObject(t *testing.T, fw *fakeyk.Firmware, reply func(cmd, resp []byte) []byte) ProbeResult {
	t.Helper()
	var b smartcard.Backend = fakeyk.NewBackend(fakeyk.NewTest(t, fw, policyTestSerial))
	if reply != nil {
		b = policyTestBackend{b, reply}
	}
	return runPolicyTest(t, b, protectedTestID).Probes[protectedTestID]
}

// protectedRespond replaces the recorded response of the named exchange in
// place, keeping its SW and data length consistent, and returns its index.
func protectedRespond(t *testing.T, obs []Observation, step, response string) int {
	t.Helper()
	i := slices.IndexFunc(obs, func(o Observation) bool { return o.Step == step })
	if i < 0 {
		t.Fatalf("missing step %s", step)
	}
	o := &obs[i]
	o.ResponseHex, o.ResponseBytes, o.SW = response, len(response)/2-2, response[len(response)-4:]
	return i
}

func TestProtectedObjectStages(t *testing.T) {
	for _, tc := range []struct {
		fw    *fakeyk.Firmware
		gated bool
	}{
		{fakeyk.Firmware437, false},
		{fakeyk.Firmware574FIPS, true},
	} {
		t.Run(tc.fw.String(), func(t *testing.T) {
			r := runProtectedObject(t, tc.fw, nil)
			if err := validateProfilePolicy(protectedTestID, r); err != nil {
				t.Fatal(err, r.Detail)
			}
			want := map[string]any{"seeded_at": "factory", "factory.write_sw": "9000", "protected_object_gate": "complete"}
			for _, stage := range policyStages {
				want[stage+".pin_state_before"] = "not_verified"
				want[stage+".pin_state_after"] = "verified"
				want[stage+".before_read_sw"] = "6982"
				want[stage+".before_read"] = "security_status"
				want[stage+".after_read_sw"] = "9000"
				want[stage+".after_read"] = "marker_match"
				if tc.gated && stage != "all_changed" {
					want[stage+".after_read_sw"] = "6985"
					want[stage+".after_read"] = "conditions_not_met"
				}
			}
			if !maps.Equal(want, r.Facts) {
				t.Fatalf("facts: %v; want %v", r.Facts, want)
			}
			bad := r
			bad.Facts = maps.Clone(r.Facts)
			bad.Facts["factory.before_read"] = "marker_match"
			if validateProfilePolicy(protectedTestID, bad) == nil {
				t.Fatal("accepted changed read outcome")
			}
		})
	}
}

func TestProtectedObjectWriteRefusal(t *testing.T) {
	for _, refusals := range []int{1, 3, 4} {
		t.Run(fmt.Sprintf("refusals=%d", refusals), func(t *testing.T) {
			writes := 0
			r := runProtectedObject(t, fakeyk.Firmware437, func(cmd, resp []byte) []byte {
				if bytes.Equal(cmd, protectedObjectWriteCommand()) {
					writes++
					if writes <= refusals {
						// Even if the marker is physically present, the fixture
						// must not read it based on a refused write.
						return []byte{0x69, 0x85}
					}
				}
				return resp
			})
			if writes != min(refusals+1, 4) || r.Status != "error" || r.Facts["protected_object_gate"] != "not_established" {
				t.Fatal(writes, r.Status, r.Facts)
			}
			for _, stage := range policyStages[:refusals] {
				if r.Facts[stage+".write_sw"] != "6985" || r.Facts[stage+".before_read_sw"] != nil || r.Facts[stage+".after_read_sw"] != nil {
					t.Fatalf("treated refused %s PUT as read: %v", stage, r.Facts)
				}
			}
			if refusals < 4 {
				if r.Facts["seeded_at"] != policyStages[refusals] || r.Facts["all_changed.after_read"] != "marker_match" {
					t.Fatalf("lost partial evidence: %v", r.Facts)
				}
			} else if r.Facts["seeded_at"] != nil {
				t.Fatalf("claimed a seeded object: %v", r.Facts)
			}
			r.Status = "ok"
			if validateProfilePolicy(protectedTestID, r) == nil {
				t.Fatal("accepted incomplete read coverage")
			}
		})
	}
}

func TestProtectedObjectRetainedPIN(t *testing.T) {
	for _, retained := range []bool{false, true} {
		t.Run(fmt.Sprintf("retained_after_logout=%t", retained), func(t *testing.T) {
			// Only modify status samples after the fixture's PUT (never a reset).
			seeded, samples := false, 0
			r := runProtectedObject(t, fakeyk.Firmware574, func(cmd, resp []byte) []byte {
				if bytes.Equal(cmd, protectedObjectWriteCommand()) {
					seeded = true
				}
				if cmd[1] == pivtest.InsReset {
					seeded = false
				}
				if seeded && bytes.Equal(cmd, idleStatusCommand()) {
					samples++
					if samples == 1 || samples == 2 && retained {
						return []byte{0x90, 0}
					}
				}
				return resp
			})
			if retained {
				if r.Status != "error" || !strings.Contains(r.Detail, "could not establish unverified PIN") || r.Facts["factory.pin_state_before"] != "verified" || r.Facts["factory.before_read_sw"] != nil {
					t.Fatal(r.Status, r.Detail, r.Facts)
				}
				r.Status = "ok"
				if validateProfilePolicy(protectedTestID, r) == nil {
					t.Fatal("accepted retained PIN as unverified")
				}
				return
			}
			if err := validateProfilePolicy(protectedTestID, r); err != nil || r.Facts["factory.pin_state_before"] != "not_verified" {
				t.Fatal(err, r.Detail, r.Facts)
			}
			positions := make(map[string]int)
			for i, o := range r.Observations {
				positions[o.Step] = i
			}
			for _, stage := range policyStages {
				switched, didSwitch := positions[stage+".restore_piv.1"]
				mutual := positions[stage+".read_mutual.1"]
				status := positions[stage+".pin_before.1"]
				if didSwitch != (stage == "factory") || didSwitch && switched >= mutual || mutual >= status || status+1 != positions[stage+".before_read.1"] {
					t.Fatalf("%s: reads require management auth after the final switch and adjacent PIN status", stage)
				}
			}
		})
	}
}

func TestProtectedObjectIncompleteEvidence(t *testing.T) {
	r := runProtectedObject(t, fakeyk.Firmware574FIPS, nil)
	if err := validateProfilePolicy(protectedTestID, r); err != nil {
		t.Fatal(err, r.Detail)
	}
	for _, tc := range []struct {
		name, step, response, missingFact string
	}{
		{"auth_refusal", "factory.write_mutual.3", "6985", "factory.write_sw"},
		{"malformed_put", "factory.write.1", "019000", "seeded_at"},
		{"nonterminal_put", "factory.write.1", "6100", "seeded_at"},
		{"public_missing", "factory.public_read.1", "6a82", "factory.before_read_sw"},
		{"public_wrong_aid", "factory.public_read.1", "7e034f01009000", "factory.before_read_sw"},
		{"unknown_status", "factory.pin_before.1", "6300", "factory.before_read_sw"},
		{"legacy_status_on_modern_card", "factory.pin_before.1", "6303", "factory.before_read_sw"},
		{"malformed_status", "factory.pin_before.1", "0163c3", "factory.before_read_sw"},
		{"blocked", "factory.pin_before.1", "6983", "factory.before_read_sw"},
		{"malformed_refusal", "factory.before_read.1", "006982", "factory.before_read"},
		{"lost_pin_setup", "factory.verify.1", "6985", "factory.after_read_sw"},
		{"malformed_verify", "factory.verify.1", "019000", "factory.after_read_sw"},
		{"pin_not_verified_after_submit", "factory.pin_after.1", "63c3", "factory.after_read_sw"},
		{"malformed_change", "change_pin.1", "019000", "pin_changed.before_read_sw"},
		{"malformed_rotation", "rotation.set_key.1", "019000", "all_changed.before_read_sw"},
		{"missing_response_data", "factory.after_read.1", "9000", "factory.after_read"},
		{"empty_object", "factory.after_read.1", "53009000", "factory.after_read"},
		{"wrong_marker", "factory.after_read.1", "53030101589000", "factory.after_read"},
		{"bare_marker", "factory.after_read.1", hex.EncodeToString([]byte(protectedObjectMarker)) + "9000", "factory.after_read"},
		{"trailing_tlv", "factory.after_read.1", hex.EncodeToString(pivtest.EncodeTLV(0x53, []byte(protectedObjectMarker))) + "fe009000", "factory.after_read"},
		{"absent", "factory.after_read.1", "6a82", "factory.after_read"},
		{"card_fault", "factory.after_read.1", "6f00", "factory.after_read"},
		{"no_final_match", "all_changed.after_read.1", "6985", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := r
			bad.Observations = slices.Clone(r.Observations)
			i := protectedRespond(t, bad.Observations, tc.step, tc.response)
			w := policyRecord{remaining: bad.Observations}
			f := policyFixture{at: w.at, auth: w.auth, facts: make(map[string]any)}
			if err := f.run(protectedTestID); err == nil || f.facts["protected_object_gate"] != "not_established" || f.facts[tc.missingFact] != nil {
				t.Fatal(err, f.facts)
			}
			if len(w.remaining) != len(bad.Observations)-i-1 {
				t.Fatal("fixture did not stop at the inconclusive exchange")
			}
			if tc.name == "pin_not_verified_after_submit" && f.facts["factory.pin_state_after"] != "not_verified" {
				t.Fatal("successful submission misreported as verified", f.facts)
			}
			bad.Facts = f.facts // even internally consistent partial facts cannot qualify
			if validateProfilePolicy(protectedTestID, bad) == nil {
				t.Fatal("validated inconclusive evidence")
			}
		})
	}
}

func TestProtectedObjectReadControls(t *testing.T) {
	// Preserve the successful seed and all eight GETs. Positive reads must
	// match the marker even in the before-PIN arm, and an early positive
	// cannot substitute for a missing final positive control.
	r := runProtectedObject(t, fakeyk.Firmware437, nil)
	if err := validateProfilePolicy(protectedTestID, r); err != nil {
		t.Fatal(err, r.Detail)
	}
	match := hex.EncodeToString(pivtest.EncodeTLV(0x53, []byte(protectedObjectMarker))) + "9000"
	protectedRespond(t, r.Observations, "factory.before_read.1", match)
	r.Facts["factory.before_read"], r.Facts["factory.before_read_sw"] = "marker_match", "9000"
	if err := validateProfilePolicy(protectedTestID, r); err != nil {
		t.Fatalf("failed to report the observed before-PIN marker: %v", err)
	}
	protectedRespond(t, r.Observations, "all_changed.after_read.1", "6985")
	r.Facts["all_changed.after_read"], r.Facts["all_changed.after_read_sw"] = "conditions_not_met", "6985"
	if err := validateProfilePolicy(protectedTestID, r); err == nil || !strings.Contains(err.Error(), "missing exact post-PIN") {
		t.Fatalf("validated without the final positive read: %v", err)
	}
	protectedRespond(t, r.Observations, "all_changed.after_read.1", "6101")
	r.Observations = append(r.Observations, Observation{Step: "all_changed.after_read.2", CommandHex: "00c0000001", ResponseHex: "6985", SW: "6985"})
	if err := validateProfilePolicy(protectedTestID, r); err == nil || !strings.Contains(err.Error(), "GET RESPONSE") {
		t.Fatalf("attributed GET RESPONSE refusal to the protected GET: %v", err)
	}
}

func TestProtectedObjectPublicBounds(t *testing.T) {
	for name, value := range map[string]any{
		"seeded_at": "slot_9c", "protected_object_gate": "unknown reader", "factory.after_read": "secret",
		"factory.pin_state_before": "retry:abcdef", "factory.before_read_sw": 0x6982, "factory.after_read_sw": "deadbeef",
		"factory.read_hex": "9000", "factory.before_read_sw.hex": "9000", "somewhere.write_sw": "9000",
	} {
		if v := protectedObjectPublicFact(name, value); v != nil && v != "" {
			t.Errorf("public %s leaked %v", name, v)
		}
	}
	for _, step := range []string{"factory.before_read.1.raw", "factory.before_read.513", "factory.before_read.01", "factory.key_material.1", "reader.write.1"} {
		if protectedObjectPublicStep(step) {
			t.Errorf("unbounded public step %s", step)
		}
	}
}
