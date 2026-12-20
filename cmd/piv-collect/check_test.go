package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

func TestFirstPassRequiresEvidence(t *testing.T) {
	probe := collect.Probe{ID: "E.resident_slots"}
	device := collect.DeviceInfo{Serial: 42, Firmware: "5.2.4"}
	p := collect.ProbeResult{Status: "ok", Observations: []collect.Observation{{Step: "generate.1", CommandHex: "0047009c00", ResponseHex: "9000", SW: "9000"}}}
	if _, ok := probeCoverage(probe, p, true, device); ok {
		t.Fatal("counted a partial key pool")
	}
	p.Status = "unsupported"
	p.Observations[0].SW = "6a80"
	if _, ok := probeCoverage(probe, p, true, device); ok {
		t.Fatal("accepted status not present in transcript")
	}
	p.Observations[0].ResponseHex = "6a80"
	if _, ok := probeCoverage(probe, p, true, device); ok {
		t.Fatal("accepted single-slot refusal as a completed resident pool")
	}
	probe.ID = "E.sign_rsa4096"
	p.Observations[0].CommandHex = "0047009c0bac09800116aa0103ab0101"
	if _, ok := probeCoverage(probe, p, true, device); !ok {
		t.Fatal("lost measured card refusal")
	}
	p.Status = "skipped"
	if _, ok := probeCoverage(probe, p, true, device); ok {
		t.Fatal("accepted arbitrary skipped probe")
	}
	agree := collect.ProbeResult{Status: "unsupported", Observations: []collect.Observation{{Step: "agree.1", CommandHex: "0087e19d047c028200", ResponseHex: "6a81", SW: "6a81"}}}
	if _, ok := probeCoverage(collect.Probe{ID: "E.agree_x25519"}, agree, true, device); !ok {
		t.Fatal("lost measured key agreement refusal")
	}
	p = collect.ProbeResult{Status: "ok", Facts: map[string]any{"signature_verified": true, "modulus_bits": 4096},
		Observations: []collect.Observation{{Step: "version", CommandHex: "00fd000000", ResponseHex: "0502049000", ResponseBytes: 3, SW: "9000"}}}
	if _, ok := probeCoverage(probe, p, true, device); ok {
		t.Fatal("accepted an unrelated GET VERSION as an RSA-4096 signature")
	}
	p.Observations = append(p.Observations,
		collect.Observation{Step: "generate.3", CommandHex: "0047009c0bac09800116aa0103ab0101", ResponseHex: "6100", SW: "6100"},
		collect.Observation{Step: "sign.1", CommandHex: "1087169c01ff", ResponseHex: "9000", SW: "9000"})
	if label, ok := probeCoverage(probe, p, true, device); !ok {
		t.Fatalf("rejected chained RSA-4096 signature evidence: %s", label)
	}
	if label, ok := probeCoverage(collect.Probe{ID: "F.touch_always", Interactive: true}, p, false, device); ok || label != "awaiting operator action" {
		t.Fatal(label)
	}
}

func TestTouchCountersWithoutSignaturesRemainOpen(t *testing.T) {
	p := collect.ProbeResult{Status: "ok", Facts: map[string]any{"signatures_verified": 3, "cache_wait_seconds": 20}, Observations: []collect.Observation{{Step: "version", CommandHex: "00fd000000", ResponseHex: "0502049000", ResponseBytes: 3, SW: "9000"}}}
	if _, done := probeCoverage(collect.Probe{ID: "F.touch_cached", Interactive: true}, p, true, collect.DeviceInfo{}); done {
		t.Error("certified cached touch using only a version read and claimed counters")
	}
}

func TestCheckScopesDoNotSilentlyPromoteHistoricalCoverage(t *testing.T) {
	// Only the checker reads this synthetic provenance fixture. It must list
	// open measurements even when identity and cleanup fields are present.
	r := collect.NewReport("hardware", collect.DeviceInfo{Serial: 42, Reader: "scripted", Firmware: "5.2.4"})
	info := r.Runs[r.RunID]
	info.OS = "linux"
	info.Protocol = "T=1"
	info.ATRHex = "3b00"
	r.Runs[r.RunID] = info
	r.Cleanup = "factory_reset"
	path := filepath.Join(t.TempDir(), "empty.json")
	if err := collect.SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scope    string
		ordinary bool
	}{{"", true}, {"current", true}, {"fragile", false}, {"upstream", true}} {
		args := []string{"-serial", "42"}
		if tc.scope != "" {
			args = append(args, "-scope", tc.scope)
		}
		var out bytes.Buffer
		err := checkReport(append(args, path), &out, io.Discard)
		listed := strings.Contains(out.String(), "A.version_serial\tmissing") && strings.Contains(out.String(), "P.protected_object\tmissing")
		if err == nil || listed != tc.ordinary {
			t.Fatalf("scope %q: %v\n%s", tc.scope, err, &out)
		}
	}
}
