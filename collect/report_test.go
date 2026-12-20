package collect

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func newTestReport() *Report {
	return NewReport("fake", DeviceInfo{Serial: 45219037, Firmware: "6.0.0-beta.1", Reader: "private reader", FIPS: true})
}

func readReportFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReportCheckpoint(t *testing.T) {
	r := newTestReport()
	r.ActiveProbe, r.Cleanup = "G.object_lifecycle", "reset_pending"
	r.Probes["example"] = ProbeResult{Status: "ok", Facts: map[string]any{
		"integer": uint64(1<<64 - 1), "binary": []byte{0xab, 0xcc}, "structure": struct{ Z, A int }{2, 1},
	}, Observations: []Observation{{Step: "second", SW: "6100", ResponseBytes: 256}, {Step: "first", SW: "9000", ResponseBytes: 1}}}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	first := readReportFile(t, path)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private checkpoint mode: %v, %v", info, err)
	}
	got, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.CheckDevice(r.Source, r.Device); err != nil {
		t.Fatal(err)
	}
	otherReader := r.Device
	otherReader.Reader += " (second interface)"
	if err := got.CheckDevice(r.Source, otherReader); err == nil {
		t.Fatal("resumed on a different reader with the same serial")
	}
	if got.ActiveProbe != r.ActiveProbe || got.Cleanup != r.Cleanup || got.RunID != r.RunID || !reflect.DeepEqual(got.Runs, r.Runs) {
		t.Fatal("lost checkpoint state or provenance")
	}
	p := got.Probes["example"]
	if p.Facts["integer"] != json.Number("18446744073709551615") || p.Facts["binary"] != "abcc" || !reflect.DeepEqual(p.Observations, r.Probes["example"].Observations) {
		t.Fatalf("lossy round-trip: %#v", p)
	}
	if err := SaveReport(path, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, readReportFile(t, path)) {
		t.Fatal("checkpoint changed across load/save")
	}
	// A reader already holding the old snapshot continues to see it while
	// readers opening the same path get the complete replacement.
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	got.ActiveProbe, got.Cleanup = "", "factory_reset"
	if err := SaveReport(path, got); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := io.ReadAll(old); err != nil || !bytes.Equal(snapshot, first) {
		t.Fatalf("old snapshot changed during replacement: %v", err)
	}
	currentSnapshot := readReportFile(t, path)
	if bytes.Equal(currentSnapshot, first) {
		t.Fatal("new reader saw stale checkpoint")
	}
	p.Facts["invalid"] = make(chan bool)
	if err := SaveReport(path, got); err == nil {
		t.Fatal("encoded a channel")
	}
	if !bytes.Equal(currentSnapshot, readReportFile(t, path)) {
		t.Fatal("failed save damaged the previous checkpoint")
	}
	if err := SaveReport(filepath.Dir(path), r); err == nil {
		t.Fatal("replaced directory")
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".report-*")); len(matches) != 0 {
		t.Fatalf("temporary files left behind: %q", matches)
	}
	current := got.Runs[got.RunID]
	current.ExecutableSHA256 = "different binary"
	got.Runs[got.RunID] = current
	if err := got.CheckDevice(got.Source, got.Device); err == nil {
		t.Fatal("resumed under a different build")
	}
}

func TestReportPublicConformanceFacts(t *testing.T) {
	r := newTestReport()
	r.Probes["H.share_modes"] = ProbeResult{Status: "ok", Facts: map[string]any{
		"exclusive_with_exclusive_outcome": "pcsc_error", "exclusive_with_exclusive_pcsc_name": "SCARD_E_SHARING_VIOLATION",
		// Older collectors also attempted a shared connection, which the local
		// guard always refused before PC/SC; that is not a measurement.
		"shared_with_exclusive_outcome": "guard_rejected",
	}}
	r.Probes["C.pin_puk_recovery"] = ProbeResult{Status: "ok", Facts: map[string]any{
		"verified_after_unblock": false, "recovery_verified": true,
	}}
	r.Probes["I.get_data_validation"] = ProbeResult{Status: "ok", Facts: map[string]any{
		"short_selector.invalid_params": map[string]any{"start_sw": "6a80", "end_sw": "6a80", "chunk_bytes": []int{0}},
	}}
	public := RedactReport(r)
	if got := public.Probes["H.share_modes"].Facts; got["exclusive_with_exclusive_outcome"] != "pcsc_error" || got["exclusive_with_exclusive_pcsc_name"] != "SCARD_E_SHARING_VIOLATION" || got["shared_with_exclusive_outcome"] != nil {
		t.Errorf("PC/SC outcome: %v", got)
	}
	if got := public.Probes["C.pin_puk_recovery"].Facts; got["verified_after_unblock"] != false || got["recovery_verified"] != true {
		t.Errorf("lost lifecycle facts: %v", got)
	}
	want := map[string]any{"start_sw": "6a80", "end_sw": "6a80", "chunk_bytes": []any{0}}
	if got := public.Probes["I.get_data_validation"].Facts["short_selector.invalid_params"]; !reflect.DeepEqual(got, want) {
		t.Errorf("validation summary: got %v, want %v", got, want)
	}
}

func TestReportPublicDecapsulation(t *testing.T) {
	const id = "E.mlkem768"
	const ciphertext, secret = "1122334455667788", "aabbccddeeff0011"
	r := newTestReport()
	r.Probes[id] = ProbeResult{Status: "ok", Facts: map[string]any{
		"decapsulation_verified": true, "ciphertext_bytes": 1088, "shared_secret_bytes": 32,
		"ciphertext": ciphertext, "shared_secret": secret,
		"generate_7f49_children": []map[string]any{{"tag": "88", "value_bytes": 1184, "length_octets": 3, "value_hex": ciphertext}},
		"decapsulate":            map[string]any{"start_sw": "6120", "end_sw": "9000", "chunk_bytes": []int{4, 32}, "response_hex": secret},
	}, Observations: []Observation{
		{Step: "decapsulate", SW: "6120", ResponseBytes: 4, CommandHex: ciphertext},
		{Step: "decapsulate.more.1", SW: "9000", ResponseBytes: 32, ResponseHex: secret},
	}}
	want := map[string]any{
		"decapsulation_verified": true, "ciphertext_bytes": 1088, "shared_secret_bytes": 32,
		"generate_7f49_children": []any{map[string]any{"tag": "88", "value_bytes": 1184, "length_octets": 3}},
		"decapsulate":            map[string]any{"start_sw": "6120", "end_sw": "9000", "chunk_bytes": []any{4, 32}},
	}
	got := RedactReport(r).Probes[id]
	b, err := reportJSON(got)
	if err != nil || !reflect.DeepEqual(got.Facts, want) || len(got.Observations) != 2 || bytes.Contains(b, []byte(ciphertext)) || bytes.Contains(b, []byte(secret)) {
		t.Fatalf("public decapsulation result: %s (%v)", b, err)
	}
	for _, invalid := range []any{-1, 65537, []byte(secret)} {
		r.Probes[id].Facts["ciphertext_bytes"] = invalid
		r.Probes[id].Facts["shared_secret_bytes"] = invalid
		facts := RedactReport(r).Probes[id].Facts
		if facts["ciphertext_bytes"] != nil || facts["shared_secret_bytes"] != nil {
			t.Fatalf("exported invalid size: %#v", invalid)
		}
	}
}

func TestReportRejectsAmbiguousJSON(t *testing.T) {
	r := newTestReport()
	r.Probes["example"] = ProbeResult{Status: "ok", Facts: map[string]any{"one": 1}}
	b, err := reportJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ from, to string }{
		{`"schema_version": 1`, `"schema_version": 2`}, {`"fake"`, `"something else"`},
		{`"source":`, `"Source": "hardware", "source":`}, {`"one": 1`, `"one": 2, "one": 1`},
		{`"probes":`, `"unknown_future_field": true, "probes":`},
	} {
		bad := bytes.Replace(b, []byte(tt.from), []byte(tt.to), 1)
		if bytes.Equal(bad, b) {
			t.Fatalf("ineffective test substitution: %s", tt.from)
		}
		if _, err := decodeReport(bad); err == nil {
			t.Errorf("accepted %s", tt.to)
		}
	}
	if _, err := decodeReport(append(b, []byte("{}")...)); err == nil {
		t.Error("accepted trailing document")
	}
}

func TestObservationCheckTranscript(t *testing.T) {
	o := Observation{Step: "operation", CommandHex: "00fd0000", SW: "6d00", ResponseHex: "6d00"}
	if err := o.CheckTranscript(); err != nil {
		t.Fatalf("rejected an exact card refusal: %v", err)
	}
	for _, mutate := range []func(*Observation){
		func(o *Observation) { o.ResponseHex = "9000" }, func(o *Observation) { o.ResponseBytes = 1 }, func(o *Observation) { o.CommandHex = "00fd00" },
		func(o *Observation) { o.Failure = "guard_rejected" }, func(o *Observation) { o.PCSCCode = "0x80100016" },
	} {
		bad := o
		mutate(&bad)
		if bad.CheckTranscript() == nil {
			t.Errorf("inconsistent exchange accepted: %+v", bad)
		}
	}
}

func TestReportCleanupError(t *testing.T) {
	r := newTestReport()
	r.ActiveProbe, r.Cleanup = "baseline", "unknown"
	r.CleanupError = &Observation{Step: "private reset error context", Failure: "failed_transport", PCSCCode: "0x80100016", PCSCName: "private caller-supplied name", CommandHex: "deadbeef"}
	r.Probes["H.share_modes"] = ProbeResult{Status: "guard_rejected", Observations: []Observation{{Failure: "guard_rejected"}}}
	path := filepath.Join(t.TempDir(), "failed.json")
	if err := SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadReport(path)
	if err != nil || !reflect.DeepEqual(loaded.CleanupError, r.CleanupError) {
		t.Fatalf("lost cleanup error: %v", err)
	}
	public := RedactReport(loaded)
	want := &Observation{Failure: "failed_transport", PCSCCode: "0x80100016", PCSCName: "SCARD_E_NOT_TRANSACTED"}
	if !reflect.DeepEqual(public.CleanupError, want) || public.Probes["H.share_modes"].Observations[0].Failure != "guard_rejected" {
		t.Fatalf("wrong public failures: %+v", public)
	}
	loaded.CleanupError.Failure = "private text"
	if got := RedactReport(loaded).CleanupError.Failure; got != "error" {
		t.Fatalf("untrusted failure class: %q", got)
	}
	if err := SaveReport(path, loaded); err == nil {
		t.Fatal("saved unbounded failure class")
	}
	loaded.Cleanup = "factory_reset"
	loaded.CleanupError = want
	if err := SaveReport(path, loaded); err == nil {
		t.Fatal("accepted stale error after reset")
	}
	loaded.CleanupError = nil
	if err := SaveReport(path, loaded); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(readReportFile(t, path), []byte(`"cleanup_error"`)) {
		t.Fatal("stale cleanup error persisted")
	}
}

func TestReportMerge(t *testing.T) {
	a, b := newTestReport(), newTestReport()
	a.Cleanup, b.Cleanup = "factory_reset", "factory_reset"
	const id = "A.version_serial"
	a.Probes[id] = ProbeResult{Status: "ok", Facts: map[string]any{"n": 3}}
	b.Probes[id] = ProbeResult{Status: "ok", Facts: map[string]any{"n": json.Number("3")}}
	b.Probes["G.object_lifecycle"] = ProbeResult{Status: "ok", Facts: map[string]any{"nested": []any{true}}}
	a.Probes["G.object_lifecycle"] = ProbeResult{Status: "skipped"}
	run := b.Runs[b.RunID]
	run.OS = "different OS"
	b.Runs[b.RunID] = run
	merged, err := MergeReports(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Runs) != 2 || !slices.Contains(merged.Probes[id].RunIDs, a.RunID) || !slices.Contains(merged.Probes[id].RunIDs, b.RunID) || !slices.Equal(merged.Probes["G.object_lifecycle"].RunIDs, []string{b.RunID}) {
		t.Fatal("lost probe attribution")
	}
	merged.Probes["G.object_lifecycle"].Facts["nested"].([]any)[0] = false
	if b.Probes["G.object_lifecycle"].Facts["nested"].([]any)[0] != true {
		t.Fatal("merge mutated an input")
	}
	if err := merged.CheckDevice(a.Source, a.Device); err == nil {
		t.Fatal("merged data accepted as a single run")
	}
	b.Probes[id].Facts["n"] = 4
	if _, err := MergeReports(a, b); err == nil {
		t.Fatal("accepted conflicting fact")
	}
	if _, err := MergeReports(a, NewReport("hardware", a.Device)); err == nil {
		t.Fatal("mixed fake and hardware evidence for the same serial")
	}
	for _, mutate := range []func(*Report){
		func(r *Report) { r.Source = "hardware" }, func(r *Report) { r.Device.Serial++ }, func(r *Report) { r.Device.Serial = 0 },
		func(r *Report) { r.Device.Firmware = "5.7.1" }, func(r *Report) { r.Device.FIPS = false }, func(r *Report) { r.Redacted = true },
		func(r *Report) { r.ActiveProbe = id }, func(r *Report) { r.Cleanup = "unknown" }, func(r *Report) { r.Cleanup = "reset_pending" },
		func(r *Report) {
			r.RunID = a.RunID
			r.Runs[a.RunID] = RunInfo{Backend: "fakeyk", OS: "mismatched metadata"}
		},
		// Measurements with no final cleanup record of their own run.
		func(r *Report) { r.Probes["P.reset_both"] = ProbeResult{Status: "ok"} },
	} {
		b := newTestReport()
		mutate(b)
		for _, pair := range [][2]*Report{{a, b}, {b, a}} {
			if _, err := MergeReports(pair[0], pair[1]); err == nil {
				t.Errorf("accepted incompatible report: %+v", b)
			}
		}
	}
}

func TestReportRedaction(t *testing.T) {
	const secret = "private-reader-string"
	const serialOID = "1.3.6.1.4.1.41482.3.7"
	const id = "A.attestation_certificate"
	r := newTestReport()
	r.Device.Reader, r.Device.Firmware, r.ActiveProbe = secret, "6.0.0-"+secret, secret
	r.RunID = secret
	r.Runs = map[string]RunInfo{secret: {Reader: secret, Revision: secret, StartedUTC: secret, OS: "linux", Arch: secret, Protocol: secret, GoVersion: secret, ATRHex: secret}}
	r.Probes[secret] = ProbeResult{Status: "ok"}
	r.Probes[id] = ProbeResult{Status: secret, Detail: secret, RunIDs: []string{secret}, Volatile: map[string]any{secret: secret}, Facts: map[string]any{
		secret: true, "subject_attribute_oids": []string{"2.5.4.3", secret}, "public_key_algorithm": secret, "is_ca": true,
		"extensions":     []map[string]any{{"oid": serialOID, "critical": false, "value_bytes": 6, "value_hex": "02b1ff7d", secret: secret}},
		"container_tlvs": []map[string]any{{"tag": "70", "value_bytes": 723, "length_octets": 3, "payload": secret}},
		"der_bytes":      r.Device.Serial, "ref_80.policies": secret, "page_0." + secret: secret,
	}, Observations: []Observation{{Step: secret, SW: secret, PCSCCode: "0x80100016", PCSCName: secret}, {Step: "get_data.5fff01", SW: "9000", ResponseBytes: 112}}}
	r.Probes["A.version_serial"] = ProbeResult{Status: "ok", Facts: map[string]any{"serials_match": true, "piv_version": "5.7.4"},
		Observations: []Observation{{Step: "get_version", SW: "9000", ResponseBytes: 3, ResponseHex: secret, CommandHex: secret}}}
	redacted := RedactReport(r)
	b, err := reportJSON(redacted)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{secret, "02b1ff7d", "45219037", "value_hex", "payload", "command_hex", "response_hex"} {
		if strings.Contains(string(b), private) {
			t.Errorf("public report exposed %q", private)
		}
	}
	for _, want := range []string{serialOID, "2.5.4.3", "SCARD_E_NOT_TRANSACTED", "get_data.5fff01", "723", "linux", "5.7.4", `"serials_match": true`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("public report lost %q", want)
		}
	}
	if !r.Device.FIPS || r.Probes["A.version_serial"].Observations[0].CommandHex != secret || redacted.Probes[id].Status != "unknown" {
		t.Fatal("redaction changed input or copied unknown status")
	}
	path := filepath.Join(t.TempDir(), "public.json")
	if err := SaveReport(path, redacted); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, readReportFile(t, path)) {
		t.Fatal("redaction is not idempotent")
	}
	got, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MergeReports(got, got); err == nil {
		t.Fatal("merged export with no device identity")
	}
}
