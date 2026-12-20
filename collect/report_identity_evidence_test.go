package collect

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

func recordedTestFrame(step string, cmd, payload []byte, sw uint16) Observation {
	status := fmt.Sprintf("%04x", sw)
	return Observation{Step: step, CommandHex: hex.EncodeToString(cmd), ResponseBytes: len(payload), ResponseHex: hex.EncodeToString(payload) + status, SW: status}
}

func TestReadConfigEvidence(t *testing.T) {
	const private = "device-specific-tag-value"
	body := []byte{6, 2, 1, 2, 7, 1, 15, 15, 1, 0, 22, 1, 1, 23, 1, 0, 32, 3, 1, 2, 3, 33, 3, 0, 0, 0}
	body = append(body, pivtest.EncodeTLV(0x13, []byte(private))...)
	page := append([]byte{byte(len(body))}, body...)
	selectMgmt := recordedTestFrame("select_management", idShortCommand(0, 0xa4, 4, 0, pivtest.AIDManagement), nil, 0x9000)
	page0 := recordedTestFrame("page_0", []byte{0, 0x1d, 0, 0, 0}, page[:3], 0x6100)
	more := recordedTestFrame("page_0.more.1", []byte{0, 0xc0, 0, 0, 0}, page[3:], 0x9000)
	r := newTestReport()
	const id = "A.read_config"
	project := func(obs ...Observation) map[string]any {
		// Summary facts from a checkpoint never stand in for the transcript.
		r.Probes[id] = ProbeResult{Status: "ok", Observations: obs, Facts: map[string]any{"page_0.more_data": "01", "page_0.fips": true, "page_0.pin_complexity": false}}
		return RedactReport(r).Probes[id].Facts
	}
	facts := project(selectMgmt, page0, more)
	if got := facts["page_0.pin_complexity"]; got != true {
		t.Errorf("pin_complexity = %v, want true", got)
	}
	// The timeouts, IAP detection, NFC restriction, and sensor versions are
	// per-unit or non-PIV fields, visible only in the TLV inventory.
	for _, name := range []string{"auto_eject_timeout_seconds", "challenge_response_timeout_seconds", "iap_detection_code", "nfc_restricted", "fps_version", "stm_version"} {
		if got, ok := facts["page_0."+name]; ok {
			t.Errorf("published non-PIV fact %s = %v", name, got)
		}
	}
	encoded, _ := reportJSON(facts)
	if strings.Contains(string(encoded), private) || strings.Contains(string(encoded), hex.EncodeToString([]byte(private))) || facts["page_0.tlvs"] == nil {
		t.Fatal("lost tag shape or exposed its payload")
	}
	if facts["page_0.more_data"] != nil || facts["page_0.fips"] != nil {
		t.Fatalf("published stale facts absent from the transcript: %v", facts)
	}
	with := func(o Observation, change func(*Observation)) Observation { change(&o); return o }
	whole := func(b ...byte) Observation { return recordedTestFrame("page_0", []byte{0, 0x1d, 0, 0, 0}, b, 0x9000) }
	for scenario, obs := range map[string][]Observation{
		"unselected":     {page0, more},
		"wrong aid":      {with(selectMgmt, func(o *Observation) { o.CommandHex = "00a4040005a000000308" }), page0, more},
		"refused select": {with(selectMgmt, func(o *Observation) { o.SW, o.ResponseHex = "6a82", "6a82" }), page0, more},
		"wrong page":     {selectMgmt, with(page0, func(o *Observation) { o.CommandHex = "001d010000" }), more},
		"interrupted":    {selectMgmt, page0, selectMgmt, more},
		"wrong Le":       {selectMgmt, page0, with(more, func(o *Observation) { o.CommandHex = "00c0000010" })},
		"wrong label":    {selectMgmt, page0, with(more, func(o *Observation) { o.Step = "page_0.more.2" })},
		"bad frame":      {selectMgmt, page0, with(more, func(o *Observation) { o.ResponseBytes++ })},
		"truncated":      {selectMgmt, page0},
		"repeated page":  {selectMgmt, page0, more, page0, more},
		"truncated tlv":  {selectMgmt, whole(6, 22, 1, 1, 22, 2, 0)},
		"duplicate tag":  {selectMgmt, whole(6, 22, 1, 1, 22, 1, 0)},
	} {
		// A malformed transcript replaces the page facts with nothing.
		if got := project(obs...); len(got) != 0 {
			t.Errorf("%s: published an ambiguous, partial or stale measurement: %v", scenario, got)
		}
	}
	// Serials, unknown widths or code points, and per-unit or non-PIV fields
	// (with values measured on hardware) remain visible only in the TLV
	// inventory.
	for _, f := range []idTLV{
		{tag: "02", value: []byte(private)}, {tag: "13", value: []byte(private)},
		{tag: "16", value: []byte(private)}, {tag: "16", value: []byte{7}},
		{tag: "01", value: []byte{0x03, 0x3f}}, {tag: "03", value: []byte{0x03, 0x1e}},
		{tag: "06", value: []byte{0, 0}}, {tag: "07", value: []byte{0x0f}}, {tag: "08", value: []byte{0}},
		{tag: "0a", value: []byte{0}}, {tag: "0d", value: []byte{0x02, 0x3f}}, {tag: "0e", value: []byte{0x02, 0x02}},
		{tag: "0f", value: []byte{0}}, {tag: "14", value: []byte{0x00, 0x1f}}, {tag: "17", value: []byte{0}},
		{tag: "20", value: []byte{0, 0, 0}}, {tag: "21", value: []byte{0, 0, 0}},
	} {
		s := &Session{result: ProbeResult{Facts: map[string]any{}}}
		idConfigField(s, "page_0", f)
		if len(s.result.Facts) != 0 {
			t.Errorf("tag %s = %x became facts %v", f.tag, f.value, s.result.Facts)
		}
	}
}

func TestPublicCertificateProjections(t *testing.T) {
	for _, tc := range []struct {
		oid, value string
		size       int
		allow      bool
	}{
		{"3", "050704", 3, true}, {"3", "000001", 3, true}, {"3", "abcdef", 3, false}, {"3", "050704", 4, false},
		{"8", "0503", 2, true}, {"8", "0200", 2, false}, {"8", "0601", 2, false}, {"8", "0204", 2, false},
		{"9", "84", 1, true}, {"9", "93", 1, false}, {"9", "08", 1, false},
		{"10", "020108", 3, true}, {"10", "020107", 3, true}, {"10", "020104", 3, true}, {"10", "030108", 3, false}, {"10", "0201ff", 3, false},
		{"7", "050704", 3, false}, {"11", "020108", 3, false},
	} {
		ext := map[string]any{"oid": yubicoPIVOID + tc.oid, "value_bytes": tc.size, "critical": false, "value_hex": tc.value, "raw": "private"}
		clean := publicAttestationExtension(normalizedFact(ext)).(map[string]any)
		if _, ok := clean["value_hex"]; ok != tc.allow || ok && clean["value_hex"] != tc.value || clean["raw"] != nil {
			t.Errorf(".%s %s (size %d): %v", tc.oid, tc.value, tc.size, clean)
		}
	}
	const secret = "a private personal CN"
	s := &Session{result: ProbeResult{Facts: map[string]any{}}}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: secret}, SerialNumber: new(big.Int).SetBytes([]byte("\x01" + secret[:12])),
		NotBefore: time.Date(2016, 10, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	idSlotCertificateFacts(s, 0x9a, "attest.1", cert)
	shape := s.result.Facts["slot_9a.attestation"].(map[string]any)
	shape["serial"], shape["subject"] = secret, secret
	r := newTestReport()
	r.Probes["E.attest_generated"] = s.result
	p := RedactReport(r)
	b, _ := reportJSON(p)
	if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(hex.EncodeToString(cert.SerialNumber.Bytes()))) {
		t.Fatal("leaked certificate identity")
	}
	got := p.Probes["E.attest_generated"].Facts["slot_9a.attestation"].(map[string]any)
	if got["subject_cn_category"] != "other" || got["serial_bytes"] != 13 || got["serial_prefix_01"] != true || got["not_after_year"] != 9999 {
		t.Fatal(got)
	}
	shape["subject_cn_category"], shape["serial_bytes"], shape["serial_prefix_01"] = secret, 0, secret
	shape["not_before_year"] = 10000
	got = RedactReport(r).Probes["E.attest_generated"].Facts["slot_9a.attestation"].(map[string]any)
	for _, name := range []string{"subject_cn_category", "serial_bytes", "serial_prefix_01", "not_before_year", "not_after_year"} {
		if _, ok := got[name]; ok {
			t.Errorf("unvalidated slot field: %s", name)
		}
	}
}

func TestRedactedInputRevalidatesConfigAndTouch(t *testing.T) {
	r := newTestReport()
	r.Redacted = true
	const secret = "identifying input"
	// Well-formed non-PIV config facts of older collectors are dropped too.
	r.Probes["A.read_config"] = ProbeResult{Facts: map[string]any{
		"page_0.pin_complexity": secret, "page_4.pin_complexity": true, "page_1.pin_complexity": false,
		"page_0.usb_supported": "033f", "page_0.usb_enabled": "031e", "page_0.nfc_supported": "023f", "page_0.nfc_enabled": "0202",
		"page_0.device_flags": "00", "page_0.config_lock_flag": 0, "page_0.auto_eject_timeout_seconds": 0,
		"page_0.challenge_response_timeout_seconds": 15, "page_0.iap_detection_code": 0, "page_0.fps_version": "0.0.0",
		"page_0.stm_version": "0.0.0", "page_1.fips_capable": "001f", "page_1.nfc_restricted": false,
	}}
	// A config fact is bound to A.read_config, whatever its form elsewhere.
	r.Probes["F.touch_cached"] = ProbeResult{Facts: map[string]any{
		"signatures_verified": 4, "cache_wait_seconds": 99, "physical_touches": "unknown", "requested_touch_policy": "always", "touch_required": secret,
		"page_1.pin_complexity": true,
	}, Volatile: map[string]any{"signature_duration_ms": []int{1, 99999, 100000}}}
	p := RedactReport(r)
	if got := p.Probes["A.read_config"].Facts; !reflect.DeepEqual(got, map[string]any{"page_1.pin_complexity": false}) {
		t.Error(got)
	}
	if got := p.Probes["F.touch_cached"].Facts; len(got) != 0 {
		t.Error(got)
	}
}

func TestSchemaV1EvidenceBackfill(t *testing.T) {
	const serial = 12345678
	card := fakeyk.NewTest(t, fakeyk.Firmware574FIPS, serial)
	b := fakeyk.NewBackend(card)
	readers, _ := b.Readers()
	r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: "5.7.4", FIPS: true})
	ids := []string{"A.attestation_certificate", "E.attest_generated", "F.touch_always", "F.touch_cached"}
	if err := Run(t.Context(), b, r, Options{Only: ids, Interactive: true, ConfirmReset: serial, Transcript: true}); err != nil {
		t.Fatal(err)
	}
	current := maps.Clone(r.Probes)
	for _, id := range ids {
		p := r.Probes[id]
		if p.Status != "ok" {
			t.Fatalf("%s: %s", id, p.Detail)
		}
		// Live evidence must exist even without a saved transcript. Compare
		// the projection of only those parsed facts with a v1 raw backfill.
		live := p
		live.Observations = nil
		expected := publicFacts(live.Facts)
		addPublicEvidence(id, live, false, expected)
		p.Facts = maps.Clone(p.Facts)
		for _, name := range []string{"slot_9a.attestation", "requested_touch_policy", "extensions", "signatures_verified"} {
			delete(p.Facts, name)
		}
		r.Probes[id] = p
		got := RedactReport(r).Probes[id].Facts
		if !reflect.DeepEqual(expected, got) {
			t.Fatalf("%s: backfill differs from the live projection\nlive: %v\nbackfill: %v", id, expected, got)
		}
	}
	privateBytes, err := reportJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := decodeReport(privateBytes)
	if err != nil {
		t.Fatal(err)
	}
	p := RedactReport(loaded)
	b1, _ := reportJSON(p)
	public, err := decodeReport(b1) // re-redacts untrusted public input
	b2, _ := reportJSON(public)
	after, _ := reportJSON(loaded)
	if err != nil || !bytes.Equal(b1, b2) || !bytes.Equal(privateBytes, after) {
		t.Fatalf("redaction changed the private input or is not stable: %v", err)
	}
	factory := p.Probes[ids[0]].Facts["extensions"].([]any)
	var hasFIPS bool
	for _, item := range factory {
		e := item.(map[string]any)
		if e["oid"] == yubicoPIVOID+"10" && e["value_hex"] == "020108" {
			hasFIPS = true
		}
	}
	slot := p.Probes[ids[1]].Facts["slot_9a.attestation"].(map[string]any)
	if !hasFIPS || slot["subject_cn_category"] != "slot_attestation" || slot["source_step"] != "attest.1" || slot["serial_bytes"] == nil || slot["not_before_year"] == nil {
		t.Fatal("missing certificate evidence")
	}
	for i, id := range ids[2:] {
		got := p.Probes[id].Facts
		if got["requested_touch_policy"] != []string{"always", "cached"}[i] || got["signatures_verified"] != 2+i || got["touch_required"] != nil {
			t.Errorf("%s: %v", id, got)
		}
	}
	if p.Probes[ids[3]].Facts["cache_wait_seconds"] != 20 {
		t.Fatal("lost observed cached wait")
	}
	for _, scenario := range []string{"wrong slot", "wrong context", "duplicate attest", "wrong factory selector", "wrong touch policy", "unverified signature"} {
		t.Run(scenario, func(t *testing.T) {
			probeID, key := ids[1], "slot_9a.attestation"
			step, command := "attest.1", "00f99d0000"
			switch scenario {
			case "wrong context":
				step, command = "set_pin.1", "00a4040008a000000527471117"
			case "wrong factory selector":
				probeID, key, step, command = ids[0], "extensions", "get_data.5fff01", "00cb3fff055c035fc105"
			case "wrong touch policy":
				probeID, key, step, command = ids[3], "requested_touch_policy", "generate.4", "0047009c0bac09800111aa0103ab0102"
			case "unverified signature":
				probeID, key, step = ids[3], "signatures_verified", "sign_3.1"
			}
			// Start from the current checkpoint: its parsed summary facts
			// must not survive a transcript that no longer proves them.
			result := current[probeID]
			result.Observations = slices.Clone(result.Observations)
			changed := false
			for i, o := range result.Observations {
				if o.Step != step {
					continue
				}
				changed = true
				switch scenario {
				case "duplicate attest":
					result.Observations = append(result.Observations, o)
				case "unverified signature":
					result.Observations[i].ResponseHex = strings.Repeat("00", o.ResponseBytes) + o.SW
				default:
					result.Observations[i].CommandHex = command
				}
				break
			}
			if !changed {
				t.Fatal("test did not change the transcript")
			}
			result.Volatile = map[string]any{"signature_duration_ms": []int{100, 1, 9999}, "touch_required": true}
			testReport := newTestReport()
			testReport.Probes[probeID] = result
			got := RedactReport(testReport).Probes[probeID].Facts
			if scenario == "unverified signature" {
				if got[key] != 2 {
					t.Error(got)
				}
			} else if got[key] != nil {
				t.Errorf("accepted %s from the wrong operation", key)
			}
		})
	}
}
