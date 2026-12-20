package collect

import (
	"bytes"
	"encoding/hex"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Use the real guard and an in-memory card. Translate the modeled crash on
// its actual PUT to a scripted PC/SC error. Reader enumeration and old-handle
// calls are separate transport operations; confirm each reached this wire.
type fragileScript struct {
	smartcard.Backend
	err                                    error
	refuseFresh                            bool
	freshErrors                            []uint32 // one per failed fresh PIV select
	oldVersion                             []byte   // GET VERSION payload of a still-responsive old handle
	oldCode                                uint32
	triggered                              bool
	oldClosed, leaveUnchanged              bool
	loseCompletedOverwrite                 bool
	readerState                            func(int) string
	readerSamples, oldVersionCalls, writes int
}

func (b *fragileScript) Readers() ([]string, error) {
	if b.triggered {
		b.readerSamples++
		state := "present"
		if b.readerState != nil {
			state = b.readerState(b.readerSamples)
		} else if b.readerSamples == 1 {
			state = "absent"
		}
		switch state {
		case "absent":
			return nil, &smartcard.Error{Code: smartcard.SCardENoReadersAvailable}
		case "list_error":
			return nil, &smartcard.Error{Code: 0x8010001d}
		}
	}
	return b.Backend.Readers()
}

func (b *fragileScript) Connect(reader string, m smartcard.ShareMode) (smartcard.Conn, error) {
	if b.triggered && (!b.oldClosed || m != smartcard.Exclusive) {
		return nil, errors.New("fresh attempt before LeaveCard or without exclusive access")
	}
	if b.triggered && b.refuseFresh {
		return nil, &smartcard.Error{Code: 0x8010000c}
	}
	c, err := b.Backend.Connect(reader, m)
	if err != nil {
		return nil, err
	}
	return &fragileScriptHandle{Conn: c, backend: b, old: !b.triggered}, nil
}

type fragileScriptHandle struct {
	smartcard.Conn
	backend *fragileScript
	old     bool
}

func (c *fragileScriptHandle) Close(d smartcard.Disposition) error {
	if c.old {
		c.backend.oldClosed = d == smartcard.LeaveCard
	}
	return c.Conn.Close(d)
}

func (c *fragileScriptHandle) Transmit(cmd []byte) ([]byte, error) {
	b := c.backend
	if cmd[1] == 0xdb {
		b.writes++
	}
	if c.old && b.triggered && string(cmd) == deviceVersionRead {
		b.oldVersionCalls++
		if b.oldVersion != nil {
			return append(slices.Clone(b.oldVersion), 0x90, 0), nil
		}
		if b.oldCode != 0 {
			return nil, &smartcard.Error{Code: b.oldCode}
		}
		return nil, &smartcard.Error{Code: smartcard.SCardEReaderUnavailable}
	}
	if !c.old && len(b.freshErrors) > 0 && cmd[1] == 0xa4 {
		code := b.freshErrors[0]
		b.freshErrors = b.freshErrors[1:]
		return nil, &smartcard.Error{Code: code}
	}
	if c.old && b.leaveUnchanged && bytes.Equal(cmd, fragileTriggerCommand("overwrite")) {
		b.triggered = true
		return nil, b.err
	}
	r, err := c.Conn.Transmit(cmd)
	if c.old && b.loseCompletedOverwrite && bytes.Equal(cmd, fragileTriggerCommand("overwrite")) && err == nil && bytes.Equal(r, []byte{0x90, 0}) {
		b.triggered = true
		return nil, b.err
	}
	if c.old && errors.Is(err, fakeyk.ErrCrashed) && (bytes.Equal(cmd, fragileTriggerCommand("overwrite")) || bytes.Equal(cmd, fragileTriggerCommand("delete"))) {
		b.triggered = true
		return nil, b.err
	}
	return r, err
}

const fragileScriptSerial = 345

// fragileScriptBackend puts a 4.3.7 card behind the script and the real
// hardware guard, returning the guarded backend and its reader.
func fragileScriptBackend(t *testing.T, script *fragileScript) (smartcard.Backend, string) {
	t.Helper()
	script.Backend = fakeyk.NewBackend(fakeyk.New(fakeyk.Firmware437, fragileScriptSerial))
	readers, err := script.Readers()
	if err != nil {
		t.Fatal(err)
	}
	return guardForSource("hardware", script, readers[0], fragileScriptSerial), readers[0]
}

func runFragileScript(t *testing.T, script *fragileScript, op string, size int) (ProbeResult, smartcard.Backend, string, error) {
	t.Helper()
	b, reader := fragileScriptBackend(t, script)
	p, err := exerciseWithDisposition(t.Context(), b, reader, fragileTrialProbe(op, size), Options{}, smartcard.LeaveCard)
	return p, b, reader, err
}

// fragileStep panics on a missing step so a corruption never silently
// tests unchanged evidence.
func fragileStep(p *ProbeResult, step string) *Observation {
	i := slices.IndexFunc(p.Observations, func(o Observation) bool { return o.Step == step })
	if i < 0 {
		panic("missing step " + step)
	}
	return &p.Observations[i]
}

func fragileRoundTrip(t *testing.T, r *Report) *Report {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	if err := SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

const fragileHistoricalRefusal = "inconclusive isolated storage trial: trigger transport, reader samples, old handle or fresh identity"

// fragileHistoricalResume recreates the original collector's refusal of a
// complete timed incident, its read-only pinned resume and explicit cleanup.
func fragileHistoricalResume(t *testing.T, p ProbeResult, b smartcard.Backend, reader, op string, size int) ProbeResult {
	t.Helper()
	p.Status, p.Detail = "error", fragileHistoricalRefusal
	q, err := exerciseWithDisposition(t.Context(), b, reader, fragileResumeTrial(op, size, p), Options{}, smartcard.LeaveCard)
	if err != nil || q.Status != "error" || q.Facts["resume_attempted"] != true || q.Facts["resume_b"] != "intact" {
		t.Fatalf("historical resume: %s %v %v", q.Status, q.Facts, err)
	}
	q.Facts["post_trial_reset"] = "succeeded_on_resume"
	return q
}

func TestFragileScriptedPCSCRecovery(t *testing.T) {
	script := &fragileScript{err: &smartcard.Error{Code: 0x80100016}}
	p, _, _, err := runFragileScript(t, script, "overwrite", 3000)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := validateFragileTrial("overwrite", 3000, p)
	if err != nil || outcome != "crash" || script.oldVersionCalls != 1 || script.readerSamples != 2 || p.Facts["after_a"] != "absent" || p.Facts["after_b"] != "intact" {
		t.Fatalf("outcome=%s err=%v old=%d samples=%d status=%s detail=%s facts=%v", outcome, err, script.oldVersionCalls, script.readerSamples, p.Status, p.Detail, p.Facts)
	}
	// Loading a private checkpoint changes all interface-held number and list
	// types. Exercise the actual report decoder, including millisecond pairs.
	const id = "G.fragile_overwrite.3000"
	r := NewReport("fake", DeviceInfo{Serial: fragileScriptSerial, Reader: "scripted", Firmware: "4.3.7"})
	r.Probes[id] = p
	raw, err := reportJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := decodeReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := validateFragileTrial("overwrite", 3000, loaded.Probes[id]); err != nil || out != outcome {
		t.Fatalf("on-disk evidence: %s %v", out, err)
	}
	for _, test := range []struct {
		name    string
		corrupt func(*ProbeResult)
	}{
		{"swap writes", func(p *ProbeResult) {
			a, b := fragileStep(p, "create_a_part_1"), fragileStep(p, "create_b_part_1")
			*a, *b = *b, *a
		}},
		{"wrong initial bytes", func(p *ProbeResult) {
			o := fragileStep(p, "before_b_part_2")
			o.ResponseHex = "00" + o.ResponseHex[2:]
		}},
		{"broken mutual auth", func(p *ProbeResult) {
			o := fragileStep(p, "management_auth.3")
			o.ResponseHex = "ff" + o.ResponseHex[2:]
		}},
		{"trigger SW", func(p *ProbeResult) { fragileStep(p, "trigger_part_1").SW = "6982" }},
		{"wrong trigger", func(p *ProbeResult) { fragileStep(p, "trigger_part_1").CommandHex = "00fd000000" }},
		{"no old handle sample", func(p *ProbeResult) { fragileStep(p, "old_version").CommandHex = "" }},
		{"cached guard error", func(p *ProbeResult) { fragileStep(p, "old_version").Failure = "guard_rejected" }},
		{"no fresh guard", func(p *ProbeResult) { fragileStep(p, "fresh_pinned").Step = "other" }},
		{"different fresh card", func(p *ProbeResult) { fragileStep(p, "fresh.otp_serial.1").ResponseHex = "001122339000" }},
		{"lost integrity", func(p *ProbeResult) {
			o := fragileStep(p, "after_b_part_2")
			o.ResponseHex = "00" + o.ResponseHex[2:]
		}},
		{"fictitious disappearance", func(p *ProbeResult) {
			o := fragileStep(p, "reader_absent")
			o.PCSCCode = "0x80100017"
			o.PCSCName = pcscNames[smartcard.SCardEReaderUnavailable]
		}},
		{"wrong sample bracket", func(p *ProbeResult) { p.Facts["reappearance_to_ms"] = 60001 }},
		{"trailing APDU", func(p *ProbeResult) { p.Observations = append(p.Observations, p.Observations[0]) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := p
			q.Observations = slices.Clone(p.Observations)
			q.Facts = maps.Clone(p.Facts)
			test.corrupt(&q)
			if out, err := validateFragileTrial("overwrite", 3000, q); err == nil || out != "unknown" {
				t.Fatalf("accepted corrupt evidence: %s", out)
			}
		})
	}
}

func TestFragileInconclusiveTransport(t *testing.T) {
	for _, err := range []error{&smartcard.Error{Code: 0x8010000a}, &smartcard.Error{Code: 0x80100068}, &smartcard.Error{Code: 0x80100069}, ErrGuardRejected, fakeyk.ErrCrashed, errors.New("no code")} {
		script := &fragileScript{err: err}
		p, _, _, runErr := runFragileScript(t, script, "overwrite", 3000)
		if runErr != nil {
			t.Fatal(runErr)
		}
		if _, validation := validateFragileTrial("overwrite", 3000, p); validation == nil {
			t.Fatalf("accepted %v as a crash", err)
		}
		var pcsc smartcard.PCSCErr
		if errors.As(err, &pcsc) {
			if script.oldVersionCalls != 1 || p.Facts["trigger_pcsc_code"] != pcsc.PCSCCode() || p.Facts["after_b"] != "intact" {
				t.Fatalf("lost evidence after %v: %v", err, p.Facts)
			}
		} else if script.oldVersionCalls != 0 || p.Facts["trigger_kind"] == "simulated_crash" {
			t.Fatalf("accepted a spoofed simulator/guard failure: %v", err)
		}
	}
}

// Each live incident measures the full timed grammar: reader listings, the
// one-shot old handle, LeaveCard close, retry spacing and fresh admission.
func TestFragileLiveIncidents(t *testing.T) {
	const (
		notTransacted, unresponsive, noService = 0x80100016, 0x80100066, 0x8010000a
		unavailable                            = smartcard.SCardEReaderUnavailable
		lost                                   = "fresh_serial_verified_a_absent_b_intact"
	)
	for _, tc := range []struct {
		name, op         string
		state            string // present; cycle: absent at the first post-trigger listing; mixed: listing error at the second; list_error
		trigger, oldCode uint32
		oldVersion       []byte
		fresh            []uint32 // failed fresh identity attempts before admission
		unchanged        bool
		outcome, basis   string
	}{
		{"first fresh identity", "overwrite", "present", notTransacted, 0, nil, nil, false, "crash", "old_handle_failed_first_fresh_identity_succeeded"},
		{"repeated fresh identity failures", "overwrite", "present", notTransacted, 0, nil, slices.Repeat([]uint32{notTransacted}, 13), false, "crash", "reader_listed_repeated_fresh_identity_failures"},
		{"reader unavailable corroborated", "overwrite", "cycle", unavailable, 0, nil, nil, false, "crash", "original_reader_disappeared_and_layout_verified"},
		{"reader unavailable never absent", "overwrite", "present", unavailable, 0, nil, []uint32{notTransacted, notTransacted}, false, "unknown", ""},
		{"one failed fresh identity", "overwrite", "present", notTransacted, 0, nil, []uint32{notTransacted}, false, "crash", "reader_listed_one_failed_fresh_identity_attempt"},
		{"one failure with listing error", "overwrite", "mixed", notTransacted, 0, nil, []uint32{notTransacted}, false, "unknown", ""},
		{"unrelated fresh errors", "overwrite", "present", notTransacted, 0, nil, []uint32{noService, noService}, false, "unknown", ""},
		{"listing errors only", "overwrite", "list_error", notTransacted, 0, nil, nil, false, "unknown", ""},
		{"unchanged after cycle", "overwrite", "cycle", notTransacted, 0, nil, nil, true, "unknown", ""},
		{"old handle still works", "overwrite", "present", notTransacted, 0, []byte{4, 3, 7}, []uint32{notTransacted, notTransacted}, false, "unknown", ""},
		{"delete lost reply", "delete", "present", notTransacted, notTransacted, nil, nil, false, fragileResponseLost, lost},
		{"delete one failed fresh identity", "delete", "present", notTransacted, notTransacted, nil, []uint32{notTransacted}, false, "crash", "reader_listed_one_failed_fresh_identity_attempt"},
		{"delete reader unavailable on first attempt", "delete", "present", notTransacted, notTransacted, nil, []uint32{unavailable}, false, fragileResponseLost, lost},
		{"delete mixed retryable codes", "delete", "present", notTransacted, notTransacted, nil, []uint32{notTransacted, unavailable, noService, unresponsive}, false, fragileResponseLost, lost},
		{"delete listing error with failed admission", "delete", "mixed", notTransacted, notTransacted, nil, []uint32{notTransacted}, false, fragileResponseLost, lost},
		{"delete listing error without failed admissions", "delete", "mixed", notTransacted, notTransacted, nil, nil, false, fragileResponseLost, lost},
		{"delete stronger card failures", "delete", "present", notTransacted, notTransacted, nil, []uint32{notTransacted, unresponsive}, false, "crash", "reader_listed_repeated_fresh_identity_failures"},
		{"delete responsive old handle", "delete", "present", notTransacted, notTransacted, []byte{4, 3, 7}, []uint32{unavailable}, false, "unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				script := &fragileScript{err: &smartcard.Error{Code: tc.trigger}, oldCode: tc.oldCode, oldVersion: tc.oldVersion, freshErrors: slices.Clone(tc.fresh), leaveUnchanged: tc.unchanged, readerState: func(n int) string {
					switch {
					case tc.state == "cycle" && n == 1:
						return "absent"
					case tc.state == "list_error", tc.state == "mixed" && n == 2:
						return "list_error"
					}
					return "present"
				}}
				p, b, reader, err := runFragileScript(t, script, tc.op, 3000)
				if err != nil {
					t.Fatal(err)
				}
				out, verr := validateFragileTrial(tc.op, 3000, p)
				pub := fragilePublicResult(tc.op, 3000, p, false)
				basis, _ := pub.Facts["evidence_basis"].(string)
				wantA := "absent"
				if tc.unchanged {
					wantA = "original"
				}
				if out != tc.outcome || (verr != nil) != (out == "unknown") || pub.Facts["outcome"] != out || basis != tc.basis ||
					script.oldVersionCalls != 1 || !script.oldClosed || p.Facts["after_a"] != wantA || p.Facts["after_b"] != "intact" {
					t.Fatalf("%s %v: %v", out, verr, pub.Facts)
				}
				// Neither a listing error nor a retry fabricates a reader transition.
				for _, k := range fragileBrackets {
					if (pub.Facts[k] != nil) != (tc.state == "cycle") {
						t.Fatalf("%s: %v", k, pub.Facts)
					}
				}
				calls := pub.Facts["recovery_calls"].([]fragileTimedCall)
				last, start := calls[len(calls)-1], 0
				for i := range tc.fresh {
					start += min(1<<i, 4) * 1000 // 1 s, 2 s, then 4 s between attempts
				}
				if len(calls) != 7+2*len(tc.fresh) || last.Step != "fresh_serial_admitted_same_reader" || last.Code != 0 || last.Start != start ||
					(calls[3].Step == "old_version_returned_version") != (tc.oldVersion != nil) ||
					tc.oldVersion != nil && (pub.Facts["old_version_sw"] != "9000" || pub.Facts["old_version_pcsc_code"] != nil) ||
					(calls[5] == fragileTimedCall{Step: "reader_unknown", Start: calls[5].Start, End: calls[5].End, Code: 0x8010001d}) != (tc.state == "mixed" || tc.state == "list_error") {
					t.Fatalf("attempts, admission, old handle or listing: %v", calls)
				}
				for i, code := range tc.fresh {
					if c := calls[6+2*i]; c.Step != "fresh_identity_attempt_failed" || c.Code != code {
						t.Fatalf("attempt %d: %v", i, c)
					}
				}
				loaded := pub
				loaded.Facts = normalizedFact(pub.Facts).(map[string]any)
				if !reflect.DeepEqual(pub, fragilePublicResult(tc.op, 3000, pub, true)) || !reflect.DeepEqual(pub, fragilePublicResult(tc.op, 3000, loaded, true)) {
					t.Fatal("public export changed on replay or JSON round trip")
				}
				// A previous json/v2 build encoded no-error calls with an explicit zero.
				for _, item := range loaded.Facts["recovery_calls"].([]any) {
					if m := item.(map[string]any); m["pcsc_code"] == nil {
						m["pcsc_code"] = 0
					}
				}
				if !reflect.DeepEqual(pub, fragilePublicResult(tc.op, 3000, loaded, true)) {
					t.Fatal("old no-error encoding rejected")
				}
				if out != fragileResponseLost {
					return
				}
				if p.Status != fragileResponseLost || pub.Status != fragileResponseLost || pub.Facts["measurement"] != tc.op+"_acknowledgement_not_received" {
					t.Fatalf("response-loss presentation: %v", pub)
				}
				q := fragileHistoricalResume(t, p, b, reader, tc.op, 3000)
				if out, err := validateFragileTrial(tc.op, 3000, q); err != nil || out != fragileResponseLost || q.Facts["resume_a"] != "absent" {
					t.Fatalf("historical resume: %s %v", out, err)
				}
				if len(tc.fresh) > 0 {
					times := slices.Clone(q.Volatile["reader_sample_ms"].([][2]int))
					times[3] = times[2]
					q.Volatile["reader_sample_ms"] = times
					if out, err := validateFragileTrial(tc.op, 3000, q); err == nil || out != "unknown" {
						t.Fatal("later survivor reads promoted unmeasured retry spacing")
					}
				}
			})
		})
	}
}

func TestFragileReadOnlyResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		script := &fragileScript{err: &smartcard.Error{Code: 0x80100016}, refuseFresh: true}
		b, reader := fragileScriptBackend(t, script)
		r := NewReport("hardware", DeviceInfo{Serial: fragileScriptSerial, Reader: reader, Firmware: "4.3.7"})
		const command = "piv-collect fragile -serial 345 -out private.json -operation overwrite"
		saves := 0
		o := Options{FragileCommand: command, Checkpoint: func(*Report) error { saves++; return nil }}
		_, err := captureFragile(t.Context(), b, r, o, fragileTrial{"overwrite", 3000}, fragileTrialProbe("overwrite", 3000))
		p := r.Probes["G.fragile_overwrite.3000"]
		if err == nil || !strings.Contains(err.Error(), "Unplug and replug the key, then run "+command+" -resume") || saves == 0 ||
			p.Facts["after_b"] != nil || time.Since(start) != fragileFreshWindow {
			t.Fatalf("missing actionable replug after the recovery window: %v; %v", err, p.Facts)
		}
		writes := script.writes
		script.refuseFresh = false
		q, err := exerciseWithDisposition(t.Context(), b, reader, fragileResumeTrial("overwrite", 3000, p), Options{}, smartcard.LeaveCard)
		if err != nil || q.Facts["resume_a"] != "absent" || q.Facts["resume_b"] != "intact" || script.writes != writes {
			t.Fatalf("resume %v: %v writes=%d", err, q.Facts, script.writes-writes)
		}
		if !slices.Equal(q.Observations[:len(p.Observations)], p.Observations) {
			t.Fatal("resume replaced trigger evidence")
		}
		if out, err := validateFragileTrial("overwrite", 3000, q); out != "crash" || err != nil || q.Facts["recovery"] != "on_resume" {
			t.Fatalf("missing corroborated crash from before resume: %s %v", out, err)
		}
		// Simulate a durable capture which lost the actual old-handle response.
		// A genuine same-card readback on resume cannot repair that omission.
		i := slices.IndexFunc(p.Observations, func(o Observation) bool { return o.Step == "old_version" })
		p.Observations = slices.Delete(slices.Clone(p.Observations), i, i+1)
		q, err = exerciseWithDisposition(t.Context(), b, reader, fragileResumeTrial("overwrite", 3000, p), Options{}, smartcard.LeaveCard)
		if out, _ := validateFragileTrial("overwrite", 3000, q); err != nil || out != "unknown" || q.Facts["resume_b"] != "intact" || q.Status != "error" || script.writes != writes {
			t.Fatalf("resume could not preserve partial evidence without claiming a crash: %s %v", out, err)
		}
	})
}

type fragileRenameOnListing struct {
	*renumberedReader
	beforeList func()
}

func (b *fragileRenameOnListing) Readers() ([]string, error) {
	b.beforeList()
	return b.renumberedReader.Readers()
}

func fragileReboundTrial(t *testing.T, op string, switchAt int, trigger, old uint32) (ProbeResult, smartcard.Backend, *Report) {
	t.Helper()
	const original, changed = "private test reader 00 00", "private test reader 01 00"
	script := &fragileScript{Backend: fakeyk.NewBackend(fakeyk.New(fakeyk.Firmware437, fragileScriptSerial)), err: &smartcard.Error{Code: trigger}, oldCode: old, readerState: func(int) string { return "present" }}
	reader := &renumberedReader{Backend: script, names: []string{original}, atr: 1}
	postListings := 0
	rename := &fragileRenameOnListing{reader, func() {
		if script.triggered {
			postListings++
			if postListings == switchAt {
				reader.names = []string{changed}
			}
		}
	}}
	g := guardForSource("hardware", rename, original, fragileScriptSerial)
	report, err := Inspect("hardware", g, original, fragileScriptSerial)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BindFragileHardware(g, report, report)
	if err != nil {
		t.Fatal(err)
	}
	p, err := exerciseWithDisposition(t.Context(), b, original, fragileTrialProbe(op, 3000), Options{}, smartcard.LeaveCard)
	if err != nil || script.oldVersionCalls != 1 || b.(*deviceBackend).activeReaderName() != changed {
		t.Fatalf("rebound trial: err=%v old calls=%d reader=%s", err, script.oldVersionCalls, b.(*deviceBackend).activeReaderName())
	}
	return p, b, report
}

func TestFragileTrialFollowsVerifiedReaderInstance(t *testing.T) {
	for _, tc := range []struct {
		name     string
		switchAt int
		basis    string
	}{
		{"sampled absence", 1, "original_reader_disappeared_and_layout_verified"},
		{"between enumeration and admission", 3, "verified_reader_binding_changed_without_sampled_disappearance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := fragileReboundTrial(t, "overwrite", tc.switchAt, smartcard.SCardEReaderUnavailable, 0)
			if out, err := validateFragileTrial("overwrite", 3000, p); err != nil || out != "crash" {
				t.Fatalf("renumbered: %s %v %v", out, err, p.Facts)
			}
			pub := fragilePublicResult("overwrite", 3000, p, false)
			calls := pub.Facts["recovery_calls"].([]fragileTimedCall)
			if calls[len(calls)-1].Step != "fresh_serial_admitted_different_reader" || pub.Facts["reappearance_to_ms"] != nil || pub.Facts["after_b"] != "intact" || pub.Facts["evidence_basis"] != tc.basis || (pub.Facts["disappearance_to_ms"] != nil) != (tc.switchAt == 1) {
				t.Fatalf("unexpected measurements: %v", pub.Facts)
			}
			raw, err := reportJSON(pub)
			if err != nil || bytes.Contains(raw, []byte("private test reader")) {
				t.Fatal("private reader escaped")
			}
		})
	}
}

func TestFragileInvalidValueNeedsDisappearanceAndRebound(t *testing.T) {
	// Even a normally qualifying trigger with an independently sampled
	// disappearance is insufficient when the admission uses the same reader.
	for _, state := range []string{"present", "absent"} {
		s := &fragileScript{err: &smartcard.Error{Code: 0x80100016}, oldCode: fragileInvalidValue, readerState: func(n int) string {
			if n == 1 {
				return state
			}
			return "present"
		}}
		p, _, _, err := runFragileScript(t, s, "delete", 3000)
		if out, _ := validateFragileTrial("delete", 3000, p); err != nil || out != "unknown" || p.Facts["after_b"] != "intact" {
			t.Fatalf("same-reader %s: %s %v", state, out, err)
		}
	}
	for _, tc := range []struct {
		name         string
		switchAt     int
		trigger, old uint32
	}{
		{"rebound without sampled disappearance", 3, smartcard.SCardEReaderUnavailable, fragileInvalidValue},
		{"INVALID_VALUE as trigger", 1, fragileInvalidValue, smartcard.SCardEReaderUnavailable},
		{"unrelated old error", 1, smartcard.SCardEReaderUnavailable, 0x80100004},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := fragileReboundTrial(t, "overwrite", tc.switchAt, tc.trigger, tc.old)
			if out, _ := validateFragileTrial("overwrite", 3000, p); out != "unknown" || p.Facts["after_b"] != "intact" {
				t.Fatalf("unexpected outcome %s: %v", out, p.Facts)
			}
		})
	}
}

// fragileHistorical is a complete timed incident that the original collector
// refused, then read again on a pinned resume before explicit cleanup.
type fragileHistorical struct {
	name, op, a             string
	size                    int
	live                    func(*testing.T) (ProbeResult, smartcard.Backend, string, *Report)
	outcome                 string
	oldCode                 uint32 // old-handle PC/SC failure, or zero when it returned version
	version                 []byte // old-handle GET VERSION payload
	firmware, wrongFirmware string
	corrupt                 map[string]func(*ProbeResult)
	publicRequired          []string // fields beyond resume_b and recovery_calls
}

func TestFragileHistoricalReplay(t *testing.T) {
	scripted := func(script *fragileScript, op string, size int) func(*testing.T) (ProbeResult, smartcard.Backend, string, *Report) {
		return func(t *testing.T) (ProbeResult, smartcard.Backend, string, *Report) {
			p, b, reader, err := runFragileScript(t, script, op, size)
			if err != nil {
				t.Fatal(err)
			}
			return p, b, reader, nil
		}
	}
	rebound := func(op string) fragileHistorical {
		return fragileHistorical{name: "rebound/" + op, op: op, a: "absent", size: 3000, outcome: "crash", oldCode: fragileInvalidValue, firmware: "4.3.7",
			live: func(t *testing.T) (ProbeResult, smartcard.Backend, string, *Report) {
				p, b, report := fragileReboundTrial(t, op, 1, smartcard.SCardEReaderUnavailable, fragileInvalidValue)
				return p, b, report.Device.Reader, report
			},
			corrupt: map[string]func(*ProbeResult){
				"no cleanup":                  func(q *ProbeResult) { delete(q.Facts, "post_trial_reset") },
				"one sampled absence missing": func(q *ProbeResult) { fragileStep(q, "reader_absent").Step = "reader_present" },
			},
			publicRequired: []string{"post_trial_reset", "disappearance_to_ms", "old_version_pcsc_code"},
		}
	}
	responsive := func(op, a string, size int, version []byte, firmware, wrong string) fragileHistorical {
		script := &fragileScript{err: &smartcard.Error{Code: 0x80100016}, oldVersion: version, readerState: func(int) string { return "present" },
			leaveUnchanged: a == "original", loseCompletedOverwrite: a == "replacement"}
		return fragileHistorical{name: "responsive/" + op + "/" + a + "/" + firmware, op: op, a: a, size: size, live: scripted(script, op, size), outcome: fragileResponseLost,
			version: version, firmware: firmware, wrongFirmware: wrong, corrupt: map[string]func(*ProbeResult){
				"response missing":            func(s *ProbeResult) { fragileStep(s, "old_version").ResponseHex = "" },
				"malformed hex":               func(s *ProbeResult) { fragileStep(s, "old_version").ResponseHex = "secret9000" },
				"wrong status bytes":          func(s *ProbeResult) { fragileStep(s, "old_version").ResponseHex = "0403076982" },
				"mixed error and response":    func(s *ProbeResult) { fragileStep(s, "old_version").Failure = "failed_transport" },
				"close warning after version": func(s *ProbeResult) { classifyFailure(fragileStep(s, "close_old"), &smartcard.Error{Code: 0x80100068}) },
				"unknown layout":              func(s *ProbeResult) { s.Facts["after_a"], s.Facts["resume_a"] = "changed", "changed" },
				"extra response data": func(s *ProbeResult) {
					o := fragileStep(s, "old_version")
					o.ResponseHex, o.ResponseBytes = "040307009000", 4
				},
				"inconsistent layout": func(s *ProbeResult) {
					other := "absent"
					if a == other {
						other = "replacement"
					}
					s.Facts["after_a"], s.Facts["resume_a"] = other, other
				},
			}}
	}
	common := map[string]func(*ProbeResult){
		"wrong status":              func(q *ProbeResult) { q.Status = "failed_transport" },
		"different refusal":         func(q *ProbeResult) { q.Detail = "different reason" },
		"crash label":               func(q *ProbeResult) { q.Status = "crash_recovered" },
		"fabricated reset":          func(q *ProbeResult) { q.Facts["post_trial_reset"] = "manual_replug" },
		"missing resume marker":     func(q *ProbeResult) { delete(q.Facts, "resume_attempted") },
		"different old command":     func(q *ProbeResult) { fragileStep(q, "old_version").CommandHex = "00f8000000" },
		"old fact contradicts wire": func(q *ProbeResult) { q.Facts["old_version_pcsc_code"] = uint32(0x80100003) },
		"no IO intervals":           func(q *ProbeResult) { delete(q.Volatile, "recovery_io_ms") },
		"missing fresh serial":      func(q *ProbeResult) { fragileStep(q, "fresh.otp_serial.1").ResponseHex = "000000009000" },
		"wrong resume serial":       func(q *ProbeResult) { fragileStep(q, "resume.otp_serial.1").ResponseHex = "001122339000" },
		"initial control stripped":  func(q *ProbeResult) { fragileStep(q, "after_b_part_2").ResponseHex = "" },
		"resume A missing":          func(q *ProbeResult) { fragileStep(q, "resume_a_part_1").Step = "other" },
		"resume fact contradicts":   func(q *ProbeResult) { q.Facts["resume_a"] = "changed" },
		"trailing frame":            func(q *ProbeResult) { q.Observations = append(q.Observations, Observation{Step: "extra"}) },
		"resume control differs": func(q *ProbeResult) {
			o := fragileStep(q, "resume_b_part_2")
			o.ResponseHex = "00" + o.ResponseHex[2:]
		},
		"reader binding flipped": func(q *ProbeResult) {
			if i := slices.IndexFunc(q.Observations, func(o Observation) bool { return o.Step == "fresh_reader_same" }); i >= 0 {
				q.Observations[i].Step = "fresh_reader_different"
			} else {
				fragileStep(q, "fresh_reader_different").Step = "fresh_reader_same"
			}
		},
	}
	for _, tc := range []fragileHistorical{
		rebound("delete"),
		rebound("overwrite"),
		{name: "lost reply", op: "delete", a: "absent", size: 3000, outcome: fragileResponseLost, oldCode: 0x80100016, firmware: "4.3.7",
			live: scripted(&fragileScript{err: &smartcard.Error{Code: 0x80100016}, oldCode: 0x80100016, readerState: func(int) string { return "present" }}, "delete", 3000),
			corrupt: map[string]func(*ProbeResult){
				"missing old response": func(q *ProbeResult) { fragileStep(q, "old_version").PCSCCode = "" },
				"old name contradicts code": func(q *ProbeResult) {
					o := fragileStep(q, "old_version")
					o.PCSCCode, o.PCSCName = "0x80100017", pcscNames[0x80100017]
					q.Facts["old_version_pcsc_code"] = uint32(0x80100017)
				},
			}},
		responsive("delete", "absent", 2812, []byte{4, 3, 7}, "4.3.7", "4.3.8"),
		responsive("overwrite", "absent", 2806, []byte{4, 3, 7}, "4.3.7", "4.3.7-beta.1"),
		responsive("overwrite", "replacement", 2000, []byte{4, 3, 7}, "4.3.7", "4.3.8"),
		responsive("overwrite", "original", 2806, []byte{4, 3, 7}, "4.3.7", "4.3.8"),
		// A prerelease PIV applet answers 0.0.1, not its qualified version.
		responsive("delete", "absent", 2812, []byte{0, 0, 1}, "6.0.0-beta.1", "6.0.0"),
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b, reader, seedReport := tc.live(t)
			live, err := validateFragileTrial(tc.op, tc.size, p)
			if err != nil || live != tc.outcome || p.Facts["after_a"] != tc.a {
				t.Fatalf("live verdict %s: %v %v", live, err, p.Facts)
			}
			if tc.outcome == fragileResponseLost {
				h := p
				h.Status, h.Detail = "error", fragileHistoricalRefusal
				if out, err := validateFragileTrial(tc.op, tc.size, h); err != nil || out != fragileResponseLost {
					t.Fatalf("initial refusal replay: %s %v", out, err)
				}
			}
			q := fragileHistoricalResume(t, p, b, reader, tc.op, tc.size)
			if out, err := validateFragileTrial(tc.op, tc.size, q); err != nil || out != tc.outcome || q.Facts["resume_a"] != tc.a {
				t.Fatalf("resume replay: %s %v %v", out, err, q.Facts)
			}
			trial := fragileTrial{tc.op, tc.size}
			if seedReport != nil {
				seedReport.Probes[trial.id()], seedReport.Cleanup = q, "factory_reset"
				run := seedReport.Runs[seedReport.RunID]
				run.FragileOperation = tc.op
				seedReport.Runs[seedReport.RunID] = run
				prefix, _, err := validateFragilePrefix(fragileRoundTrip(t, seedReport), tc.op)
				if err != nil || prefix[trial] != tc.outcome {
					t.Fatalf("replayed seed: %v %v", prefix, err)
				}
				if next, _, err := nextFragileTrial(prefix, tc.op); err != nil || next != (fragileTrial{tc.op, 1}) {
					t.Fatalf("seed continuation: %v %v", next, err)
				}
			}
			pub := fragilePublicResult(tc.op, tc.size, q, false)
			report := NewReport("hardware", DeviceInfo{Serial: fragileScriptSerial, Reader: reader, Firmware: tc.firmware})
			report.Probes[trial.id()] = q
			public := RedactReport(fragileRoundTrip(t, report))
			if got := RedactReport(fragileRoundTrip(t, public)).Probes[trial.id()]; !reflect.DeepEqual(got, pub) || got.Facts["outcome"] != tc.outcome {
				t.Fatalf("public report round trip changed the measurement: %v", got)
			}
			basis, status, binding := fragileReboundBasis, "crash_recovered", "different"
			if tc.outcome == fragileResponseLost {
				basis, status, binding = "fresh_serial_verified_a_"+tc.a+"_b_intact", fragileResponseLost, "same"
			}
			calls := fragilePublicCalls(pub.Facts["recovery_calls"])
			io := q.Volatile["recovery_io_ms"].([][2]int)
			old := fragileTimedCall{Step: "old_version", Start: io[1][0], End: io[1][1], Code: tc.oldCode}
			if tc.version != nil {
				old = fragileTimedCall{Step: "old_version_returned_version", Start: io[1][0], End: io[1][1], VersionHex: hex.EncodeToString(tc.version)}
			}
			if pub.Status != status || pub.Facts["evidence_basis"] != basis || len(calls) != 7 || calls[3] != old || calls[6].Step != "fresh_serial_admitted_"+binding+"_reader" {
				t.Fatalf("public response/timing/layout: %v", pub)
			}
			loaded := pub
			loaded.Facts = normalizedFact(pub.Facts).(map[string]any)
			if again := fragilePublicResult(tc.op, tc.size, loaded, true); !reflect.DeepEqual(again, pub) {
				t.Fatalf("public JSON round trip: %v", again)
			}
			if out, err := validateFragileTrial(tc.op, tc.size, loaded); out != "unknown" || err == nil {
				t.Fatal("a stripped public summary certified a private trial")
			}
			for _, field := range append([]string{"resume_b", "recovery_calls"}, tc.publicRequired...) {
				partial := pub
				partial.Facts = maps.Clone(pub.Facts)
				delete(partial.Facts, field)
				if got := fragilePublicResult(tc.op, tc.size, partial, true); got.Status != "unknown" {
					t.Errorf("public summary without %s retained %s", field, got.Status)
				}
			}
			if tc.version != nil {
				for _, value := range []any{nil, "0403079000", "nothex", false} {
					loaded.Facts["recovery_calls"].([]any)[3].(map[string]any)["version_hex"] = value
					if again := fragilePublicResult(tc.op, tc.size, loaded, true); again.Status != "unknown" {
						t.Fatalf("public summary accepted invalid version %v", value)
					}
				}
				for _, field := range []string{"returned version", "device firmware", "close warning"} {
					r := RedactReport(public)
					calls := r.Probes[trial.id()].Facts["recovery_calls"].([]fragileTimedCall)
					switch field {
					case "returned version":
						calls[3].VersionHex = "040308" // valid three-byte payload, wrong firmware
					case "device firmware":
						r.Device.Firmware = tc.wrongFirmware
					case "close warning":
						calls[4].Code = 0x80100068 // SCARD_W_RESET_CARD
					}
					if got := fragileRoundTrip(t, r).Probes[trial.id()]; !reflect.DeepEqual(got, fragileUnknownPublic(tc.op, tc.size)) {
						t.Fatalf("contradictory public %s retained: %v", field, got)
					}
				}
				report.Device.Firmware = tc.wrongFirmware
				if _, err := checkFragileTrial(report, trial, q); err == nil || RedactReport(report).Probes[trial.id()].Status != "unknown" {
					t.Fatalf("report firmware %s accepted version %x", tc.wrongFirmware, tc.version)
				}
			}
			for _, set := range []map[string]func(*ProbeResult){common, tc.corrupt} {
				for name, corrupt := range set {
					s := q
					s.Observations, s.Facts, s.Volatile = slices.Clone(q.Observations), maps.Clone(q.Facts), maps.Clone(q.Volatile)
					corrupt(&s)
					if out, err := validateFragileTrial(tc.op, tc.size, s); out != "unknown" || err == nil {
						t.Errorf("accepted %s: %s", name, out)
					}
				}
			}
		})
	}
}

func TestFragileTimedReplayRejectsMalformedAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, _, _, err := runFragileScript(t, &fragileScript{err: &smartcard.Error{Code: 0x80100016}, freshErrors: []uint32{0x80100016, 0x80100016}, readerState: func(int) string { return "present" }}, "overwrite", 3000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validateFragileTrial("overwrite", 3000, p); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			corrupt func(*ProbeResult)
		}{
			{"legacy unmeasured attempts", func(q *ProbeResult) {
				delete(q.Volatile, "recovery_io_ms")
				i := slices.IndexFunc(q.Observations, func(o Observation) bool { return o.Step == "timed_recovery" })
				q.Observations = slices.Delete(q.Observations, i, i+1)
			}},
			{"missing interval", func(q *ProbeResult) { q.Volatile["recovery_io_ms"] = q.Volatile["recovery_io_ms"].([][2]int)[:5] }},
			{"out of order", func(q *ProbeResult) { q.Volatile["recovery_io_ms"].([][2]int)[4] = [2]int{1, 1} }},
			{"polls without delay", func(q *ProbeResult) { q.Volatile["reader_sample_ms"].([][2]int)[3] = [2]int{} }},
			{"overlong", func(q *ProbeResult) { q.Volatile["recovery_io_ms"].([][2]int)[5][1] = fragileMaxElapsedMS + 1 }},
			{"unbound fresh reader", func(q *ProbeResult) { fragileStep(q, "fresh_reader_same").Failure = "failed_transport" }},
			{"duplicate old sample", func(q *ProbeResult) {
				i := slices.IndexFunc(q.Observations, func(o Observation) bool { return o.Step == "old_version" })
				q.Observations = slices.Insert(q.Observations, i, q.Observations[i])
			}},
			{"unrelated fresh failure", func(q *ProbeResult) {
				o := fragileStep(q, "fresh_connect_failed")
				o.PCSCCode = "0x8010000a"
				o.PCSCName = pcscNames[0x8010000a]
			}},
			{"failed local guard", func(q *ProbeResult) { fragileStep(q, "fresh_connect_failed").Failure = "guard_rejected" }},
		} {
			q := p
			q.Volatile = maps.Clone(p.Volatile)
			for _, k := range []string{"recovery_io_ms", "reader_sample_ms"} {
				q.Volatile[k] = slices.Clone(q.Volatile[k].([][2]int))
			}
			q.Observations = slices.Clone(p.Observations)
			tc.corrupt(&q)
			if out, err := validateFragileTrial("overwrite", 3000, q); err == nil || out != "unknown" {
				t.Errorf("accepted %s", tc.name)
			}
		}
	})
}

func TestFragileTerminalListingSpansDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		script := &fragileScript{err: &smartcard.Error{Code: 0x80100016}, freshErrors: slices.Repeat([]uint32{0x80100016}, fragileFreshAttempts), readerState: func(int) string {
			if time.Since(start) == 83*time.Second {
				time.Sleep(3 * time.Second)
			}
			return "present"
		}}
		p, b, reader, _ := runFragileScript(t, script, "overwrite", 3000)
		if time.Since(start) != 86*time.Second || p.Observations[len(p.Observations)-1].Step != "fresh_window_ended" {
			t.Fatal("did not exercise a terminal enumeration")
		}
		script.freshErrors = nil
		q, err := exerciseWithDisposition(t.Context(), b, reader, fragileResumeTrial("overwrite", 3000, p), Options{}, smartcard.LeaveCard)
		if err != nil {
			t.Fatal(err)
		}
		pub := fragilePublicResult("overwrite", 3000, q, false)
		if pub.Facts["outcome"] != "crash" || pub.Facts["recovery"] != "on_resume" {
			t.Fatalf("lost measured window on resume: %v", pub.Facts)
		}
		calls := pub.Facts["recovery_calls"].([]fragileTimedCall)
		if last := calls[len(calls)-1]; last.Step != "reader_present" || last.Start != 83000 || last.End != 86000 {
			t.Fatalf("invented a terminal attempt: %v", last)
		}
		times := slices.Clone(q.Volatile["reader_sample_ms"].([][2]int))
		times[len(times)-1][1] = 84000
		q.Volatile["reader_sample_ms"] = times
		if out, err := validateFragileTrial("overwrite", 3000, q); err == nil || out != "unknown" {
			t.Fatal("accepted a terminal listing entirely before deadline")
		}
	})
}

func TestFragileOneShotOldHandle(t *testing.T) {
	w, conn := deviceTestHandle(t)
	c := conn.(*deviceConn)
	w.reply = func(cmd []byte) ([]byte, error) {
		if bytes.Equal(cmd, fragileTriggerCommand("delete")) {
			return nil, &smartcard.Error{Code: 0x80100016}
		}
		return nil, nil
	}
	if _, err := c.fragileOldVersion(); !errors.Is(err, ErrGuardRejected) {
		t.Fatal("allowed before trigger")
	}
	if _, err := c.Transmit(fragileTriggerCommand("delete")); err == nil {
		t.Fatal("trigger succeeded")
	}
	mustGuardRefuse(t, w, c, fragileTriggerCommand("overwrite"))
	before := len(w.seen)
	if r, err := c.fragileOldVersion(); err != nil || len(r) != 5 || len(w.seen) != before+1 || string(w.seen[before]) != deviceVersionRead {
		t.Fatal("missing actual diagnostic on poisoned handle")
	}
	if _, err := c.fragileOldVersion(); !errors.Is(err, ErrGuardRejected) || len(w.seen) != before+1 {
		t.Fatal("diagnostic not one-shot")
	}
	mustGuardRefuse(t, w, c, []byte(deviceVersionRead))
}

func TestFragilePublicWhitelist(t *testing.T) {
	p, _, _, err := runFragileScript(t, &fragileScript{err: &smartcard.Error{Code: 0x80100016}}, "overwrite", 3000)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "sensitive-device-marker"
	p.RunIDs = []string{secret}
	p.Detail = secret
	p.Facts[secret] = []string{secret}
	p.Volatile[secret] = secret
	pub := fragilePublicResult("overwrite", 3000, p, false)
	if pub.Facts["outcome"] != "crash" || pub.Facts["evidence_basis"] != "original_reader_disappeared_and_layout_verified" || len(pub.Observations) != 0 || pub.Volatile != nil || pub.Detail != "" || pub.RunIDs != nil {
		t.Fatalf("wrong schema: %v", pub)
	}
	raw, err := reportJSON(pub)
	if err != nil || strings.Contains(string(raw), secret) {
		t.Fatal("private information escaped")
	}
	again := fragilePublicResult("overwrite", 3000, pub, true)
	if !reflect.DeepEqual(pub, again) {
		t.Fatalf("public export not idempotent: %v != %v", pub, again)
	}
	privateWithoutWire := fragilePublicResult("overwrite", 3000, pub, false)
	if privateWithoutWire.Status != "unknown" || len(privateWithoutWire.Facts) != 3 || privateWithoutWire.Facts["outcome"] != "unknown" {
		t.Fatalf("private closed claims survived without raw evidence: %v", privateWithoutWire)
	}
	const id = "G.fragile_overwrite.3000"
	r := NewReport("hardware", DeviceInfo{Serial: fragileScriptSerial, Reader: "scripted", Firmware: "4.3.7"})
	r.Probes[id] = p
	if got := RedactReport(r).Probes[id]; !reflect.DeepEqual(pub.Facts, got.Facts) {
		t.Fatalf("verified report did not export its trial: %v", got.Facts)
	}
	r.Device.Serial++
	if got := RedactReport(r).Probes[id]; !reflect.DeepEqual(got.Facts, privateWithoutWire.Facts) || got.Status != "unknown" {
		t.Fatalf("reported another card's closed facts: %v", got)
	}
	r.Probes[id] = pub
	if got := RedactReport(r).Probes[id]; got.Status != "unknown" || got.Facts["outcome"] != "unknown" {
		t.Fatal("non-redacted report accepted raw-less closed claims")
	}
	pub.Facts["after_b"] = []string{secret}
	pub.Facts["trigger_pcsc_code"] = "0x80100016 " + secret
	pub.Facts["reappearance_to_ms"] = fragileMaxElapsedMS + 1
	again = fragilePublicResult("overwrite", 3000, pub, true)
	for _, k := range []string{"after_b", "trigger_pcsc_code", "reappearance_to_ms"} {
		if _, ok := again.Facts[k]; ok {
			t.Fatalf("invalid %s survived re-redaction", k)
		}
	}
	if again.Facts["outcome"] != "unknown" || again.Status != "unknown" {
		t.Fatal("incomplete public layout retained a crash conclusion")
	}
}
