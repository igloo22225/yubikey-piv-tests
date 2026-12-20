package collect

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// A stateful peer for cases that fakeyk explicitly leaves unmodeled (short
// PUKs and the three non-both-blocked RESETs). Its version is always the same;
// choose the response and the effect independently to test the state proofs.
type credentialTestPeer struct {
	values       [2]string
	tries        [2]int
	wrong        [2]int
	blockAtReset [][2]bool
	resetSW      uint16
	erase        bool
	reject       func(byte, string) bool
}

func (p *credentialTestPeer) factory() {
	p.values = [2]string{pivtest.DefaultPIN, pivtest.DefaultPUK}
	p.tries = [2]int{3, 3}
}

func (p *credentialTestPeer) reply(cmd []byte) ([]byte, error) {
	var sw uint16 = 0x9000
	switch cmd[1] {
	case pivtest.InsReset:
		p.blockAtReset = append(p.blockAtReset, [2]bool{p.tries[0] == 0, p.tries[1] == 0})
		if p.erase {
			p.factory()
		}
		sw = p.resetSW
	case pivtest.InsVerify, pivtest.InsChangeReference:
		i := cmd[3] - 0x80
		switch {
		case p.tries[i] == 0:
			sw = 0x6983
		case cmd[1] == pivtest.InsVerify && cmd[4] == 0:
			sw = 0x63c0 + uint16(p.tries[i])
		case p.values[i] != string(bytes.TrimRight(cmd[5:13], "\xff")):
			p.wrong[i]++
			p.tries[i]--
			sw = 0x63c0 + uint16(p.tries[i])
		case cmd[1] == pivtest.InsChangeReference:
			next := string(bytes.TrimRight(cmd[13:21], "\xff"))
			if next == p.values[i] || p.reject != nil && p.reject(cmd[3], next) {
				sw = 0x6985
			} else {
				p.values[i], p.tries[i] = next, 3
			}
		}
	default:
		return nil, nil // deviceWire supplies identification responses.
	}
	return binary.BigEndian.AppendUint16(nil, sw), nil
}

func credentialTestProbe(t *testing.T, id string, b smartcard.Backend, reader string) ProbeResult {
	t.Helper()
	for _, p := range profileCredentialProbes() {
		if p.ID != id {
			continue
		}
		if p.Group != "P" || !p.Mutates || p.Slow || p.Interactive {
			t.Fatalf("%s: incorrect flags", id)
		}
		r, err := exercise(t.Context(), GuardBackend(b, reader, 1), reader, p, Options{Transcript: true})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Fatalf("missing %s", id)
	return ProbeResult{}
}

func checkCredentialEvidence(t *testing.T, id string, r ProbeResult) {
	t.Helper()
	if err := validateProfileCredentials(id, r); err != nil {
		t.Fatalf("%s: %v (%s)", id, err, r.Detail)
	}
	for _, o := range r.Observations {
		if !profileCredentialsPublicStep(o.Step) {
			t.Errorf("unpublishable step %q", o.Step)
		}
	}
	for k, v := range r.Facts {
		if profileCredentialsPublicFact(k, v) != v {
			t.Errorf("unpublishable fact %q", k)
		}
	}
}

func TestProfileCredentialRules(t *testing.T) {
	const id = "P.credential_rules"
	p := &credentialTestPeer{reject: func(ref byte, next string) bool {
		if ref == pivtest.KeyPIN {
			return next == "11111111"
		}
		return len(next) == 6 || next == pivtest.DefaultPUK
	}}
	p.factory()
	r := credentialTestProbe(t, id, &deviceWire{serial: 1, reply: p.reply}, "test")
	checkCredentialEvidence(t, id, r)
	for label, want := range map[string][2]bool{
		"ordinary_eight": {true, true}, "ordinary_six": {true, false}, "repeated_eight": {false, true},
		"default_puk_eight": {true, false}, "default_pin_six": {true, false},
	} {
		for i, ref := range []string{"pin", "puk"} {
			if r.Facts["cred."+ref+"."+label+".accepted"] != want[i] {
				t.Errorf("%s %s: %v", ref, label, r.Facts)
			}
		}
	}
	if p.wrong != [2]int{} || p.values != [2]string{lifePIN, lifePUK} {
		t.Fatalf("wrong attempts %v or final marker mismatch", p.wrong)
	}
	// Missing or mistaken facts are not repaired by a plausible transcript.
	r.Facts["cred.puk.ordinary_six.accepted"] = true
	if err := validateProfileCredentials(id, r); err == nil {
		t.Error("accepted conflicting acceptance fact")
	}

	// The actual strict simulator models the negative short-PUK fixture; the
	// permissive simulator returns ErrNotModeled instead of inventing a SW.
	for _, fw := range []*fakeyk.Firmware{fakeyk.Firmware574FIPS, fakeyk.Firmware571} {
		b := fakeyk.NewBackend(fakeyk.NewTest(t, fw, 1))
		readers, _ := b.Readers()
		r := credentialTestProbe(t, id, b, readers[0])
		if fw == fakeyk.Firmware574FIPS {
			checkCredentialEvidence(t, id, r)
			if r.Facts["cred.pin.ordinary_six.accepted"] != false || r.Facts["cred.puk.repeated_eight.accepted"] != false {
				t.Error(r.Facts)
			}
		} else if r.Status != "unmodeled" || validateProfileCredentials(id, r) == nil {
			t.Fatalf("unmodeled PUK supplied evidence: %s", r.Status)
		}
	}
}

func TestProfileCredentialResetPreconditions(t *testing.T) {
	for _, tc := range []struct {
		id      string
		blocked [2]bool
	}{
		{"P.reset_neither", [2]bool{}}, {"P.reset_pin", [2]bool{true, false}},
		{"P.reset_puk", [2]bool{false, true}}, {"P.reset_both", [2]bool{true, true}},
	} {
		// Exercise acceptance AND refusal for every setup, including the
		// reverse of the usual precondition. Only the peer's response decides.
		for _, sw := range []uint16{0x9000, 0x6985, 0x6300} {
			p := &credentialTestPeer{resetSW: sw, erase: sw == 0x9000}
			p.factory()
			r := credentialTestProbe(t, tc.id, &deviceWire{serial: 1, reply: p.reply}, "test")
			checkCredentialEvidence(t, tc.id, r)
			if !slices.Equal(p.blockAtReset, [][2]bool{tc.blocked}) || r.Facts["reset.accepted"] != p.erase {
				t.Fatalf("%s/%04x: peer saw %v; facts %v", tc.id, sw, p.blockAtReset, r.Facts)
			}
			for i, ref := range []string{"pin", "puk"} {
				wrong, state := 0, "retained"
				if tc.blocked[i] {
					wrong, state = 3, "blocked_response"
				}
				if p.erase {
					state = "factory"
				}
				if p.wrong[i] != wrong || r.Facts["reset."+ref+".after"] != state || r.Facts["reset."+ref+".blocked_before"] != tc.blocked[i] {
					t.Fatalf("%s/%04x: wrong attempts %v, facts %v", tc.id, sw, p.wrong, r.Facts)
				}
			}
			// Removing setup, the measured RESET itself, or the final state
			// proof reopens the field. A later cleanup cannot replace the step.
			measured := slices.IndexFunc(r.Observations, func(o Observation) bool { return o.Step == "reset.measured" })
			if measured < 0 {
				t.Fatalf("%s/%04x: no measured RESET", tc.id, sw)
			}
			for _, i := range []int{0, measured, len(r.Observations) - 1} {
				partial := r
				partial.Observations = slices.Delete(slices.Clone(r.Observations), i, i+1)
				if err := validateProfileCredentials(tc.id, partial); err == nil {
					t.Errorf("%s/%04x: accepted missing %s", tc.id, sw, r.Observations[i].Step)
				}
			}
		}
	}
}

func TestProfileCredentialChangeRequiresStateProof(t *testing.T) {
	const id = "P.credential_rules"
	// Lie in both directions about the six-character change. Neither a
	// success SW nor a policy-refusal SW alone establishes the new state.
	for _, claimSuccess := range []bool{true, false} {
		p := &credentialTestPeer{}
		p.factory()
		trial := profileCredentialRefs[0].change(lifePIN, "246813")
		w := &deviceWire{serial: 1, reply: func(cmd []byte) ([]byte, error) {
			if bytes.Equal(cmd, trial) {
				if claimSuccess {
					return []byte{0x90, 0}, nil // did not actually change
				}
				p.reply(cmd) // did actually change
				return []byte{0x69, 0x85}, nil
			}
			return p.reply(cmd)
		}}
		r := credentialTestProbe(t, id, w, "test")
		last := r.Observations[len(r.Observations)-1]
		if r.Status != "error" || last.Step != "cred.pin.ordinary_six.prove" || last.SW != "63c2" || p.wrong != [2]int{1, 0} || r.Facts["cred.pin.ordinary_six.accepted"] != nil {
			t.Fatalf("claim success %t: %s, %s, %v", claimSuccess, r.Status, r.Detail, r.Facts)
		}
		r.Status = "ok"
		if err := validateProfileCredentials(id, r); err == nil {
			t.Fatal("changing the result label hid a failed state proof")
		}
	}
}

func TestProfileCredentialContradictoryReset(t *testing.T) {
	// Device reports failure yet restores both values; try each alternate
	// exactly once to establish actual state before declaring the conflict.
	p := &credentialTestPeer{resetSW: 0x6985, erase: true}
	p.factory()
	r := credentialTestProbe(t, "P.reset_both", &deviceWire{serial: 1, reply: p.reply}, "test")
	if r.Status != "error" || r.Facts["reset.accepted"] != false || r.Facts["reset.pin.after"] != "factory" || r.Facts["reset.puk.after"] != "factory" || p.wrong != [2]int{4, 4} {
		t.Fatalf("%s: %s; %v, wrong %v", r.Status, r.Detail, r.Facts, p.wrong)
	}
}

func TestProfileCredentialMeasuredResetIsSeparateFromCleanup(t *testing.T) {
	const id = "P.reset_pin"
	p := &credentialTestPeer{}
	p.factory()
	w := &deviceWire{serial: 1, reply: func(cmd []byte) ([]byte, error) {
		if cmd[1] == pivtest.InsReset {
			p.erase = p.tries == [2]int{}
			p.resetSW = 0x6985
			if p.erase {
				p.resetSW = 0x9000
			}
		}
		return p.reply(cmd)
	}}
	// Exercise baseline and final cleanup through the normal runner. No report
	// is written; the checkpoint lives only in this test.
	r := NewReport("fake", DeviceInfo{Reader: "test", Serial: 1, Firmware: "test"})
	if err := Run(t.Context(), w, r, Options{ConfirmReset: 1, Only: []string{id}, Transcript: true}); err != nil {
		t.Fatal(err)
	}
	probe := r.Probes[id]
	checkCredentialEvidence(t, id, probe)
	want := [][2]bool{{true, true}, {true, false}, {true, true}}
	if !slices.Equal(p.blockAtReset, want) || r.Cleanup != "factory_reset" || p.values != [2]string{pivtest.DefaultPIN, pivtest.DefaultPUK} {
		t.Fatalf("cleanup %s with reset states %v", r.Cleanup, p.blockAtReset)
	}
	if sw, err := profileSW(probe, "reset.measured", "00fb000000"); err != nil || sw != "6985" || probe.Facts["reset.accepted"] != false {
		t.Fatalf("measured reset: %v %q, %v", err, sw, probe.Facts)
	}
}

func TestProfileCredentialBoundaries(t *testing.T) {
	w, c := deviceTestHandle(t)
	for _, v := range []string{"246814", "582742", "11111112", "22222222"} {
		mustGuardRefuse(t, w, c, profileCredentialRefs[0].change(lifePIN, v))
	}
	// Neither credential values nor out-of-range labels reach a public report.
	for _, label := range []string{"cred.pin." + lifePIN, "reset.measured." + lifePUK, "reset.pin.block.0", "reset.puk.block.17", "reset.pin.check_factory.more", "reset.pin.after", "reset.accepted", "cred.pin.ordinary_six.accepted"} {
		if profileCredentialsPublicStep(label) || profileCredentialsPublicFact(label, lifePUK) != nil {
			t.Errorf("published %q", label)
		}
	}
	p := &credentialTestPeer{}
	p.factory()
	wrong := 0
	w = &deviceWire{serial: 1, reply: func(cmd []byte) ([]byte, error) {
		if cmd[1] == 0x20 && cmd[4] == 8 {
			wrong++
			return []byte{0x63, 0xc2}, nil // no progress
		}
		return p.reply(cmd)
	}}
	r := credentialTestProbe(t, "P.reset_pin", w, "test")
	if r.Status != "error" || !strings.Contains(r.Detail, "countdown") || wrong != 2 || len(p.blockAtReset) != 0 {
		t.Fatalf("stalled setup: %s %s, %d attempts, resets %v", r.Status, r.Detail, wrong, p.blockAtReset)
	}
}

func TestProfileCredentialGuardExactChanges(t *testing.T) {
	w, conn := deviceTestHandle(t)
	const pinSix, pukSix, repeated = "246813\xff\xff", "582741\xff\xff", "11111111"
	for _, tc := range []struct {
		ref                                byte
		marker, six, otherMarker, otherSix string
	}{{0x80, lifePIN, pinSix, lifePUK, pukSix}, {0x81, lifePUK, pukSix, lifePIN, pinSix}} {
		// Only this reference's marker and its own trial value, in either
		// direction, pass the guard, and only as an exact short CHANGE.
		for _, candidate := range []string{tc.six, repeated} {
			mustGuardRefuse(t, w, conn, idShortCommand(0, 0x20, 0, tc.ref, []byte(candidate)))
			for _, body := range [][]byte{[]byte(tc.marker + candidate), []byte(candidate + tc.marker)} {
				mustGuardRefuse(t, w, conn, idShortCommand(0, 0x2c, 0, tc.ref, body))
				cmd := idShortCommand(0, 0x24, 0, tc.ref, body)
				n := len(w.seen)
				if _, err := conn.Transmit(cmd); err != nil || len(w.seen) != n+1 || !bytes.Equal(w.seen[n], cmd) {
					t.Fatalf("expected exact CHANGE on wire: %x, err %v", cmd, err)
				}
				mustGuardRefuse(t, w, conn, idShortCommand(0, 0x24, 1, tc.ref, body))
				mustGuardRefuse(t, w, conn, idShortCommand(0, 0x24, 0, 0x96, body))
				mustGuardRefuse(t, w, conn, append(bytes.Clone(cmd), 0)) // unreviewed Le
				mustGuardRefuse(t, w, conn, append([]byte{0, 0x24, 0, tc.ref, 0, 0, 16}, body...))
			}
		}
		for _, pair := range [][2]string{
			{tc.marker, tc.otherSix}, {tc.otherMarker, tc.six}, {lifeUnblockedPIN, tc.six},
			{"123456\xff\xff", repeated}, {"12345678", tc.six}, {tc.six, repeated}, {repeated, repeated},
		} {
			for _, body := range []string{pair[0] + pair[1], pair[1] + pair[0]} {
				mustGuardRefuse(t, w, conn, idShortCommand(0, 0x24, 0, tc.ref, []byte(body)))
			}
		}
	}
}

func TestProfileCredentialLegacyBlockedEvidence(t *testing.T) {
	const id = "P.reset_puk"
	for _, tc := range []struct {
		name       string
		block      []uint16
		postSW     uint16
		wantResets int
		complete   bool
	}{
		{"generic_failure", []uint16{0x6300}, 0, 0, false},
		{"no_final_retry", []uint16{0x6302, 0x6300}, 0, 0, false},
		{"countdown", []uint16{0x6302, 0x6301, 0x6300}, 0x6983, 1, true},
		{"ambiguous_after_reset", []uint16{0x6302, 0x6301, 0x6300}, 0x6300, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &credentialTestPeer{resetSW: 0x6985}
			p.factory()
			attempt := 0
			w := &deviceWire{serial: 1, reply: func(cmd []byte) ([]byte, error) {
				raw, err := p.reply(cmd)
				if cmd[1] != 0x24 || cmd[3] != 0x81 {
					return raw, err
				}
				if string(cmd[5:13]) == "01020304" {
					if attempt >= len(tc.block) {
						t.Fatalf("retried beyond scripted countdown")
					}
					sw := tc.block[attempt]
					attempt++
					return binary.BigEndian.AppendUint16(nil, sw), nil
				}
				if len(p.blockAtReset) > 0 {
					return binary.BigEndian.AppendUint16(nil, tc.postSW), nil
				}
				return raw, err
			}}
			r := credentialTestProbe(t, id, w, "test")
			if attempt != len(tc.block) || len(p.blockAtReset) != tc.wantResets || (r.Status == "ok") != tc.complete {
				t.Fatalf("attempts %d, resets %v, status %s: %s", attempt, p.blockAtReset, r.Status, r.Detail)
			}
			if tc.complete {
				checkCredentialEvidence(t, id, r)
			} else {
				r.Status = "ok"
				if validateProfileCredentials(id, r) == nil || r.Facts["reset.puk.after"] != nil {
					t.Fatal("standalone 6300 supplied blocked evidence")
				}
			}
		})
	}
}
