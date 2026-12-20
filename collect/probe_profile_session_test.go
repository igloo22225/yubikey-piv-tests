package collect

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func runSessionFixture(t *testing.T, p Probe, fw *fakeyk.Firmware) ProbeResult {
	t.Helper()
	const serial = 23456
	card := fakeyk.NewTest(t, fw, serial)
	b := fakeyk.NewBackend(card)
	readers, err := b.Readers()
	if err != nil {
		t.Fatal(err)
	}
	r, err := exercise(t.Context(), GuardBackend(b, readers[0], serial), readers[0], p, Options{Transcript: true})
	if err != nil || r.Status != "ok" || card.Touches() != 0 {
		t.Fatalf("%s: %s, %s, %v; touches=%d", p.ID, r.Status, r.Detail, err, card.Touches())
	}
	if err := validateProfileSession(p.ID, r); err != nil {
		t.Fatalf("%s: %v", p.ID, err)
	}
	for _, o := range r.Observations {
		if !profileSessionPublicStep(o.Step) {
			t.Errorf("missing bounded label %s", o.Step)
		}
	}
	return r
}

func TestProfileSessionOutcomes(t *testing.T) {
	for _, tc := range []struct {
		fw                                                         *fakeyk.Firmware
		logoutSW, pinAfterLogout, pinAfterWrong, pinAfterSelect    string
		mgmtAfterSelect, versionAfterAbsent, signatureAfterVersion bool
	}{
		{fakeyk.Firmware437, "6a80", "verified", "verified", "not_verified", false, false, false},
		{fakeyk.Firmware543FIPS, "9000", "not_verified", "not_verified", "verified", true, true, false},
		{fakeyk.Firmware574FIPS, "9000", "not_verified", "not_verified", "verified", true, true, true},
	} {
		for _, p := range profileSessionProbes() {
			t.Run(tc.fw.String()+"/"+p.ID, func(t *testing.T) {
				r := runSessionFixture(t, p, tc.fw)
				var want map[string]any
				switch p.ID {
				case "P.logout":
					want = map[string]any{"logout_sw": tc.logoutSW, "pin_state_before": "verified", "pin_state_after": tc.pinAfterLogout, "pin_retries_before": 3, "pin_retries_after": 3}
				case "P.wrong_pin":
					want = map[string]any{"wrong_pin_sw": "63c2", "pin_state_before": "verified", "pin_state_after": tc.pinAfterWrong, "pin_retries_before": 3, "pin_retries_after": 2}
				case "P.reselect":
					want = map[string]any{"pin_state_before": "verified", "pin_state_after": tc.pinAfterSelect, "management_put_control": true, "management_put_after_reselect": tc.mgmtAfterSelect}
				case "P.failed_select":
					want = map[string]any{"version_available_after_failed_select": tc.versionAfterAbsent}
				case "P.pin_always_intervening":
					source := "metadata"
					if tc.fw == fakeyk.Firmware437 {
						source = "attestation"
					}
					want = map[string]any{"always_key.generate_sw": "9000", "always_key.effective_policy": "0301", "always_key.policy_source": source, "immediate_signature_verified": true, "signature_verified_after_get_version": tc.signatureAfterVersion, "pin_state_after_immediate_sign": "verified", "pin_state_after_intervening_sign": "verified"}
				}
				if !maps.Equal(r.Facts, want) {
					t.Errorf("facts %v, want %v", r.Facts, want)
				}
				// An intact transcript does not supply a missing or reversed
				// conclusion, nor an out-of-domain policy.
				accepts := func(fact string, value any) bool { // nil value deletes the fact
					bad := r
					bad.Facts = maps.Clone(r.Facts)
					if value == nil {
						delete(bad.Facts, fact)
					} else {
						bad.Facts[fact] = value
					}
					return validateProfileSession(p.ID, bad) == nil
				}
				conclusion := map[string]string{
					"P.logout": "pin_state_after", "P.wrong_pin": "pin_state_after", "P.reselect": "management_put_after_reselect",
					"P.failed_select": "version_available_after_failed_select", "P.pin_always_intervening": "signature_verified_after_get_version",
				}[p.ID]
				reversed := map[any]any{true: false, false: true, "verified": "not_verified", "not_verified": "verified"}[r.Facts[conclusion]]
				if accepts(conclusion, nil) || accepts(conclusion, reversed) {
					t.Errorf("accepted missing or reversed %s", conclusion)
				}
				if p.ID == "P.pin_always_intervening" && accepts("always_key.effective_policy", "ffff") {
					t.Error("accepted out-of-domain policy")
				}
			})
		}
	}
}

func TestProfileSessionInconclusiveEvidence(t *testing.T) {
	// Keep the report internally well-formed when changing a reply. Even a
	// perfectly recorded 9000 is inconclusive without the original control.
	reply := func(data string) func(*Observation) {
		return func(o *Observation) {
			o.SW = data[len(data)-4:]
			o.ResponseHex = data
			o.ResponseBytes = len(data)/2 - 2
		}
	}
	captured := make(map[string]ProbeResult) // one fixture run per probe
	for _, tc := range []struct {
		id, step string
		change   func(*Observation)
	}{
		{"P.logout", "pin_before.1", reply("63c3")},
		{"P.wrong_pin", "wrong_pin.1", reply("9000")},
		{"P.reselect", "management_before.3", reply("6982")},
		{"P.reselect", "put_before.1", reply("6982")},
		{"P.reselect", "read_after.1", reply("5301019000")},
		{"P.failed_select", "select_absent.1", reply("6a80")},
		{"P.failed_select", "version_after_absent.1", func(o *Observation) { o.Failure = "guard_rejected" }},
		{"P.failed_select", "restored_version.1", reply("0507046d00")},
		{"P.pin_always_intervening", "verify_immediate.1", reply("63c2")},
		{"P.pin_always_intervening", "sign_immediate.1", reply("6982")},
		{"P.pin_always_intervening", "always_key.metadata.1", func(o *Observation) {
			// Valid metadata for the generated key, but for a Once policy.
			o.ResponseHex = strings.Replace(o.ResponseHex, "02020301", "02020201", 1)
		}},
		{"P.pin_always_intervening", "intervening_get_version.1", func(o *Observation) { o.Failure = "failed_transport" }},
		{"P.pin_always_intervening", "sign_intervening.1", func(o *Observation) {
			b, _ := hex.DecodeString(o.ResponseHex)
			b[len(b)-3] ^= 1
			o.ResponseHex = hex.EncodeToString(b)
		}},
	} {
		r, ok := captured[tc.id]
		if !ok {
			r = runSessionFixture(t, sessionTestProbe(t, tc.id), fakeyk.Firmware574FIPS)
			captured[tc.id] = r
		}
		t.Run(tc.id+"/"+tc.step, func(t *testing.T) {
			i := slices.IndexFunc(r.Observations, func(o Observation) bool { return o.Step == tc.step })
			if i < 0 {
				t.Fatalf("missing step %s", tc.step)
			}
			bad := r
			bad.Observations = slices.Clone(r.Observations)
			tc.change(&bad.Observations[i])
			if validateProfileSession(tc.id, bad) == nil {
				t.Error("accepted invalid exchange")
			}
			bad.Observations = slices.Delete(slices.Clone(r.Observations), i, i+1)
			if validateProfileSession(tc.id, bad) == nil {
				t.Error("accepted missing exchange")
			}
		})
	}
}

func TestProfileSessionRefusedSignContinuation(t *testing.T) {
	const serial = 23456
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial))
	readers, err := b.Readers()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Connect(readers[0], smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close(smartcard.LeaveCard)
	signs := 0
	w := &deviceWire{serial: serial, reply: func(cmd []byte) ([]byte, error) {
		if cmd[1] == pivtest.InsAuthenticate && cmd[3] == policySlot {
			signs++
			if signs == 2 {
				return []byte{0x61, 1}, nil
			}
		}
		if signs == 2 && cmd[1] == pivtest.InsGetResponse {
			return []byte{0x69, 0x82}, nil
		}
		return raw.Transmit(cmd)
	}}
	p := sessionTestProbe(t, "P.pin_always_intervening")
	r, err := exercise(t.Context(), GuardBackend(w, "test", serial), "test", p, Options{Transcript: true})
	if err != nil || r.Status != "error" || !strings.Contains(r.Detail, "GET RESPONSE") {
		t.Fatalf("%s: %s, %v", r.Status, r.Detail, err)
	}
	if sw, err := profileSW(r, "sign_intervening.2", "00c0000001"); err != nil || sw != "6982" {
		t.Fatalf("missing continuation: %s %v", sw, err)
	}
	// Even with a forged conclusion and ok status, the SW belongs to GET
	// RESPONSE, so neither collector nor private checker can classify SIGN.
	r.Status = "ok"
	r.Facts["signature_verified_after_get_version"] = false
	if err := validateProfileSession(p.ID, r); err == nil || !strings.Contains(err.Error(), "GET RESPONSE") {
		t.Fatalf("replay did not reject the failed continuation: %v", err)
	}
}

func sessionTestProbe(t *testing.T, id string) Probe {
	t.Helper()
	for _, p := range profileSessionProbes() {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no probe %s", id)
	return Probe{}
}

func TestProfileSessionIndependentReselectReadouts(t *testing.T) {
	// A card need not preserve or lose both credentials together. Keep the
	// genuine management control/readback and vary the independent PIN reply.
	p := sessionTestProbe(t, "P.reselect")
	r := runSessionFixture(t, p, fakeyk.Firmware574FIPS)
	for i, o := range r.Observations {
		if o.Step == "pin_after.1" {
			r.Observations[i].SW = "63c3"
			r.Observations[i].ResponseHex = "63c3"
		}
	}
	r.Facts["pin_state_after"] = "not_verified"
	if err := validateProfileSession(p.ID, r); err != nil {
		t.Fatal(err)
	}
}

func TestProfileSessionPublicBounds(t *testing.T) {
	for _, step := range []string{"version_control.2", "select_absent.0", "management_before.513", "read_after.01", "restored_version.1.private", "sign_intervening.12345"} {
		if profileSessionPublicStep(step) {
			t.Errorf("accepted step %s", step)
		}
	}
	for _, tc := range []struct {
		name string
		v    any
	}{
		{"reader", "private"}, {"pin_retries_before", json.Number("16")}, {"pin_retries_after", -1}, {"pin_state_after", "unknown private"}, {"immediate_signature_verified", "true"}, {"wrong_pin_sw", "63c2ffff"}, {"always_key.effective_policy", "ffff"}, {"always_key.effective_policy", "0304"},
	} {
		if profileSessionPublicFact(tc.name, tc.v) != nil {
			t.Errorf("accepted %s=%v", tc.name, tc.v)
		}
	}
}

func TestProfileSessionVersionGrant(t *testing.T) {
	version, absent := []byte(deviceVersionRead), []byte(deviceAbsentSelect)
	put := sessionScratchPut(1)
	getResponse := []byte{0, 0xc0, 0, 0, 0}
	restore := idShortCommand(0, 0xa4, 4, 0, []byte(devicePIV))
	for _, tc := range []struct {
		name                             string
		prior                            string
		selectCmd, response, intervening []byte
		granted                          bool
	}{
		{"exact", devicePIV, absent, []byte{0x6a, 0x82}, nil, true},
		{"trailing_le", devicePIV, append(bytes.Clone(absent), 0), []byte{0x6a, 0x82}, nil, false},
		{"wrong_status", devicePIV, absent, []byte{0x6a, 0x80}, nil, false},
		{"trailing_data", devicePIV, absent, []byte{3, 0x6a, 0x82}, nil, false},
		{"wrong_aid", devicePIV, idShortCommand(0, 0xa4, 4, 0, []byte(deviceOTP)), []byte{0x6a, 0x82}, nil, false},
		{"previous_applet", deviceManagement, absent, []byte{0x6a, 0x82}, nil, false},
		{"intervening_write", devicePIV, absent, []byte{0x6a, 0x82}, put, false},
		{"different_le", devicePIV, absent, []byte{0x6a, 0x82}, []byte{0, 0xfd, 0, 0, 1}, false},
		{"intervening_get_response", devicePIV, absent, []byte{0x6a, 0x82}, getResponse, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, c := deviceTestHandle(t)
			if tc.prior != devicePIV {
				if err := selectDeviceApplet(c.(*deviceConn), tc.prior); err != nil {
					t.Fatal(err)
				}
			}
			w.reply = func(cmd []byte) ([]byte, error) {
				if bytes.Equal(cmd, tc.selectCmd) {
					return tc.response, nil
				}
				return nil, nil
			}
			if _, err := c.Transmit(tc.selectCmd); err != nil {
				t.Fatal(err)
			}
			if tc.intervening != nil {
				mustGuardRefuse(t, w, c, tc.intervening)
			}
			if tc.granted {
				if _, err := c.Transmit(version); err != nil {
					t.Fatal(err)
				}
			}
			mustGuardRefuse(t, w, c, version)
			mustGuardRefuse(t, w, c, getResponse)
			mustGuardRefuse(t, w, c, put)
			if _, err := c.Transmit(restore); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Transmit(put); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestProfileSessionAmbiguousSelectRestores(t *testing.T) {
	for _, tc := range []struct {
		name          string
		absent, after []byte
		transport     bool
	}{
		{"aid_selected", []byte{0x90, 0}, nil, false},
		{"unexpected_state", []byte{0x6a, 0x82}, []byte{0x6f, 0}, false},
		{"transport", []byte{0x6a, 0x82}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, c := deviceTestHandle(t)
			seenAbsent := false
			w.reply = func(cmd []byte) ([]byte, error) {
				switch {
				case string(cmd) == deviceAbsentSelect:
					seenAbsent = true
					return tc.absent, nil
				case cmd[1] == 0xa4:
					seenAbsent = false
				case seenAbsent && string(cmd) == deviceVersionRead:
					if tc.transport {
						return nil, errors.New("simulated disconnect")
					}
					return tc.after, nil
				}
				return nil, nil
			}
			s := &Session{ctx: t.Context(), Conn: c, transcript: true, result: ProbeResult{Status: "ok", Facts: map[string]any{}}}
			sessionTestProbe(t, "P.failed_select").Run(s)
			if tc.transport {
				if s.result.Status != "failed_transport" || !seenAbsent {
					t.Fatalf("transport result %+v", s.result)
				}
				mustGuardRefuse(t, w, c, sessionScratchPut(1))
				return
			}
			if s.result.Status != "error" || seenAbsent {
				t.Fatalf("ambiguous selection: %s, restored=%v", s.result.Status, !seenAbsent)
			}
			if _, err := c.Transmit(sessionScratchPut(1)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
