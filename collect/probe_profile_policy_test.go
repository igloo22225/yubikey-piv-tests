package collect

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const policyTestSerial = 12345678

func runPolicyTest(t *testing.T, backend smartcard.Backend, ids ...string) *Report {
	t.Helper()
	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately identical identity labels on all fake transports. Only
	// the card's responses may decide these outcomes.
	r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: policyTestSerial, Firmware: "5.2.4"})
	if err := Run(t.Context(), backend, r, Options{ConfirmReset: policyTestSerial, Only: ids, Transcript: true}); err != nil {
		t.Fatal(err)
	}
	if r.Cleanup != "factory_reset" || r.ActiveProbe != "" {
		t.Fatalf("incomplete cleanup: %s (%s)", r.Cleanup, r.ActiveProbe)
	}
	return r
}

func TestProfilePolicyFixtures(t *testing.T) {
	for _, tc := range []struct {
		fw                                                       *fakeyk.Firmware
		source, neverSW, factoryGenSW, factoryReadSW, transition string
	}{
		{fakeyk.Firmware437, "attestation", "9000", "9000", "6a82", "accepted_at_all_stages"},
		{fakeyk.Firmware543FIPS, "metadata", "9000", "9000", "6a82", "accepted_at_all_stages"},
		{fakeyk.Firmware574FIPS, "metadata", "6a80", "6985", "6985", "conditions_not_met_until_all_changed"},
	} {
		t.Run(tc.fw.String(), func(t *testing.T) {
			b := fakeyk.NewBackend(fakeyk.NewTest(t, tc.fw, policyTestSerial))
			r := runPolicyTest(t, b, "P.explicit_never", "P.provisioning")
			// Lose management authentication, a GENERATE, or an ATTEST
			// continuation and the validator must reopen the probe despite
			// the intact facts.
			missing := map[string][]string{
				"P.explicit_never": {"control.mutual.1", "explicit_never.generate.1"},
				"P.provisioning":   {"pin_changed.read_mutual.1", "all_changed.generate.1"},
			}
			if tc.source == "attestation" {
				missing["P.explicit_never"] = append(missing["P.explicit_never"], "control.attest.2")
			}
			for id, result := range r.Probes {
				if err := validateProfilePolicy(id, result); err != nil {
					t.Fatalf("%s: %s: %v", id, result.Detail, err)
				}
				for _, step := range missing[id] {
					i := slices.IndexFunc(result.Observations, func(o Observation) bool { return o.Step == step })
					if i < 0 {
						t.Fatalf("%s: no %s exchange", id, step)
					}
					bad := result
					bad.Observations = slices.Delete(slices.Clone(result.Observations), i, i+1)
					if validateProfilePolicy(id, bad) == nil {
						t.Errorf("validated %s without %s", id, step)
					}
				}
			}
			e := r.Probes["P.explicit_never"].Facts
			if e["control.effective_policy"] != "0201" || e["control.policy_source"] != tc.source || e["control.generate_sw"] != "9000" || e["explicit_never.generate_sw"] != tc.neverSW {
				t.Fatal(e)
			}
			if tc.neverSW == "9000" {
				if e["explicit_never.effective_policy"] != "0101" || e["explicit_never.policy_source"] != tc.source {
					t.Fatal(e)
				}
			} else if e["explicit_never.effective_policy"] != nil || e["explicit_never.policy_source"] != nil {
				t.Fatal(e)
			}
			p := r.Probes["P.provisioning"].Facts
			for _, stage := range policyStages[:3] {
				if p[stage+".generate_sw"] != tc.factoryGenSW || p[stage+".protected_read_sw"] != tc.factoryReadSW {
					t.Fatal(p)
				}
			}
			if p["generation_transition"] != tc.transition || p["all_changed.generate_sw"] != "9000" || p["all_changed.protected_read_sw"] != "6a82" || p["protected_read_transition"] != "not_established" {
				t.Fatal(p)
			}
		})
	}
}

// Override just a specified reply on the old fake, which models the ordinary
// identity/admission path in full even behind a custom backend.
type policyTestBackend struct {
	smartcard.Backend
	reply func([]byte, []byte) []byte
}

func (b policyTestBackend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return policyTestConn{c, b.reply}, nil
}

type policyTestConn struct {
	smartcard.Conn
	reply func([]byte, []byte) []byte
}

func (c policyTestConn) Transmit(cmd []byte) ([]byte, error) {
	resp, err := c.Conn.Transmit(cmd)
	if err != nil {
		return nil, err
	}
	return c.reply(cmd, resp), nil
}

func TestProfilePolicyReportedPolicyCanDifferFromRequest(t *testing.T) {
	var keyTemplate []byte
	b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
		if cmd[1] == pivtest.InsGenerate && cmd[12] == pivtest.PINPolicyNever {
			var err error
			keyTemplate, err = lifeField(resp[:len(resp)-2], 0x7f49)
			if err != nil {
				t.Fatal(err)
			}
		}
		if keyTemplate != nil && bytes.Equal(cmd, []byte{0, 0xf7, 0, policySlot, 0}) {
			// The synthetic metadata echoes the actual generated public key
			// but reports effective Always instead of the requested Never.
			data := []byte{1, 1, pivtest.AlgECCP256, 2, 2, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever}
			data = append(data, pivtest.EncodeTLV(4, keyTemplate)...)
			return append(data, 0x90, 0)
		}
		return resp
	}}
	id := "P.explicit_never"
	p := runPolicyTest(t, b, id).Probes[id]
	if err := validateProfilePolicy(id, p); err != nil {
		t.Fatal(err, p.Detail)
	}
	if p.Facts["explicit_never.effective_policy"] != "0301" || p.Facts["explicit_never.generate_sw"] != "9000" {
		t.Fatal(p.Facts)
	}
}

func TestProfilePolicyContinuationRefusal(t *testing.T) {
	pending := false
	b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
		if cmd[1] == pivtest.InsAttest {
			pending = resp[len(resp)-2] == 0x61
		}
		if pending && cmd[1] == pivtest.InsGetResponse {
			return []byte{0x6d, 0}
		}
		return resp
	}}
	id := "P.explicit_never"
	p := runPolicyTest(t, b, id).Probes[id]
	last := p.Observations[len(p.Observations)-1]
	if !pending || p.Status != "error" || last.Step != "control.attest.2" || last.SW != "6d00" || p.Facts["control.policy_source"] != nil || validateProfilePolicy(id, p) == nil {
		t.Fatal(p.Status, p.Detail, p.Facts)
	}
}

// The protected read transition is decided by the read responses alone,
// independently of generation. Each stage's PIN is verified before the read.
func TestProfilePolicyProtectedRead(t *testing.T) {
	refused := []byte{0x69, 0x85}
	present := []byte{0x53, 3, 1, 1, 1, 0x90, 0} // synthetic object already present
	for _, tc := range []struct {
		name       string
		replies    [][]byte // per protected read; the last one repeats
		transition string   // empty: the probe must stop on this evidence
	}{
		{"accepted", [][]byte{present}, "accepted_at_all_stages"},
		{"gated", [][]byte{refused, refused, refused, present}, "conditions_not_met_until_all_changed"},
		{"malformed_refusal", [][]byte{refused, refused, {0x01, 0x69, 0x85}, present}, ""}, // same SW, not status-only
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
				if !bytes.Equal(cmd, []byte{0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 9}) {
					return resp
				}
				if !bytes.Equal(resp, []byte{0x6a, 0x82}) {
					t.Fatalf("expected verified PIN on absent Printed Information, got %x", resp)
				}
				reply := tc.replies[min(reads, len(tc.replies)-1)]
				reads++
				return reply
			}}
			const id = "P.provisioning"
			p := runPolicyTest(t, b, id).Probes[id]
			contradiction := "not_established"
			if tc.transition == "" {
				o := p.Observations[len(p.Observations)-1]
				if p.Status != "error" || o.Step != "pin_puk_changed.protected_read.1" || o.ResponseHex != "016985" || p.Facts["pin_puk_changed.protected_read_sw"] != "6985" || p.Facts["protected_read_transition"] != nil {
					t.Fatalf("malformed refusal: %s, %+v, %v", p.Status, o, p.Facts)
				}
				p.Status = "ok"
				contradiction = "conditions_not_met_until_all_changed"
			} else {
				if err := validateProfilePolicy(id, p); err != nil {
					t.Fatal(err, p.Detail)
				}
				if p.Facts["protected_read_transition"] != tc.transition || p.Facts["generation_transition"] != "accepted_at_all_stages" {
					t.Fatal(p.Facts)
				}
			}
			bad := p
			bad.Facts = maps.Clone(p.Facts)
			bad.Facts["protected_read_transition"] = contradiction
			if validateProfilePolicy(id, bad) == nil {
				t.Fatal("accepted a conclusion contradicted by transcript")
			}
		})
	}
}

func TestProfilePolicySetupRefusal(t *testing.T) {
	b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
		if len(cmd) > 5 && cmd[1] == pivtest.InsAuthenticate && cmd[3] == pivtest.KeyManagement {
			return []byte{0x69, 0x85}
		}
		return resp
	}}
	for id, p := range runPolicyTest(t, b, "P.provisioning", "P.explicit_never").Probes {
		if p.Status != "error" || validateProfilePolicy(id, p) == nil || p.Facts["generation_transition"] != nil || p.Facts["factory.generate_sw"] != nil || p.Facts["explicit_never.generate_sw"] != nil {
			t.Fatalf("%s: %+v", id, p)
		}
	}
}

func TestProfilePolicyProvisionedGenerationControlRequired(t *testing.T) {
	for _, all := range []bool{true, false} {
		t.Run(fmt.Sprint("refuseAll=", all), func(t *testing.T) {
			generated := 0
			b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
				if cmd[1] == pivtest.InsGenerate {
					generated++
					if all || generated == 4 {
						return []byte{0x69, 0x85}
					}
				}
				return resp
			}}
			id := "P.provisioning"
			p := runPolicyTest(t, b, id).Probes[id]
			if p.Status != "error" || generated != 4 || p.Facts["protected_read_transition"] != "not_established" {
				t.Fatal(p.Status, p.Detail, p.Facts)
			}
			for _, stage := range policyStages {
				want := "9000"
				if all || stage == "all_changed" {
					want = "6985"
				}
				if p.Facts[stage+".generate_sw"] != want || p.Facts[stage+".protected_read_sw"] != "6a82" {
					t.Fatal(p.Facts)
				}
			}
			p.Status = "ok" // a label cannot replace the missing positive control
			if validateProfilePolicy(id, p) == nil {
				t.Fatal("validated without final generation control")
			}
		})
	}
}

func TestProfilePolicyExplicitNeverRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response []byte
		status   string
	}{
		{"conditions", []byte{0x69, 0x85}, "ok"},
		{"card_fault", []byte{0x6f, 0}, "error"},
		{"lost_authorization", []byte{0x69, 0x82}, "error"},
		{"unexpected_data", []byte{0, 0x6a, 0x80}, "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := policyTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, policyTestSerial)), func(cmd, resp []byte) []byte {
				if cmd[1] == pivtest.InsGenerate && cmd[12] == pivtest.PINPolicyNever {
					return tc.response
				}
				return resp
			}}
			id := "P.explicit_never"
			p := runPolicyTest(t, b, id).Probes[id]
			wantSW := fmt.Sprintf("%x", tc.response[len(tc.response)-2:])
			if p.Status != tc.status || p.Facts["explicit_never.generate_sw"] != wantSW || p.Facts["explicit_never.policy_source"] != nil {
				t.Fatal(p.Status, p.Detail, p.Facts)
			}
			p.Status = "ok"
			err := validateProfilePolicy(id, p)
			if (err == nil) != (tc.status == "ok") {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}

func TestProfilePolicyGuard(t *testing.T) {
	w, c := deviceTestHandle(t)
	cmd := []byte{0, 0x47, 0, 0x9a, 11, 0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 1, 0xab, 1, 1}
	if _, err := c.Transmit(cmd); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		index int
		value byte
	}{{3, 0x9e}, {3, 0x82}, {9, 0x14}, {15, 2}, {2, 1}} {
		bad := bytes.Clone(cmd)
		bad[change.index] = change.value
		mustGuardRefuse(t, w, c, bad)
	}
}

func TestProfilePolicyPrivateValues(t *testing.T) {
	for name, value := range map[string]any{
		"factory.generate_sw": "reader-serial", "control.policy_source": []any{"metadata"},
		"explicit_never.effective_policy": "ffff", "factory.protected_read.data": "secret",
		"all_changed.generate_sw.suffix": "6985", "protected_read_transition": "someone's reader",
	} {
		if got := profilePolicyPublicFact(name, value); got != nil && got != "" {
			t.Errorf("unexpected public fact %s", name)
		}
	}
	for _, step := range []string{"rotation.mutual.12345678", "serial.control.generate.1", "factory.protected_read.1.secret"} {
		if profilePolicyPublicStep(step) {
			t.Errorf("unexpected public step %s", step)
		}
	}
}
