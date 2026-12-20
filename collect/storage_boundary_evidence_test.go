package collect

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
)

func TestStorageBoundaryRequiresActualSearch(t *testing.T) {
	const serial = 100
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial))
	readers, err := b.Readers()
	if err != nil {
		t.Fatal(err)
	}
	r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: "4.3.7"})
	const id = "G.single_object_boundary"
	if err := Run(t.Context(), b, r, Options{Only: []string{id}, ConfirmReset: serial, Transcript: true}); err != nil {
		t.Fatal(err)
	}
	good := r.Probes[id]
	if err := CheckStorageBoundaryEvidence(good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*ProbeResult)
	}{
		{"only initial absent read", func(p *ProbeResult) { p.Observations = p.Observations[:1]; p.Facts = nil }},
		{"missing facts", func(p *ProbeResult) { p.Facts = nil }},
		{"wrong endpoint", func(p *ProbeResult) { p.Facts["largest_verified_bytes"] = 3064 }},
		{"wrong refusal", func(p *ProbeResult) { p.Facts["smallest_rejected_sw"] = "6a84" }},
		{"missing final read", func(p *ProbeResult) { p.Observations = p.Observations[:len(p.Observations)-1] }},
		{"wrong marker", func(p *ProbeResult) {
			for i, o := range p.Observations {
				if o.Step == "control_get_part_1" {
					p.Observations[i].ResponseHex = "5301009000"
					return
				}
			}
			t.Fatal("missing control")
		}},
		{"missing authentication", func(p *ProbeResult) {
			p.Observations = slices.DeleteFunc(p.Observations, func(o Observation) bool { return strings.HasPrefix(o.Step, "management_auth_") })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := good
			p.Observations = slices.Clone(good.Observations)
			p.Facts = maps.Clone(good.Facts)
			tc.change(&p)
			if CheckStorageBoundaryEvidence(p) == nil {
				t.Fatal("accepted incomplete or inconsistent storage measurement")
			}
		})
	}
}
