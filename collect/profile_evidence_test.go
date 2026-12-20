package collect

import (
	"fmt"
	"testing"
)

func TestSupplementIsSelectableAndFailsClosed(t *testing.T) {
	selected, err := (Options{Only: []string{"P"}}).Selected()
	if err != nil {
		t.Fatal(err)
	}
	profile := ProfileProbes()
	if len(selected) != len(profile) {
		t.Fatalf("group P selected %d of %d profile probes", len(selected), len(profile))
	}
	unattended, err := (Options{}).Selected()
	if err != nil || unattended[len(unattended)-1].ID != "P.protected_object" || !unattended[len(unattended)-1].Mutates {
		t.Fatalf("populated-object fixture must run by default with factory cleanup: %v", err)
	}
	for i, p := range selected {
		if p.ID != profile[i].ID || p.Group != "P" || p.Interactive || p.Slow {
			t.Errorf("unexpected profile probe: %s", p.ID)
		}
		for _, status := range []string{"ok", "unsupported", "skipped"} {
			result := ProbeResult{Status: status, Observations: []Observation{{Step: "unrelated", CommandHex: "00fd0000", SW: "9000", ResponseHex: "9000"}}}
			if err := CheckProfileEvidence(p.ID, result); err == nil {
				t.Errorf("%s accepted unrelated APDU as %s evidence", p.ID, status)
			}
		}
	}
}

// profileSW returns the status word of the single exchange labelled step,
// which must carry exactly commandHex and a consistent private transcript.
func profileSW(r ProbeResult, step, commandHex string) (string, error) {
	var match *Observation
	for i, o := range r.Observations {
		if o.Step != step {
			continue
		}
		if match != nil || o.CommandHex != commandHex {
			return "", fmt.Errorf("unexpected or duplicate command at %s", step)
		}
		match = &r.Observations[i]
	}
	if match == nil {
		return "", fmt.Errorf("missing %s", step)
	}
	return match.SW, match.CheckTranscript()
}
