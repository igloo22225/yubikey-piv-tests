package collect

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	fragilePrefix   = "G.fragile_"
	fragileBaseline = fragilePrefix + "baseline"
	fragileCeiling  = 3000
)

type fragileTrial struct {
	op   string
	size int
}

func (t fragileTrial) id() string { return fragilePrefix + t.op + "." + strconv.Itoa(t.size) }

// ValidateFragileOperation checks a campaign selection without opening a card.
// The empty selection retains the original overwrite-then-delete campaign.
func ValidateFragileOperation(operation string) error {
	switch operation {
	case "", "overwrite", "delete":
		return nil
	default:
		return fmt.Errorf("unknown fragile operation %q (want overwrite or delete)", operation)
	}
}

// FragileTrialID recognizes only the two reviewed operations with canonical
// decimal value lengths in the measured range. It does not authorize a trial:
// the scheduler, not a report or a caller, chooses the next experiment.
func FragileTrialID(id string) (op string, size int, ok bool) {
	rest, found := strings.CutPrefix(id, fragilePrefix)
	op, width, dot := strings.Cut(rest, ".")
	if !found || !dot || (op != "overwrite" && op != "delete") || len(width) == 0 || len(width) > 4 {
		return "", 0, false
	}
	n, err := strconv.Atoi(width)
	if err != nil || n < 1 || n > fragileCeiling || width != strconv.Itoa(n) {
		return "", 0, false
	}
	return op, n, true
}

// IsFragileCheckpoint identifies isolated runs even before the initial reset
// completes. Treat malformed IDs in this namespace as isolated too: an ordinary
// run must never wipe potential recovery evidence on their account.
func IsFragileCheckpoint(r *Report) bool {
	if r == nil {
		return false
	}
	if strings.HasPrefix(r.ActiveProbe, fragilePrefix) {
		return true
	}
	for id := range r.Probes {
		if strings.HasPrefix(id, fragilePrefix) {
			return true
		}
	}
	return false
}

// Replay the selected searches from verified trial outcomes. Every result must lie on
// the observed path; a gap followed by a preselected "next" width is invalid.
// Endpoints are trials on separate factory layouts, including when adjacent.
func nextFragileTrial(outcomes map[fragileTrial]string, operation string) (fragileTrial, []string, error) {
	used := 0
	var lines []string
	var next fragileTrial
	modelWidths := make(map[string]int)
	anyResponseLost := false
	for _, op := range []string{"overwrite", "delete"} {
		if operation != "" && op != operation {
			continue
		}
		low, high, size := 0, fragileCeiling, fragileCeiling
		firstLost, firstDisruption := 0, 0
		for {
			t := fragileTrial{op, size}
			outcome, ok := outcomes[t]
			if !ok {
				next = t
				break
			}
			used++
			switch outcome {
			case "clean":
				low = size
			case "crash":
				high, firstDisruption = size, size
			case fragileResponseLost:
				high, firstLost = size, size
				anyResponseLost = true
			default:
				return fragileTrial{}, nil, fmt.Errorf("%s: inconclusive trial outcome", t.id())
			}
			if low == fragileCeiling || high == 1 || low > 0 && high-low == 1 {
				break
			}
			if low == 0 {
				size = 1 // a positive control, never an assumed zero-byte success
			} else {
				size = low + (high-low)/2
			}
		}
		if firstLost != 0 {
			clean := "no clean B observed"
			if low > 0 {
				clean = fmt.Sprintf("largest observed clean B=%d bytes", low)
			}
			line := fmt.Sprintf("%s: %s; smallest observed non-clean B=%d bytes; smallest observed response_lost B=%d bytes (response loss alone does not establish a device outage)", op, clean, high, firstLost)
			if firstDisruption != 0 {
				line += fmt.Sprintf("; smallest observed transport disruption with recovery B=%d bytes", firstDisruption)
			}
			lines = append(lines, line)
		} else if next.op == "" {
			switch {
			case low == fragileCeiling:
				lines = append(lines, fmt.Sprintf("%s: B=%d bytes clean on this layout; no failing width measured", op, low))
				modelWidths[op] = 0 // model's disabled setting, not a measured threshold
			case high == 1:
				lines = append(lines, fmt.Sprintf("%s: B=1 byte failed (lowest tested); largest safe width outside measured range", op))
			default:
				lines = append(lines, fmt.Sprintf("%s: largest safe B=%d bytes, first failing B=%d bytes under the threshold model for this layout", op, low, high))
				modelWidths[op] = low
			}
		}
		if next.op != "" {
			break
		}
	}
	if used != len(outcomes) {
		return fragileTrial{}, nil, errors.New("fragile evidence contains trials outside the measured search path or is missing an intermediate trial")
	}
	if anyResponseLost {
		lines = append(lines, "No numeric fragileObject value inferred: response loss does not establish a device outage.")
	} else if len(modelWidths) == 2 && modelWidths["overwrite"] == modelWidths["delete"] {
		width := modelWidths["overwrite"]
		if width == 0 {
			lines = append(lines, "fragileObject=0 for tested layout (both operations clean at B=3000 bytes)")
		} else {
			lines = append(lines, fmt.Sprintf("fragileObject=%d for tested layout; first failing B=%d bytes for both operations", width, width+1))
		}
	} else if next.op == "" && operation == "" {
		lines = append(lines, "No single fragileObject value established: see the two operation-specific results.")
	}
	return next, lines, nil
}

func fragileProbeRuns(r *Report, p ProbeResult) []string {
	if len(p.RunIDs) == 0 {
		return []string{r.RunID}
	}
	return p.RunIDs
}

// Read only completed trials, each with a confirmed post-trial factory reset,
// for resume, seeds and signoff alike. The skipped active result may still
// need its recovery readback and scheduled cleanup; RunFragile verifies that
// its ID is the scheduler's exact next ID.
func fragileOutcomes(r *Report, isolated bool, skipID, operation string) (map[fragileTrial]string, error) {
	outcomes := make(map[fragileTrial]string)
	for id, p := range r.Probes {
		op, size, ok := FragileTrialID(id)
		if !ok {
			if isolated || strings.HasPrefix(id, fragilePrefix) {
				return nil, fmt.Errorf("unexpected probe %q in fragile evidence", id)
			}
			continue // other same-device measurements in a merged report
		}
		if operation != "" && op != operation {
			if isolated {
				return nil, fmt.Errorf("unexpected %s trial in %s campaign", op, operation)
			}
			continue // single-operation check of a merged report
		}
		for _, runID := range fragileProbeRuns(r, p) {
			if selected := r.Runs[runID].FragileOperation; selected != "" && selected != op {
				return nil, fmt.Errorf("%s attributed to a run for operation %q", id, selected)
			}
		}
		if id == skipID {
			continue
		}
		t := fragileTrial{op, size}
		outcome, err := checkFragileTrial(r, t, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		if reset := p.Facts["post_trial_reset"]; reset != "succeeded" && reset != "succeeded_on_resume" {
			return nil, fmt.Errorf("%s: post-trial factory reset unconfirmed", id)
		}
		outcomes[t] = outcome
	}
	return outcomes, nil
}

// CheckFragileEvidence replays the fixed search from private trial evidence,
// independently for each operation. A fake report can rehearse this check;
// callers certifying physical evidence must also require hardware provenance.
func CheckFragileEvidence(r *Report) ([]string, error) {
	return CheckFragileOperation(r, "")
}

// CheckFragileOperation checks a single search using the same transcript,
// identity and cleanup requirements as CheckFragileEvidence. An empty
// operation checks both. A single operation cannot establish fragileObject.
func CheckFragileOperation(r *Report, operation string) ([]string, error) {
	if err := ValidateFragileOperation(operation); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.Redacted || r.Device.Serial == 0 || r.Device.Reader == "" || r.Device.Firmware == "" {
		return nil, errors.New("private, identified device report required")
	}
	if r.ActiveProbe != "" || r.Cleanup != "factory_reset" || r.CleanupError != nil {
		return nil, errors.New("fragile trial cleanup is unconfirmed")
	}
	outcomes, err := fragileOutcomes(r, false, "", operation)
	if err != nil {
		return nil, err
	}
	if err := checkMergedFragileSeeds(r, operation, outcomes); err != nil {
		return nil, err
	}
	next, lines, err := nextFragileTrial(outcomes, operation)
	if r.Source == "hardware" {
		for _, outcome := range outcomes {
			if outcome == "crash" {
				note := "Trials classified as recovered disruptions show a transport interruption at the trigger and a verified recovered layout. This does not establish firmware causation"
				if operation != "overwrite" {
					note += "; for delete, A may have been deleted before its response was lost"
				}
				lines = append(lines, note+".")
				break
			}
		}
	}
	if err == nil && next.op != "" {
		err = fmt.Errorf("missing trial %s", next.id())
	}
	return lines, err
}
