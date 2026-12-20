package collect

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// ValidateFragileSeed verifies a nonempty, factory-clean proper prefix of the
// selected search, including the original evidence for every seeded stage.
func ValidateFragileSeed(seed *Report, operation string) error {
	_, _, err := validateFragilePrefix(seed, operation)
	return err
}

// CheckFragileOperationWithSeed checks a stage and its original external seed
// without changing either. An unseeded campaign uses the ordinary arm check.
func CheckFragileOperationWithSeed(r *Report, operation string, seed *Report) ([]string, error) {
	if seed == nil {
		return CheckFragileOperation(r, operation)
	}
	_, digest, err := validateFragilePrefix(seed, operation)
	if err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	stage := r.Runs[r.RunID]
	if len(r.Runs) != 1 || stage.FragileOperation != operation || stage.FragileSeedSHA256 != digest {
		return nil, errors.New("expected the single-run stage checkpoint for this fragile seed")
	}
	merged, err := MergeReports(r, seed)
	if err != nil {
		return nil, err
	}
	return CheckFragileOperation(merged, operation)
}

func validateFragilePrefix(seed *Report, operation string) (map[fragileTrial]string, string, error) {
	if operation == "" || ValidateFragileOperation(operation) != nil {
		return nil, "", errors.New("fragile seed requires an explicit overwrite or delete operation")
	}
	if err := seed.validate(); err != nil {
		return nil, "", err
	}
	if seed.Redacted || seed.ActiveProbe != "" || seed.Cleanup != "factory_reset" || seed.CleanupError != nil || len(seed.Probes) == 0 {
		return nil, "", errors.New("fragile seed must be a nonempty, private, factory-clean checkpoint")
	}
	if seed.Device.Serial == 0 || seed.Device.Firmware == "" || seed.Device.Reader == "" || seed.Runs[seed.RunID].Reader != seed.Device.Reader {
		return nil, "", errors.New("fragile seed device or reader provenance mismatch")
	}
	outcomes, err := fragileOutcomes(seed, true, "", operation)
	if err != nil {
		return nil, "", err
	}
	prefix, next, err := replayFragilePrefix(seed, operation, outcomes)
	if err != nil {
		return nil, "", err
	}
	if len(prefix.Runs) != len(seed.Runs) {
		return nil, "", errors.New("fragile seed contains a run without a contributing trial")
	}
	if next.op == "" {
		return nil, "", errors.New("fragile seed search is already complete; no continuation required")
	}
	digest, err := fragileSeedDigest(prefix)
	return outcomes, digest, err
}

// Rebuild the arm in scheduler order. At the first trial owned by each new
// run, prefix is exactly the checkpoint that run had to supply as -seed. Its
// base is always the ceiling trial's owner, independent of the enclosing merge
// order. With one trial this is the original single-trial seed digest format.
func replayFragilePrefix(r *Report, op string, outcomes map[fragileTrial]string) (*Report, fragileTrial, error) {
	prefix := &Report{SchemaVersion: r.SchemaVersion, Source: r.Source, Device: r.Device, Cleanup: "factory_reset",
		Runs: make(map[string]RunInfo), Probes: make(map[string]ProbeResult)}
	seen := make(map[fragileTrial]string)
	last := ""
	for {
		next, _, err := nextFragileTrial(seen, op)
		if err != nil {
			return nil, fragileTrial{}, err
		}
		outcome, found := outcomes[next]
		if !found {
			for t := range outcomes {
				if t.op == op && seen[t] == "" {
					return nil, fragileTrial{}, fmt.Errorf("%s lies outside the contiguous fragile seed prefix", t.id())
				}
			}
			return prefix, next, nil
		}
		// fragileOutcomes already required each trial's post-trial reset.
		p := r.Probes[next.id()]
		ids := fragileProbeRuns(r, p)
		if len(ids) != 1 {
			return nil, fragileTrial{}, fmt.Errorf("%s requires a unique origin run", next.id())
		}
		id := ids[0]
		run := r.Runs[id]
		if id != last {
			if run.Reader == "" || r.Source == "hardware" && (run.ATRHex == "" || run.Protocol == "" || run.StackVersion == "") {
				return nil, fragileTrial{}, errors.New("missing fragile seed reader or transport evidence")
			}
			if last == "" {
				if run.FragileSeedSHA256 != "" {
					return nil, fragileTrial{}, errors.New("seeded stage claims its own ceiling trial")
				}
				prefix.RunID, prefix.Device.Reader = id, run.Reader
			} else {
				if _, repeated := prefix.Runs[id]; repeated || !sameFragileSeedTransport(r.Source, prefix.Runs[prefix.RunID], run) {
					return nil, fragileTrial{}, errors.New("interleaved fragile seed runs or inconsistent transport")
				}
				digest, err := fragileSeedDigest(prefix)
				if err != nil {
					return nil, fragileTrial{}, err
				}
				if run.FragileOperation != op || run.FragileSeedSHA256 != digest {
					return nil, fragileTrial{}, fmt.Errorf("%s stage does not match its original seed prefix", next.id())
				}
			}
			prefix.Runs[id], last = run, id
		}
		p.RunIDs = nil
		if id != prefix.RunID {
			p.RunIDs = []string{id}
		}
		prefix.Probes[next.id()], seen[next] = p, outcome
	}
}

func fragileSeedDigest(seed *Report) (string, error) {
	b, err := reportJSON(seed)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

func sameFragileSeedTransport(source string, seed, stage RunInfo) bool {
	readerOK := seed.Reader == stage.Reader
	if source == "hardware" {
		readerOK = sameFragileReader(seed.Reader, stage.Reader)
	}
	return readerOK && seed.Backend == stage.Backend && seed.OS == stage.OS && seed.Arch == stage.Arch &&
		seed.ATRHex == stage.ATRHex && seed.Protocol == stage.Protocol && seed.StackVersion == stage.StackVersion
}

// Only the scheduler's in-memory outcomes include the seed. Never copy its
// raw trial, reset facts, or provenance into the resumable stage checkpoint.
func fragileCampaignOutcomes(r *Report, o Options, skipID string) (map[fragileTrial]string, error) {
	outcomes, err := fragileOutcomes(r, true, skipID, o.FragileOperation)
	if err != nil {
		return nil, err
	}
	run := r.Runs[r.RunID]
	seed := o.FragileSeed
	if seed == nil {
		if run.FragileSeedSHA256 != "" {
			return nil, errors.New("seeded fragile checkpoint: supply the original -seed file")
		}
		return outcomes, nil
	}
	if err := seed.checkIdentity(r.Source, r.Device); err != nil {
		return nil, fmt.Errorf("fragile seed identity: %w", err)
	}
	prior, digest, err := validateFragilePrefix(seed, o.FragileOperation)
	if err != nil {
		return nil, err
	}
	if _, reused := seed.Runs[r.RunID]; reused || !sameFragileSeedTransport(r.Source, seed.Runs[seed.RunID], run) {
		return nil, errors.New("fragile seed requires a distinct run on the same reader and transport")
	}
	for t, outcome := range prior {
		if _, exists := r.Probes[t.id()]; exists || skipID == t.id() {
			return nil, fmt.Errorf("stage checkpoint overlaps its fragile seed at %s", t.id())
		}
		outcomes[t] = outcome
	}
	if r.ActiveProbe == "" && r.Cleanup == "" && len(r.Probes) == 0 {
		run.FragileSeedSHA256 = digest // persisted with the first baseline, before reset
		r.Runs[r.RunID] = run
	} else if run.FragileSeedSHA256 != digest {
		return nil, errors.New("fragile seed differs from the stage checkpoint's original seed")
	}
	return outcomes, nil
}

func checkMergedFragileSeeds(r *Report, operation string, outcomes map[fragileTrial]string) error {
	prefixes := make(map[string]*Report)
	for stageID, stage := range r.Runs {
		if stage.FragileSeedSHA256 == "" {
			continue
		}
		op := stage.FragileOperation
		if op == "" || ValidateFragileOperation(op) != nil {
			return errors.New("seeded run missing its operation")
		}
		if operation != "" && op != operation {
			continue
		}
		prefix := prefixes[op]
		if prefix == nil {
			var err error
			prefix, _, err = replayFragilePrefix(r, op, outcomes)
			if err != nil {
				return err
			}
			prefixes[op] = prefix
		}
		if _, found := prefix.Runs[stageID]; !found {
			return fmt.Errorf("missing contributions for seeded %s stage", op)
		}
	}
	return nil
}
