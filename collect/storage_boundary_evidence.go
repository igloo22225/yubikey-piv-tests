package collect

import (
	"errors"
	"fmt"
	"maps"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// CheckStorageBoundaryEvidence replays G.single_object_boundary from its private
// exchanges. A refused final PUT counts only after the previous value is read
// back intact; a search without a refusal must read back the test ceiling.
func CheckStorageBoundaryEvidence(p ProbeResult) error {
	if p.Status != "ok" {
		return errors.New("storage boundary probe did not complete")
	}
	r := fragileRecord{remaining: p.Observations}
	if !r.frames(func(s *Session) bool { return storageRequireEmpty(s, storageScratch) }) {
		return errors.New("missing initial absent scratch object read")
	}
	if err := storageBoundaryAuth(&r); err != nil {
		return fmt.Errorf("storage boundary management authentication: %w", err)
	}
	var measured map[string]any
	if !r.frames(func(s *Session) bool {
		s.Fact("test_ceiling_bytes", storageLimit)
		_, ok := storageFitScratch(s, storageLimit)
		measured = s.result.Facts
		return ok
	}) {
		return errors.New("incomplete or inconsistent storage boundary writes and readbacks")
	}
	if len(r.remaining) != 0 {
		return errors.New("unexpected exchange after storage boundary search")
	}
	if !maps.EqualFunc(measured, p.Facts, func(want, got any) bool {
		if n, ok := want.(int); ok {
			v, valid := fragileInteger(got) // Go integer or LoadReport's json.Number
			return valid && v == int64(n)
		}
		return want == got // smallest_rejected_sw
	}) {
		return errors.New("storage boundary facts disagree with transcript")
	}
	return nil
}

func storageBoundaryAuth(r *fragileRecord) error {
	// Storage numbers physical exchanges with an underscore. Adapt only the
	// contiguous, correctly numbered group to the policy verifier's dot labels.
	var auth policyRecord
	for i, o := range r.remaining[:min(len(r.remaining), 12)] { // storageAuthConn limit
		if o.Step != fmt.Sprintf("management_auth_%d", i+1) {
			break
		}
		if !recordedFrameValid(o) {
			return errors.New("invalid authentication frame")
		}
		o.Step = fmt.Sprintf("management_auth.%d", i+1)
		auth.remaining = append(auth.remaining, o)
	}
	n := len(auth.remaining)
	if err := auth.auth("management_auth", pivtest.DefaultMgmtKey); err != nil {
		return err
	}
	if len(auth.remaining) != 0 {
		return errors.New("unexpected trailing authentication exchange")
	}
	r.remaining = r.remaining[n:]
	return nil
}
