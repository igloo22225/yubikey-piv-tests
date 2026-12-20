package collect

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

type profileCredential struct {
	name                            string
	ref                             byte
	factory, marker, six, alternate string
}

var profileCredentialRefs = [...]profileCredential{
	{"pin", pivtest.KeyPIN, pivtest.DefaultPIN, lifePIN, "246813", lifePUK},
	{"puk", pivtest.KeyPUK, pivtest.DefaultPUK, lifePUK, "582741", lifePIN},
}

// Both fields are always eight wire bytes; only trailing FFs are padding.
func (c profileCredential) change(old, next string) []byte {
	body := bytes.Repeat([]byte{0xff}, 16)
	copy(body[:8], old)
	copy(body[8:], next)
	return idShortCommand(0, pivtest.InsChangeReference, 0, c.ref, body)
}

func profileCredentialProbes() []Probe {
	var probes []Probe
	for _, id := range []string{"P.credential_rules", "P.reset_neither", "P.reset_pin", "P.reset_puk", "P.reset_both"} {
		probes = append(probes, Probe{ID: id, Group: "P", Mutates: true, Run: func(s *Session) {
			f := credentialFixture{fact: s.Fact, exchange: func(step string, cmd []byte) (uint16, error) {
				data, sw, err := s.Exchange(step, cmd)
				if err == nil && len(data) != 0 {
					err = fmt.Errorf("%s: expected status only", step)
				}
				return sw, err
			}}
			if err := f.run(id); err != nil {
				s.Fail(err.Error())
			}
		}})
	}
	return probes
}

// Replay the same conditional protocol over the ordered private transcript.
// Recomputing from card responses also binds every fact to its control(s).
func validateProfileCredentials(id string, r ProbeResult) error {
	if r.Status != "ok" {
		return fmt.Errorf("%s: incomplete (%s)", id, r.Status)
	}
	n := 0
	facts := make(map[string]any)
	f := credentialFixture{fact: func(k string, v any) { facts[k] = v }, exchange: func(step string, cmd []byte) (uint16, error) {
		if n >= len(r.Observations) || r.Observations[n].Step != step {
			return 0, fmt.Errorf("expected %s at exchange %d", step, n+1)
		}
		o := r.Observations[n]
		n++
		if err := o.CheckTranscript(); err != nil {
			return 0, err
		}
		if o.CommandHex != hex.EncodeToString(cmd) || o.ResponseBytes != 0 {
			return 0, fmt.Errorf("%s: incorrect command or unexpected response data", step)
		}
		sw, err := strconv.ParseUint(o.SW, 16, 16)
		return uint16(sw), err
	}}
	if err := f.run(id); err != nil {
		return err
	}
	if n != len(r.Observations) {
		return fmt.Errorf("%s: unexpected trailing exchange", id)
	}
	if len(r.Facts) != len(facts) {
		return fmt.Errorf("%s: unexpected fact set", id)
	}
	for k, want := range facts {
		if r.Facts[k] != want {
			return fmt.Errorf("%s: fact %s does not match transcript", id, k)
		}
	}
	return nil
}

type credentialFixture struct {
	exchange func(string, []byte) (uint16, error)
	fact     func(string, any)
}

func (f credentialFixture) requireOK(step string, cmd []byte) error {
	sw, err := f.exchange(step, cmd)
	if err == nil && sw != pivtest.SWOK {
		return fmt.Errorf("%s: expected success, got %04x", step, sw)
	}
	return err
}

func (f credentialFixture) run(id string) error {
	switch id {
	case "P.credential_rules":
		for _, ref := range profileCredentialRefs {
			if err := f.rules(ref); err != nil {
				return err
			}
		}
		return nil
	case "P.reset_neither", "P.reset_pin", "P.reset_puk", "P.reset_both":
		return f.reset(id)
	default:
		return fmt.Errorf("unknown credential fixture %q", id)
	}
}

// Credential retry warnings and ordinary command refusals carry a negative
// result for this exact fixture. An unfinished exchange or internal error
// cannot establish that result, even if the credential remains unchanged.
func credentialOutcome(step string, sw uint16) (bool, error) {
	switch {
	case sw == pivtest.SWOK:
		return true, nil
	case sw == 0x6700, sw>>8 == 0x69, sw>>8 == 0x6a, sw == 0x6b00, sw == 0x6d00, sw&0xfff0 == 0x63c0, sw&0xfff0 == 0x6300:
		return false, nil
	default:
		return false, fmt.Errorf("%s: inconclusive status %04x", step, sw)
	}
}

func (f credentialFixture) rules(c profileCredential) error {
	prefix := "cred." + c.name + "."
	if err := f.requireOK(prefix+"setup", c.change(c.factory, c.marker)); err != nil {
		return err
	}
	for _, test := range []struct{ label, value string }{
		{"ordinary_eight", lifeUnblockedPIN}, {"ordinary_six", c.six},
		{"repeated_eight", "11111111"}, {"default_puk_eight", pivtest.DefaultPUK}, {"default_pin_six", pivtest.DefaultPIN},
	} {
		step := prefix + test.label
		sw, err := f.exchange(step, c.change(c.marker, test.value))
		if err != nil {
			return err
		}
		accepted, err := credentialOutcome(step, sw)
		if err != nil {
			return err
		}
		// Prove possession of the value that should now be installed. A
		// successful CHANGE must use distinct old/new values, including on
		// the refusal branch. Every trial starts from the same marker.
		if accepted {
			err = f.requireOK(step+".prove", c.change(test.value, c.marker))
		} else {
			err = f.requireOK(step+".prove", c.change(c.marker, c.alternate))
			if err == nil {
				err = f.requireOK(step+".restore", c.change(c.alternate, c.marker))
			}
		}
		if err != nil {
			return err
		}
		f.fact(step+".accepted", accepted)
		if test.label == "ordinary_eight" && !accepted {
			return fmt.Errorf("%s: missing accepted eight-character control", step)
		}
	}
	return nil
}

// The fixtures start at the runner's factory baseline. Sixteen tries can
// traverse the four-bit remaining-retry range; do not keep sending wrong
// values through an anomalous, stalled, or saturated countdown.
const profileBlockLimit = 16

func credentialRetries(sw uint16) (int, bool) {
	// 6300 alone can mean a generic refusal. Only block's observed
	// 6301 -> 6300 transition establishes exhaustion for this encoding.
	return int(sw & 15), sw&0xfff0 == 0x63c0 || sw&0xfff0 == 0x6300 && sw != 0x6300
}

func (f credentialFixture) block(c profileCredential) error {
	// The same fixed old value is known to differ from the installed marker.
	cmd := c.change("01020304", c.alternate)
	if c.ref == pivtest.KeyPIN {
		cmd = idShortCommand(0, pivtest.InsVerify, 0, c.ref, []byte("01020304"))
	}
	var previous uint16
	for attempt := 1; attempt <= profileBlockLimit; attempt++ {
		step := fmt.Sprintf("reset.%s.block.%d", c.name, attempt)
		sw, err := f.exchange(step, cmd)
		if err != nil {
			return err
		}
		if sw == pivtest.SWAuthMethodBlocked || sw == 0x63c0 || sw == 0x6300 && previous == 0x6301 {
			return nil
		}
		left, ok := credentialRetries(sw)
		if !ok || previous != 0 && left >= int(previous&15) {
			return fmt.Errorf("%s: no retry countdown (%04x)", step, sw)
		}
		previous = sw
	}
	return fmt.Errorf("reset.%s: retry limit reached", c.name)
}

func (f credentialFixture) reset(id string) error {
	blocked := [2]bool{id == "P.reset_pin" || id == "P.reset_both", id == "P.reset_puk" || id == "P.reset_both"}
	for i, c := range profileCredentialRefs {
		prefix := "reset." + c.name
		if err := f.requireOK(prefix+".setup", c.change(c.factory, c.alternate)); err != nil {
			return err
		}
		if err := f.requireOK(prefix+".ready", c.change(c.alternate, c.marker)); err != nil {
			return err
		}
		if blocked[i] {
			if err := f.block(c); err != nil {
				return err
			}
		}
	}
	f.fact("reset.puk.blocked_before", blocked[1])
	// VERIFY without data samples the PIN after all PUK setup, without
	// consuming a try. There is no corresponding PUK status command.
	pinBlocked, err := f.pinBlocked("reset.pin.before_status")
	if err != nil {
		return err
	}
	f.fact("reset.pin.blocked_before", pinBlocked)
	if pinBlocked != blocked[0] {
		return fmt.Errorf("reset.pin.before_status: intended precondition not established")
	}
	sw, err := f.exchange("reset.measured", idShortCommand(0, pivtest.InsReset, 0, 0, nil))
	if err != nil {
		return err
	}
	accepted, err := credentialOutcome("reset.measured", sw)
	if err != nil {
		return err
	}
	f.fact("reset.accepted", accepted)
	var mismatch bool
	for i, c := range profileCredentialRefs {
		state, err := f.afterReset(c, accepted)
		if err != nil {
			return err
		}
		f.fact("reset."+c.name+".after", state)
		want := "retained"
		if accepted {
			want = "factory"
		} else if blocked[i] {
			want = "blocked_response"
		}
		mismatch = mismatch || state != want
	}
	if mismatch {
		return fmt.Errorf("reset response and resulting credential states disagree")
	}
	return nil
}

func (f credentialFixture) pinBlocked(step string) (bool, error) {
	sw, err := f.exchange(step, idShortCommand(0, pivtest.InsVerify, 0, pivtest.KeyPIN, nil))
	if err != nil {
		return false, err
	}
	if sw == pivtest.SWAuthMethodBlocked || sw == 0x63c0 {
		return true, nil
	}
	if n, ok := credentialRetries(sw); (ok && n > 0) || sw == pivtest.SWOK {
		return false, nil
	}
	return false, fmt.Errorf("%s: ambiguous PIN status %04x", step, sw)
}

// There is no PUK VERIFY. Authenticate each supplied old value by changing
// it to a distinct known-good marker. This proof mutates only that reference,
// after the measured RESET, and is separate from the runner's final cleanup.
func (f credentialFixture) afterReset(c profileCredential, accepted bool) (string, error) {
	if c.ref == pivtest.KeyPIN {
		blocked, err := f.pinBlocked("reset.pin.after_status")
		if err != nil {
			return "", err
		}
		if blocked {
			return "blocked_response", nil
		}
	}
	values := [2]string{c.marker, c.factory}
	if accepted {
		values[0], values[1] = values[1], values[0]
	}
	for _, value := range values {
		state := "retained"
		if value == c.factory {
			state = "factory"
		}
		step := "reset." + c.name + ".check_" + state
		sw, err := f.exchange(step, c.change(value, c.alternate))
		if err != nil {
			return "", err
		}
		switch sw {
		case pivtest.SWOK:
			return state, nil
		case pivtest.SWAuthMethodBlocked, 0x63c0:
			return "blocked_response", nil
		}
		// Only a measured wrong value with retries still available warrants
		// trying the other known value. Never guess through a policy refusal.
		if left, ok := credentialRetries(sw); !ok || left == 0 {
			return "", fmt.Errorf("%s: could not establish resulting credential (%04x)", step, sw)
		}
	}
	return "", fmt.Errorf("reset.%s: neither known value verified", c.name)
}

const credentialTrialLabel = `cred\.(pin|puk)\.(ordinary_eight|ordinary_six|repeated_eight|default_puk_eight|default_pin_six)`

var (
	credentialPublicStep   = regexp.MustCompile(`^(` + credentialTrialLabel + `(\.(prove|restore))?|cred\.(pin|puk)\.setup|reset\.measured|reset\.pin\.(before|after)_status|reset\.(pin|puk)\.(setup|ready|block\.([1-9]|1[0-6])|check_(retained|factory)))$`)
	credentialAcceptedFact = regexp.MustCompile(`^` + credentialTrialLabel + `\.accepted$`)
)

func profileCredentialsPublicStep(step string) bool { return credentialPublicStep.MatchString(step) }

func profileCredentialsPublicFact(name string, v any) any {
	switch {
	case name == "reset.accepted", name == "reset.pin.blocked_before", name == "reset.puk.blocked_before", credentialAcceptedFact.MatchString(name):
		if b, ok := v.(bool); ok {
			return b
		}
	case name == "reset.pin.after", name == "reset.puk.after":
		if s, ok := v.(string); ok && (s == "retained" || s == "factory" || s == "blocked_response") {
			return s
		}
	}
	return nil
}
