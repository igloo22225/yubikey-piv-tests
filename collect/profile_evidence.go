package collect

import (
	"encoding/hex"
	"fmt"
)

// ProfileProbes supplies the separately selectable group P fixtures. The
// P.provisioning read observes the object as found after a factory reset.
func ProfileProbes() []Probe {
	p := profileSessionProbes()
	p = append(p, profileCredentialProbes()...)
	return append(p, profilePolicyProbes("P.explicit_never", "P.provisioning", "P.protected_object")...)
}

// CheckProfileEvidence validates a single group-P result from a private
// transcript. A complete measurement can show either acceptance or refusal.
// A skipped/unsupported setup is not an observation of the requested case.
func CheckProfileEvidence(id string, result ProbeResult) error {
	if result.Status != "ok" {
		return fmt.Errorf("%s: %s", result.Status, result.Detail)
	}
	if len(result.Observations) == 0 {
		return fmt.Errorf("%s: missing private transcript", id)
	}
	for _, o := range result.Observations {
		if err := o.CheckTranscript(); err != nil {
			return err
		}
	}
	switch id {
	case "P.logout", "P.wrong_pin", "P.reselect", "P.failed_select", "P.pin_always_intervening":
		return validateProfileSession(id, result)
	case "P.credential_rules", "P.reset_neither", "P.reset_pin", "P.reset_puk", "P.reset_both":
		return validateProfileCredentials(id, result)
	case "P.explicit_never", "P.provisioning", "P.protected_object":
		return validateProfilePolicy(id, result)
	default:
		return fmt.Errorf("unknown profile probe %q", id)
	}
}

func profilePublicStep(step string) bool {
	return profileSessionPublicStep(step) || profileCredentialsPublicStep(step) || profilePolicyPublicStep(step) || protectedObjectPublicStep(step)
}

func profilePublicFact(name string, v any) any {
	if value := profileSessionPublicFact(name, v); value != nil {
		return value
	}
	if value := profileCredentialsPublicFact(name, v); value != nil {
		return value
	}
	if value := profilePolicyPublicFact(name, v); value != nil {
		return value
	}
	return protectedObjectPublicFact(name, v)
}

// CheckTranscript checks one physical exchange against its private wire bytes.
// A guard or transport refusal has no card status that can prove a capability.
func (o Observation) CheckTranscript() error {
	cmd, cmdErr := hex.DecodeString(o.CommandHex)
	raw, err := hex.DecodeString(o.ResponseHex)
	if o.Failure != "" || o.PCSCCode != "" || o.PCSCName != "" || cmdErr != nil || len(cmd) < 4 || err != nil || len(raw) < 2 || o.ResponseBytes != len(raw)-2 || o.SW != hex.EncodeToString(raw[len(raw)-2:]) {
		return fmt.Errorf("incomplete exchange: %s", o.Step)
	}
	return nil
}
