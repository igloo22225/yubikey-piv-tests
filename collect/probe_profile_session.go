package collect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Mutual authentication is the only randomized host operation. Live collection
// uses pivtest; the private transcript checker verifies the recorded challenge.
type profileSessionCard struct{ policyFixture }

var sessionCases = [...]struct {
	id      string
	mutates bool
	run     func(profileSessionCard) error
}{
	{"P.logout", true, func(c profileSessionCard) error { return c.pinTransition(false) }},
	{"P.wrong_pin", true, func(c profileSessionCard) error { return c.pinTransition(true) }},
	{"P.reselect", true, profileSessionCard.reselect},
	{"P.failed_select", false, profileSessionCard.failedSelect},
	{"P.pin_always_intervening", true, profileSessionCard.pinAlways},
}

func profileSessionProbes() []Probe {
	var probes []Probe
	for _, tc := range sessionCases {
		probes = append(probes, Probe{ID: tc.id, Group: "P", Mutates: tc.mutates, Run: func(s *Session) {
			c := lifeCard{s}
			at := func(step string) *pivtest.Conn { return pivtest.New(policyWire{c.wire(step)}) }
			fixture := policyFixture{at: at, auth: func(step string, key []byte) error { return at(step).AuthMgmt(key) }, facts: s.result.Facts}
			err := tc.run(profileSessionCard{fixture})
			if err != nil {
				s.Fail(err.Error())
			}
		}})
	}
	return probes
}

// A single physical exchange, with no implicit GET RESPONSE or retry. In
// particular the post-SELECT observation must never send a second command.
func (c profileSessionCard) exchange(step string, cmd []byte) ([]byte, uint16, error) {
	raw, err := c.at(step).Raw().Transmit(cmd)
	if err != nil {
		return nil, 0, err
	}
	if len(raw) < 2 {
		return nil, 0, errors.New("short session response")
	}
	n := len(raw) - 2
	return raw[:n], binary.BigEndian.Uint16(raw[n:]), nil
}

func (c profileSessionCard) version(step string) ([]byte, error) {
	b, sw, err := c.exchange(step, []byte(deviceVersionRead))
	if err == nil && (sw != pivtest.SWOK || len(b) != 3) {
		err = fmt.Errorf("%s: need three version bytes, got %04x and %d bytes", step, sw, len(b))
	}
	return bytes.Clone(b), err
}

// These APDUs have no response body, including on refusal. Unexpected data
// or a nonterminal status is not evidence of acceptance or a policy decision.
func (c profileSessionCard) status(step string, cmd []byte, allowed ...uint16) (uint16, error) {
	b, sw, err := c.exchange(step, cmd)
	if err == nil && (len(b) != 0 || len(allowed) > 0 && !slices.Contains(allowed, sw)) {
		err = fmt.Errorf("%s: unexpected %04x and %d bytes", step, sw, len(b))
	}
	return sw, err
}

func (c profileSessionCard) verify(step string) error {
	_, err := c.status(step, idShortCommand(0, pivtest.InsVerify, 0, pivtest.KeyPIN, []byte(lifePIN)), pivtest.SWOK)
	return err
}

// A verified empty VERIFY does not report the retry count.
func sessionPINStatus(sw uint16, legacy bool) (state string, retries int, err error) {
	state = idlePinState(sw, 0, legacy)
	switch state {
	case "verified":
		return state, -1, nil
	case "blocked":
		return state, 0, nil
	case "not_verified":
		return state, int(sw & 15), nil
	default:
		return "", -1, fmt.Errorf("unrecognized PIN status %04x", sw)
	}
}

func (c profileSessionCard) pinStatus(step string, legacy bool) (string, int, error) {
	sw, err := c.status(step, idleStatusCommand())
	if err != nil {
		return "", -1, err
	}
	return sessionPINStatus(sw, legacy)
}

func (c profileSessionCard) pinTransition(wrong bool) error {
	v, err := c.version("version_control")
	if err != nil {
		return err
	}
	legacy := v[0] == 4
	_, before, err := c.pinStatus("initial_retries", legacy)
	if err != nil {
		return err
	}
	if before < 2 {
		return errors.New("need an unverified baseline with at least two retries")
	}
	c.facts["pin_retries_before"] = before
	if err := c.changePIN(); err != nil {
		return err
	}
	if err := c.verify("verify_control"); err != nil {
		return err
	}
	state, _, err := c.pinStatus("pin_before", legacy)
	if err != nil {
		return err
	}
	if state != "verified" {
		return errors.New("no verified PIN control")
	}
	c.facts["pin_state_before"] = state

	step, cmd := "logout", []byte{0, pivtest.InsVerify, 0xff, pivtest.KeyPIN, 0}
	if wrong {
		// Exactly one known-wrong synthetic PIN, the same length as lifePIN.
		step, cmd = "wrong_pin", idShortCommand(0, pivtest.InsVerify, 0, pivtest.KeyPIN, []byte(lifeUnblockedPIN))
	}
	sw, err := c.status(step, cmd)
	if err != nil {
		return err
	}
	c.facts[step+"_sw"] = fmt.Sprintf("%04x", sw)
	state, after, err := c.pinStatus("pin_after", legacy)
	if err != nil {
		return err
	}
	c.facts["pin_state_after"] = state
	if wrong {
		_, left, err := sessionPINStatus(sw, legacy)
		if err != nil || left < 0 || after >= 0 && after != left {
			return errors.New("wrong PIN did not give a consistent retry status")
		}
		after = left
	} else {
		switch sw {
		case pivtest.SWOK, pivtest.SWIncorrectData, pivtest.SWWrongParameters, 0x6a86, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported:
		default:
			return fmt.Errorf("inconclusive logout status %04x", sw)
		}
		if after < 0 {
			// Sample only after recording the unperturbed post-state. Switching
			// away and back exposes retries when PIN status alone hid the count.
			_, sw, err := c.at("leave_for_retry_count").SelectApplet(pivtest.AIDManagement)
			if err != nil {
				return err
			}
			if sw != pivtest.SWOK {
				return fmt.Errorf("could not leave PIV to sample retries: %04x", sw)
			}
			if err := c.at("restore_for_retry_count").SelectPIV(); err != nil {
				return err
			}
			_, after, err = c.pinStatus("retry_count_after_switch", legacy)
			if err != nil {
				return err
			}
			if after < 0 {
				return errors.New("could not observe retry count after logout")
			}
		}
	}
	c.facts["pin_retries_after"] = after
	return nil
}

// Read and write only the one-byte scratch fixture. The raw PUTs deliberately
// do not use PutObject, which would silently authenticate for every write.
func sessionScratchPut(marker byte) []byte {
	body := append(storageSelector(storageScratch), 0x53, 1, marker)
	return idShortCommand(0, pivtest.InsPutData, 0x3f, 0xff, body)
}

func (c profileSessionCard) scratchIs(step string, marker byte) error {
	got, sw, err := c.at(step).Transmit(idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, storageSelector(storageScratch)))
	if err == nil && (sw != pivtest.SWOK || !bytes.Equal(got, []byte{0x53, 1, marker})) {
		err = fmt.Errorf("%s: scratch marker mismatch", step)
	}
	return err
}

func (c profileSessionCard) reselect() error {
	v, err := c.version("version_control")
	if err != nil {
		return err
	}
	if err := c.changePIN(); err != nil {
		return err
	}
	if _, err := c.status("scratch_absent", idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, storageSelector(storageScratch)), pivtest.SWFileNotFound); err != nil {
		return err
	}
	if _, err := c.status("unauthorized_put", sessionScratchPut(1), pivtest.SWSecurityStatus); err != nil {
		return err
	}
	// Establish both credentials anew in each arm. This also controls for a
	// card consuming management authorization on the preceding successful PUT.
	for _, arm := range []string{"before", "after"} {
		if err := c.auth("management_"+arm, pivtest.DefaultMgmtKey); err != nil {
			return err
		}
		if err := c.verify("verify_" + arm); err != nil {
			return err
		}
		if arm == "after" {
			if err := c.at("reselect_piv").SelectPIV(); err != nil {
				return err
			}
		}
		state, _, err := c.pinStatus("pin_"+arm, v[0] == 4)
		if err != nil {
			return err
		}
		c.facts["pin_state_"+arm] = state
		if arm == "before" {
			if state != "verified" {
				return errors.New("no verified PIN control")
			}
			if _, err := c.status("put_before", sessionScratchPut(1), pivtest.SWOK); err != nil {
				return err
			}
			if err := c.scratchIs("read_before", 1); err != nil {
				return err
			}
			c.facts["management_put_control"] = true
			continue
		}
		sw, err := c.status("put_after", sessionScratchPut(2), pivtest.SWOK, pivtest.SWSecurityStatus)
		if err != nil {
			return err
		}
		marker := byte(1)
		if sw == pivtest.SWOK {
			marker = 2
		}
		if err := c.scratchIs("read_after", marker); err != nil {
			return err
		}
		c.facts["management_put_after_reselect"] = sw == pivtest.SWOK
	}
	return nil
}

func (c profileSessionCard) failedSelect() (err error) {
	version, err := c.version("version_control")
	if err != nil {
		return err
	}
	data, sw, err := c.exchange("select_absent", []byte(deviceAbsentSelect))
	if err != nil {
		return err
	}
	// Restore even if the AID turned out to exist or its reply was ambiguous.
	defer func() {
		if restoreErr := c.at("restore_piv").SelectPIV(); restoreErr != nil {
			err = errors.Join(err, restoreErr)
			return
		}
		got, restoreErr := c.version("restored_version")
		if restoreErr == nil && !bytes.Equal(got, version) {
			restoreErr = errors.New("restored PIV version differs from control")
		}
		err = errors.Join(err, restoreErr)
	}()
	if sw != pivtest.SWFileNotFound || len(data) != 0 {
		return fmt.Errorf("absent SELECT: %04x with %d bytes", sw, len(data))
	}
	data, sw, err = c.exchange("version_after_absent", []byte(deviceVersionRead))
	if err != nil {
		return err
	}
	switch {
	case sw == pivtest.SWOK && bytes.Equal(data, version):
		c.facts["version_available_after_failed_select"] = true
	case sw == pivtest.SWInsNotSupported && len(data) == 0:
		c.facts["version_available_after_failed_select"] = false
	default:
		return fmt.Errorf("inconclusive post-SELECT GET VERSION: %04x with %d bytes", sw, len(data))
	}
	return nil
}

func (c profileSessionCard) pinAlways() error {
	// Some FIPS configurations require all credentials to have changed before
	// generation. Keep the factory management algorithm; use only fixture keys.
	if err := c.changePIN(); err != nil {
		return err
	}
	if err := c.changePUK(); err != nil {
		return err
	}
	if err := c.changeManagement(); err != nil {
		return err
	}
	pub, sw, err := c.generate("always_key", []byte(lifeMgmt[:24]), pivtest.PINPolicyAlways)
	if err != nil {
		return err
	}
	if sw != pivtest.SWOK {
		return fmt.Errorf("generating temporary Always key: %04x", sw)
	}
	if err := c.effectivePolicy("always_key", pub); err != nil {
		return err
	}
	if c.facts["always_key.effective_policy"] != "0301" {
		return errors.New("the generated key did not establish PIN Always / touch Never")
	}
	version, err := c.version("version_control")
	if err != nil {
		return err
	}
	// Identical GENERAL AUTHENTICATE and digest in both arms. Check the
	// response body even on refusal, which Sign's status error would discard.
	digest := sha256.Sum256([]byte("PIV synthetic PIN Always GET VERSION control"))
	body := append(pivtest.EncodeTLV(0x82, nil), pivtest.EncodeTLV(0x81, digest[:])...)
	cmd := idShortCommand(0, pivtest.InsAuthenticate, pivtest.AlgECCP256, policySlot, pivtest.EncodeTLV(0x7c, body))
	sign := func(step string) (bool, error) {
		raw, sw, err := c.at(step).Transmit(cmd)
		if err != nil {
			return false, err
		}
		if sw == pivtest.SWSecurityStatus && len(raw) == 0 {
			return false, nil
		}
		if sw != pivtest.SWOK {
			return false, fmt.Errorf("%s: inconclusive signature status %04x", step, sw)
		}
		sig, err := lifeField(raw, 0x7c, 0x82)
		if err != nil {
			return false, err
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return false, fmt.Errorf("%s: signature does not verify with the generated key", step)
		}
		return true, nil
	}
	for _, arm := range []string{"immediate", "intervening"} {
		if err := c.verify("verify_" + arm); err != nil {
			return err
		}
		if arm == "intervening" {
			got, err := c.version("intervening_get_version")
			if err != nil {
				return err
			}
			if !bytes.Equal(got, version) {
				return errors.New("intervening GET VERSION differs from control")
			}
		}
		ok, err := sign("sign_" + arm)
		if err != nil {
			return err
		}
		if arm == "immediate" {
			if !ok {
				return errors.New("immediate signature control was refused")
			}
			c.facts["immediate_signature_verified"] = true
		} else {
			c.facts["signature_verified_after_get_version"] = ok
		}
		state, _, err := c.pinStatus("pin_after_"+arm+"_sign", version[0] == 4)
		if err != nil {
			return err
		}
		c.facts["pin_state_after_"+arm+"_sign"] = state
	}
	return nil
}

// Re-run the same fixture against private wire evidence. This checks APDU
// order and adjacency, both readbacks, original key/signatures and every fact.
// No live connection is opened; the reader has no backend or fallback path.
func validateProfileSession(id string, r ProbeResult) error {
	for _, tc := range sessionCases {
		if tc.id != id {
			continue
		}
		if r.Status != "ok" {
			return fmt.Errorf("%s: probe status %s", id, r.Status)
		}
		w := policyRecord{remaining: r.Observations}
		fixture := policyFixture{at: w.at, auth: w.auth, facts: make(map[string]any)}
		if err := tc.run(profileSessionCard{fixture}); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		if len(w.remaining) != 0 {
			return errors.New("unexpected session exchange count")
		}
		if len(fixture.facts) != len(r.Facts) {
			return errors.New("unexpected session fact count")
		}
		for k, v := range fixture.facts {
			if profileSessionPublicFact(k, r.Facts[k]) != v {
				return fmt.Errorf("missing or inconsistent session fact %s", k)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown session probe %q", id)
}

func profileSessionPublicFact(name string, v any) any {
	switch name {
	case "logout_sw", "wrong_pin_sw", "always_key.generate_sw":
		if sw := hexField(v, 2, 2); sw != "" {
			return sw
		}
	case "always_key.effective_policy":
		if s, ok := v.(string); ok && policyPublicEffective.MatchString(s) {
			return s
		}
	case "always_key.policy_source":
		if s, ok := v.(string); ok && (s == "metadata" || s == "attestation" || s == "not_established") {
			return s
		}
	case "pin_state_before", "pin_state_after", "pin_state_after_immediate_sign", "pin_state_after_intervening_sign":
		if s, ok := v.(string); ok && (s == "verified" || s == "not_verified" || s == "blocked") {
			return s
		}
	case "pin_retries_before", "pin_retries_after":
		if n, ok := v.(int); ok && n >= 0 && n <= 15 {
			return n
		}
		return smallNumber(v, 0, 15)
	case "management_put_control", "management_put_after_reselect", "version_available_after_failed_select", "immediate_signature_verified", "signature_verified_after_get_version":
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return nil
}

func profileSessionPublicStep(step string) bool {
	stem := publicLifecycleIndex.ReplaceAllString(step, "")
	if stem == step {
		return false
	}
	i, err := strconv.Atoi(step[len(stem)+1:])
	if err != nil || i < 1 || i > 512 || step[len(stem)+1] == '0' {
		return false
	}
	switch stem {
	case "version_control", "initial_retries", "verify_control", "pin_before", "pin_after", "logout", "wrong_pin", "retry_count_after_switch", "scratch_absent", "unauthorized_put", "verify_before", "verify_after", "put_before", "put_after", "select_absent", "version_after_absent", "restored_version", "verify_immediate", "verify_intervening", "intervening_get_version", "pin_after_immediate_sign", "pin_after_intervening_sign":
		return i == 1
	case "change_pin", "change_puk", "rotation.algorithm", "rotation.mutual", "rotation.set_key", "always_key.mutual", "always_key.generate", "always_key.metadata", "always_key.attest", "leave_for_retry_count", "restore_for_retry_count", "management_before", "management_after", "reselect_piv", "read_before", "read_after", "restore_piv", "sign_immediate", "sign_intervening":
		return true
	}
	return false
}
