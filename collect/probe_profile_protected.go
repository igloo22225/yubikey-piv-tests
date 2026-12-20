package collect

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// The shared provisioning helpers check the SW but discard any data returned
// by CHANGE REFERENCE or SET MANAGEMENT KEY. Require a status-only response to
// these commands before treating the new credential stage as established.
type protectedCredentialWire struct{ smartcard.Conn }

func (w protectedCredentialWire) Transmit(cmd []byte) ([]byte, error) {
	raw, err := w.Conn.Transmit(cmd)
	if err == nil && (cmd[1] == pivtest.InsChangeReference || cmd[1] == pivtest.InsSetManagement) && (len(raw) != 2 || raw[0] == 0x61) {
		return nil, errors.New("credential change did not return a terminal status alone")
	}
	return raw, err
}

// Seed once and retain exactly that object across the four credential stages.
// A refused PUT can be retried at the next stage, but even a later matching
// GET cannot retroactively establish the missing stages.
func (f policyFixture) protectedObject() error {
	f.facts["protected_object_gate"] = "not_established"
	setup := f
	setup.at = func(step string) *pivtest.Conn { return pivtest.New(protectedCredentialWire{f.at(step).Raw()}) }
	version, err := (profileSessionCard{f}).version("version_control")
	if err != nil {
		return err
	}
	pin, management := pivtest.DefaultPIN, pivtest.DefaultMgmtKey
	var seededAt, afterRead string
	for _, stage := range policyStages {
		switch stage {
		case "pin_changed":
			err = setup.changePIN()
			pin = lifePIN
		case "pin_puk_changed":
			err = setup.changePUK()
		case "all_changed":
			err = setup.changeManagement()
			management = []byte(lifeMgmt[:24])
		}
		if err != nil {
			return fmt.Errorf("%s credential setup: %w", stage, err)
		}
		if seededAt == "" {
			if err := f.auth(stage+".write_mutual", management); err != nil {
				return fmt.Errorf("%s PUT management setup: %w", stage, err)
			}
			data, sw, err := f.at(stage + ".write").RawTransmit(protectedObjectWriteCommand())
			if err != nil {
				return err
			}
			f.facts[stage+".write_sw"] = fmt.Sprintf("%04x", sw)
			if len(data) != 0 {
				return fmt.Errorf("%s PUT: unexpected %d data bytes with SW %04x", stage, len(data), sw)
			}
			switch sw {
			case pivtest.SWOK:
				seededAt = stage
				f.facts["seeded_at"] = stage
			case pivtest.SWConditionsNotMet, pivtest.SWSecurityStatus:
				continue
			default:
				return fmt.Errorf("%s PUT: inconclusive write status %04x", stage, sw)
			}
		}
		afterRead, err = f.protectedObjectReads(stage, pin, management, version[0] == 4)
		if err != nil {
			return err
		}
	}
	switch {
	case seededAt == "":
		return errors.New("Printed Information PUT refused at all stages; no seeded object to read")
	case seededAt != policyStages[0]:
		return fmt.Errorf("Printed Information first seeded at %s; earlier read coverage incomplete", seededAt)
	case afterRead != "marker_match":
		return errors.New("all_changed: missing exact post-PIN Printed Information readback")
	}
	f.facts["protected_object_gate"] = "complete"
	return nil
}

func (f policyFixture) protectedPINState(step string, legacy bool) (string, error) {
	sw, err := (profileSessionCard{f}).status(step, idleStatusCommand())
	if err != nil {
		return "unknown", err
	}
	return idlePinState(sw, 0, legacy), nil
}

// The public read establishes that PIV is answering GET DATA even if the
// protected read is refused. Sample PIN status *after* that control so the
// final status is immediately adjacent to the protected read in the record.
func (f policyFixture) protectedReadControl(publicStep, statusStep string, legacy bool) (string, error) {
	data, sw, err := f.at(publicStep).Transmit(idObjectCmd(0x7e))
	if err != nil {
		return "unknown", err
	}
	outer, err := pivtest.ParseTLVs(data)
	if sw != pivtest.SWOK || err != nil || len(outer) != 1 || outer[0].Tag != 0x7e {
		return "unknown", fmt.Errorf("%s: missing public Discovery control (SW %04x)", publicStep, sw)
	}
	aid, err := lifeField(outer[0].Value, 0x4f)
	if err != nil || deviceApplet(aid) != devicePIV {
		return "unknown", fmt.Errorf("%s: missing PIV AID in public Discovery control", publicStep)
	}
	return f.protectedPINState(statusStep, legacy)
}

func (f policyFixture) clearProtectedPIN(stage string, legacy bool) error {
	cmd := []byte{0, pivtest.InsVerify, 0xff, pivtest.KeyPIN, 0}
	sw, err := (profileSessionCard{f}).status(stage+".logout", cmd, pivtest.SWOK, pivtest.SWIncorrectData, pivtest.SWWrongParameters, 0x6a86, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	if err != nil {
		return err
	}
	if sw == pivtest.SWOK {
		state, err := f.protectedPINState(stage+".pin_after_logout", legacy)
		if err != nil {
			return err
		}
		switch state {
		case "not_verified":
			return nil
		case "verified": // fall through to the applet switch below
		default:
			return fmt.Errorf("%s: inconclusive PIN state after logout: %s", stage, state)
		}
	}
	// LOGOUT was unsupported or retained verification. Leave the applet and
	// restore it, then prove the state again. Never guess or submit a wrong PIN.
	if _, err := f.at(stage + ".leave_piv").SelectManagement(); err != nil {
		return fmt.Errorf("leaving PIV: %w", err)
	}
	if err := f.at(stage + ".restore_piv").SelectPIV(); err != nil {
		return fmt.Errorf("restoring PIV: %w", err)
	}
	return nil
}

func (f policyFixture) protectedObjectReads(stage, pin string, management []byte, legacy bool) (string, error) {
	if err := f.clearProtectedPIN(stage, legacy); err != nil {
		return "", err
	}
	// LOGOUT and switching applets can affect management authorization as
	// well as the PIN. Authenticate after either path, then observe the PIN
	// state immediately before the GET; match this setup across all stages.
	if err := f.auth(stage+".read_mutual", management); err != nil {
		return "", fmt.Errorf("%s management read setup: %w", stage, err)
	}
	state, err := f.protectedReadControl(stage+".public_read", stage+".pin_before", legacy)
	f.facts[stage+".pin_state_before"] = state
	if err != nil {
		return "", fmt.Errorf("%s: could not establish unverified PIN: %w", stage, err)
	}
	if state != "not_verified" {
		return "", fmt.Errorf("%s: could not establish unverified PIN (status: %s)", stage, state)
	}
	if _, err := f.protectedObjectRead(stage + ".before_read"); err != nil {
		return "", err
	}
	// The factory PIN is six bytes and must be right-padded to eight; the
	// changed PIN already occupies all eight bytes.
	padded := bytes.Repeat([]byte{0xff}, 8)
	copy(padded, pin)
	if _, err := (profileSessionCard{f}).status(stage+".verify", idShortCommand(0, pivtest.InsVerify, 0, pivtest.KeyPIN, padded), pivtest.SWOK); err != nil {
		return "", fmt.Errorf("%s: explicit PIN submission: %w", stage, err)
	}
	state, err = f.protectedPINState(stage+".pin_after", legacy)
	f.facts[stage+".pin_state_after"] = state
	if err != nil {
		return "", fmt.Errorf("%s: could not confirm verified PIN after submission: %w", stage, err)
	}
	if state != "verified" {
		return "", fmt.Errorf("%s: PIN status after successful submission: %s", stage, state)
	}
	return f.protectedObjectRead(stage + ".after_read")
}

func (f policyFixture) protectedObjectRead(step string) (string, error) {
	data, sw, err := f.at(step).Transmit(idObjectCmd(pivtest.ObjPrintedInfo))
	if err != nil {
		return "", err
	}
	f.facts[step+"_sw"] = fmt.Sprintf("%04x", sw)
	var outcome string
	switch {
	case sw == pivtest.SWOK:
		if !bytes.Equal(data, pivtest.EncodeTLV(0x53, []byte(protectedObjectMarker))) {
			return "", fmt.Errorf("%s: expected exact seeded Printed Information envelope", step)
		}
		outcome = "marker_match"
	case len(data) != 0:
		return "", fmt.Errorf("%s: unexpected %d data bytes with SW %04x", step, len(data), sw)
	case sw == pivtest.SWSecurityStatus:
		outcome = "security_status"
	case sw == pivtest.SWConditionsNotMet:
		outcome = "conditions_not_met"
	default:
		return "", fmt.Errorf("%s: inconclusive protected GET status %04x", step, sw)
	}
	f.facts[step] = outcome
	return outcome, nil
}

func protectedObjectPublicFact(name string, v any) any {
	s, _ := v.(string)
	switch name {
	case "protected_object_gate":
		return publicEnum(s, "complete", "not_established")
	case "seeded_at":
		return publicEnum(s, policyStages[:]...)
	}
	stage, field, _ := strings.Cut(name, ".")
	if slices.Contains(policyStages[:], stage) {
		switch field {
		case "write_sw", "before_read_sw", "after_read_sw":
			return hexField(v, 2, 2)
		case "pin_state_before", "pin_state_after":
			return publicEnum(s, "not_verified", "verified", "blocked", "unknown")
		case "before_read", "after_read":
			return publicEnum(s, "marker_match", "security_status", "conditions_not_met")
		}
	}
	return nil
}

var protectedObjectSteps = regexp.MustCompile(`^(version_control|change_pin|change_puk|rotation\.(algorithm|mutual|set_key)|(factory|pin_changed|pin_puk_changed|all_changed)\.(write_mutual|write|read_mutual|logout|pin_after_logout|public_read|pin_before|leave_piv|restore_piv|before_read|verify|pin_after|after_read))\.[1-9][0-9]{0,2}$`)

func protectedObjectPublicStep(step string) bool {
	if !protectedObjectSteps.MatchString(step) {
		return false
	}
	i, _ := strconv.Atoi(step[strings.LastIndexByte(step, '.')+1:])
	return i <= 512
}
