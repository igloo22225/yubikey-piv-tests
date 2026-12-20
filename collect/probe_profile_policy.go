package collect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func profilePolicyProbes(ids ...string) []Probe {
	var probes []Probe
	for _, id := range ids {
		probes = append(probes, Probe{ID: id, Group: "P", Mutates: true, Run: func(s *Session) {
			c := lifeCard{s}
			at := func(step string) *pivtest.Conn { return pivtest.New(policyWire{c.wire(step)}) }
			fixture := policyFixture{at: at, facts: s.result.Facts,
				auth: func(step string, key []byte) error { return at(step).AuthMgmt(key) },
			}
			if err := fixture.run(id); err != nil {
				s.Fail(err.Error())
			}
		}})
	}
	return probes
}

// The private transcript checker uses this same sequence and the same parsers
// as the live probe. No branch depends on the reported firmware, FIPS marker
// or the result of another probe. All keys and credentials here are disposable.
type policyFixture struct {
	at    func(step string) *pivtest.Conn
	auth  func(step string, key []byte) error
	facts map[string]any
}

const policySlot = pivtest.SlotAuthentication

// pivtest reassembles 61xx replies. If a later GET RESPONSE fails, its SW
// belongs to GET RESPONSE, not the measured GENERATE, GET DATA or METADATA.
type policyWire struct{ smartcard.Conn }

func (w policyWire) Transmit(cmd []byte) ([]byte, error) {
	resp, err := w.Conn.Transmit(cmd)
	if err == nil && cmd[1] == pivtest.InsGetResponse && len(resp) >= 2 {
		sw := binary.BigEndian.Uint16(resp[len(resp)-2:])
		if sw != pivtest.SWOK && sw>>8 != 0x61 {
			return nil, fmt.Errorf("GET RESPONSE failed while collecting policy evidence: %04x", sw)
		}
	}
	return resp, err
}

func (f policyFixture) run(id string) error {
	switch id {
	case "P.explicit_never":
		return f.explicitNever()
	case "P.provisioning":
		return f.provisioning()
	case "P.protected_object":
		return f.protectedObject()
	}
	return fmt.Errorf("unknown policy probe %s", id)
}

func (f policyFixture) changePIN() error {
	return f.at("change_pin").ChangePIN(pivtest.DefaultPIN, lifePIN)
}

func (f policyFixture) changePUK() error {
	return f.at("change_puk").ChangePUK(pivtest.DefaultPUK, lifePUK)
}

func (f policyFixture) changeManagement() error {
	// Change the key value only. Keep the factory algorithm so the last
	// provisioning stage differs from the preceding one in a single variable.
	alg, err := f.at("rotation.algorithm").MgmtKeyAlg()
	if err != nil {
		return err
	}
	if deviceManagementLength(alg) != len(pivtest.DefaultMgmtKey) {
		return fmt.Errorf("no factory management fixture for algorithm %02x", alg)
	}
	if err := f.auth("rotation.mutual", pivtest.DefaultMgmtKey); err != nil {
		return fmt.Errorf("management rotation setup: %w", err)
	}
	body := append([]byte{alg, pivtest.KeyManagement, 24}, lifeMgmt[:24]...)
	_, sw, err := f.at("rotation.set_key").Transmit(idShortCommand(0, pivtest.InsSetManagement, 0xff, 0xff, body))
	if err == nil && sw != pivtest.SWOK {
		err = pivtest.SWError(sw)
	}
	return err
}

// Authentication is a separate setup operation: a failed mutual exchange
// never supplies a GENERATE status word. On success require a real P-256 key.
func (f policyFixture) generate(stage string, management []byte, pinPolicy byte) (*ecdsa.PublicKey, uint16, error) {
	if err := f.auth(stage+".mutual", management); err != nil {
		return nil, 0, fmt.Errorf("%s management setup: %w", stage, err)
	}
	body := []byte{0xac, 9, 0x80, 1, pivtest.AlgECCP256, 0xaa, 1, pinPolicy, 0xab, 1, pivtest.TouchPolicyNever}
	data, sw, err := f.at(stage + ".generate").Transmit(idShortCommand(0, pivtest.InsGenerate, 0, policySlot, body))
	if err != nil {
		return nil, 0, err
	}
	f.facts[stage+".generate_sw"] = fmt.Sprintf("%04x", sw)
	if sw != pivtest.SWOK {
		if len(data) != 0 {
			return nil, sw, fmt.Errorf("%s GENERATE: unexpected %d data bytes with SW %04x", stage, len(data), sw)
		}
		return nil, sw, nil
	}
	point, err := lifeField(data, 0x7f49, 0x86)
	if err != nil {
		return nil, sw, err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	return pub, sw, err
}

func (f policyFixture) effectivePolicy(stage string, pub *ecdsa.PublicKey) error {
	m, err := f.at(stage + ".metadata").KeyMetadata(policySlot)
	if err == nil {
		if m.Alg != pivtest.AlgECCP256 || !pub.Equal(m.Pub) {
			return fmt.Errorf("%s: slot metadata differs from generated key", stage)
		}
		if m.PINPolicy != 0 && m.TouchPolicy != 0 {
			f.facts[stage+".policy_source"] = "metadata"
			f.facts[stage+".effective_policy"] = fmt.Sprintf("%02x%02x", m.PINPolicy, m.TouchPolicy)
			return nil
		}
	} else if !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	// Older cards may have no metadata or omit the policy field. Report the
	// attestation's policy only for the matching slot key. This does not
	// attest trust in the device certificate or its issuer.
	cert, err := f.at(stage + ".attest").Attest(policySlot)
	if errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) || errors.Is(err, pivtest.SWError(pivtest.SWFunctionNotSupported)) || errors.Is(err, pivtest.ErrNotFound) {
		f.facts[stage+".policy_source"] = "not_established"
		return nil
	}
	if err != nil {
		return err
	}
	if !pub.Equal(cert.PublicKey) {
		return fmt.Errorf("%s: attestation differs from generated key", stage)
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}) {
			if len(ext.Value) != 2 || ext.Value[0] == 0 || ext.Value[1] == 0 {
				return fmt.Errorf("%s: invalid attested PIN/touch policy", stage)
			}
			f.facts[stage+".policy_source"] = "attestation"
			f.facts[stage+".effective_policy"] = hex.EncodeToString(ext.Value)
			return nil
		}
	}
	f.facts[stage+".policy_source"] = "not_established"
	return nil
}

func (f policyFixture) explicitNever() error {
	if err := f.changePIN(); err != nil {
		return err
	}
	if err := f.changePUK(); err != nil {
		return err
	}
	if err := f.changeManagement(); err != nil {
		return err
	}
	management := []byte(lifeMgmt[:24])
	control, sw, err := f.generate("control", management, pivtest.PINPolicyOnce)
	if err != nil {
		return err
	}
	if sw != pivtest.SWOK {
		return fmt.Errorf("explicit Once control refused: %04x", sw)
	}
	if err := f.effectivePolicy("control", control); err != nil {
		return err
	}
	pub, sw, err := f.generate("explicit_never", management, pivtest.PINPolicyNever)
	if err != nil {
		return err
	}
	// The control just succeeded with identical INS, header, algorithm, touch
	// policy and authentication. Record a data/function/conditions refusal
	// for this template only. A card fault or lost authorization is inconclusive.
	switch sw {
	case pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWConditionsNotMet:
		return nil
	case pivtest.SWOK:
	default:
		return fmt.Errorf("inconclusive explicit Never GENERATE status %04x", sw)
	}
	if control.Equal(pub) {
		return errors.New("explicit Never GENERATE returned the control key")
	}
	return f.effectivePolicy("explicit_never", pub)
}

var policyStages = [...]string{"factory", "pin_changed", "pin_puk_changed", "all_changed"}

// A missing Printed Information object is normal at reset. We do not write
// it or infer policy from an absent (or empty) object. Use the same authorized
// session in each arm: prior GENERATE or SET MANAGEMENT may or may not have
// retained management authentication. Then prove the public GET DATA control
// and verify the current PIN immediately before the protected GET DATA.
func (f policyFixture) protectedRead(stage, pin string, management []byte) (uint16, error) {
	if err := f.auth(stage+".read_mutual", management); err != nil {
		return 0, fmt.Errorf("%s protected read setup: %w", stage, err)
	}
	data, sw, err := f.at(stage + ".public_read").Transmit(idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, []byte{0x5c, 1, 0x7e}))
	if err != nil {
		return 0, err
	}
	aid, err := lifeField(data, 0x7e, 0x4f)
	if sw != pivtest.SWOK || err != nil || deviceApplet(aid) != devicePIV {
		return 0, fmt.Errorf("%s: missing public discovery control (SW %04x)", stage, sw)
	}
	if err := f.at(stage + ".verify").VerifyPIN(pin); err != nil {
		return 0, fmt.Errorf("%s PIN setup: %w", stage, err)
	}
	data, sw, err = f.at(stage + ".protected_read").Transmit(idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, storageSelector(pivtest.ObjPrintedInfo)))
	if err != nil {
		return 0, err
	}
	f.facts[stage+".protected_read_sw"] = fmt.Sprintf("%04x", sw)
	if sw == pivtest.SWOK {
		value, err := lifeField(data, 0x53)
		if err != nil {
			return 0, err
		}
		if len(value) == 0 {
			return 0, nil // no positive read control; keep the actual SW in facts
		}
	} else if len(data) != 0 {
		return 0, fmt.Errorf("%s protected GET DATA: unexpected %d data bytes with SW %04x", stage, len(data), sw)
	}
	return sw, nil
}

// Describe this sequence, not FIPS status or behavior in untested states.
func policyTransition(sw [4]uint16) string {
	switch sw {
	case [4]uint16{0x9000, 0x9000, 0x9000, 0x9000}:
		return "accepted_at_all_stages"
	case [4]uint16{0x6985, 0x6985, 0x6985, 0x9000}:
		return "conditions_not_met_until_all_changed"
	}
	if slices.Contains(sw[:3], pivtest.SWOK) {
		return "accepted_before_all_changed"
	}
	return "not_established"
}

func (f policyFixture) provisioning() error {
	pin, management := pivtest.DefaultPIN, pivtest.DefaultMgmtKey
	var readSW, generateSW [4]uint16
	for i, stage := range policyStages {
		var err error
		switch stage {
		case "pin_changed":
			err = f.changePIN()
			pin = lifePIN
		case "pin_puk_changed":
			err = f.changePUK()
		case "all_changed":
			err = f.changeManagement()
			management = []byte(lifeMgmt[:24])
		}
		if err != nil {
			return fmt.Errorf("%s credential setup: %w", stage, err)
		}
		readSW[i], err = f.protectedRead(stage, pin, management)
		if err != nil {
			return err
		}
		_, generateSW[i], err = f.generate(stage, management, pivtest.PINPolicyOnce)
		if err != nil {
			return err
		}
	}
	f.facts["generation_transition"] = policyTransition(generateSW)
	f.facts["protected_read_transition"] = policyTransition(readSW)
	if sw := generateSW[len(generateSW)-1]; sw != pivtest.SWOK {
		return fmt.Errorf("fully provisioned P-256 GENERATE control refused: %04x", sw)
	}
	for i, sw := range generateSW[:len(generateSW)-1] {
		switch sw {
		case pivtest.SWOK, pivtest.SWConditionsNotMet, pivtest.SWSecurityStatus, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported:
		default:
			return fmt.Errorf("inconclusive %s GENERATE status %04x", policyStages[i], sw)
		}
	}
	return nil
}

var policyPublicStep = regexp.MustCompile(`^(change_pin|change_puk|rotation\.(algorithm|mutual|set_key)|(control|explicit_never)\.(mutual|generate|metadata|attest)|(factory|pin_changed|pin_puk_changed|all_changed)\.(read_mutual|public_read|verify|protected_read|mutual|generate))\.[1-9][0-9]{0,2}$`)

var policyPublicEffective = regexp.MustCompile(`^0[1-5]0[1-3]$`)

func profilePolicyPublicStep(step string) bool { return policyPublicStep.MatchString(step) }

func profilePolicyPublicFact(name string, v any) any {
	s, _ := v.(string)
	if name == "generation_transition" || name == "protected_read_transition" {
		return publicEnum(s, "accepted_at_all_stages", "conditions_not_met_until_all_changed", "accepted_before_all_changed", "not_established")
	}
	stage, field, _ := strings.Cut(name, ".")
	switch {
	case stage == "control" || stage == "explicit_never":
		switch field {
		case "policy_source":
			return publicEnum(s, "metadata", "attestation", "not_established")
		case "effective_policy":
			return publicMatch(s, policyPublicEffective)
		case "generate_sw":
			return hexField(v, 2, 2)
		}
	case slices.Contains(policyStages[:], stage):
		if field == "generate_sw" || field == "protected_read_sw" {
			return hexField(v, 2, 2)
		}
	}
	return nil
}
