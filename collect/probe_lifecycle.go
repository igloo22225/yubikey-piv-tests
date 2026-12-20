package collect

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Public test fixtures, distinct from the deliberately wrong inputs used by
// both PIV reset helpers. No caller-supplied credentials are accepted.
const (
	lifePIN          = "57319486"
	lifePUK          = "84629513"
	lifeUnblockedPIN = "64279518"
	lifeMgmt         = "piv-test01234567example!89ABCDEF"
)

type lifeCard struct{ *Session }
type lifeTest func(lifeCard) error

func lifecycleProbes() []Probe {
	var probes []Probe
	add := func(id string, slow, interactive bool, test lifeTest) {
		group, _, _ := strings.Cut(id, ".")
		probes = append(probes, Probe{ID: id, Group: group, Slow: slow, Interactive: interactive, Mutates: true, Run: func(s *Session) {
			err := test(lifeCard{s})
			switch {
			case err == nil:
			case errors.Is(err, errors.ErrUnsupported):
				s.Unsupported(err.Error())
			default:
				s.Fail(err.Error())
			}
		}})
	}
	add("C.pin_puk_recovery", false, false, lifeRecovery)
	add("C.set_pin_retries", false, false, lifeSetRetries)
	add("C.fips_factory_credentials", false, false, lifeFIPS)
	add("D.one_way", false, false, lifeOneWay)
	for _, m := range []struct {
		name string
		alg  byte
		n    int
	}{
		{"3des", pivtest.Alg3DES, 24}, {"aes128", pivtest.AlgAES128, 16},
		{"aes192", pivtest.AlgAES192, 24}, {"aes256", pivtest.AlgAES256, 32},
	} {
		add("D.rotate_"+m.name, false, false, func(c lifeCard) error { return lifeRotate(c, m.alg, m.n) })
	}
	add("E.default_slot_policies", true, false, lifeDefaultPolicies)
	add("E.attest_generated", false, false, lifeAttest)
	add("E.slot_certificate", false, false, lifeCert)
	add("E.import_p256", false, false, lifeImport)
	add("E.move_delete", false, false, lifeMoveDelete)
	for _, a := range []struct {
		name string
		alg  byte
	}{
		{"p256", pivtest.AlgECCP256}, {"p384", pivtest.AlgECCP384}, {"ed25519", pivtest.AlgEd25519},
		{"mldsa44", pivtest.AlgMLDSA44}, {"mldsa65", pivtest.AlgMLDSA65}, {"mldsa87", pivtest.AlgMLDSA87},
	} {
		add("E.sign_"+a.name, false, false, func(c lifeCard) error {
			return lifeSignature(c, a.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		})
	}
	for _, a := range []struct {
		name string
		alg  byte
	}{
		{"p256", pivtest.AlgECCP256}, {"p384", pivtest.AlgECCP384}, {"x25519", pivtest.AlgX25519},
	} {
		add("E.agree_"+a.name, false, false, func(c lifeCard) error { return lifeAgree(c, a.alg) })
	}
	for _, a := range []struct {
		bits int
		alg  byte
	}{{1024, 0x06}, {2048, 0x07}, {3072, 0x05}, {4096, 0x16}} {
		add(fmt.Sprintf("E.sign_rsa%d", a.bits), true, false, func(c lifeCard) error { return lifeRSA(c, a.bits, a.alg) })
	}
	add("E.mlkem768", false, false, func(c lifeCard) error { return lifeMLKEM(c, 0xe6) })
	add("E.mlkem1024", false, false, func(c lifeCard) error { return lifeMLKEM(c, 0xe7) })
	add("F.pin_always", false, false, func(c lifeCard) error {
		return lifeSignature(c, pivtest.AlgECCP256, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever)
	})
	add("F.touch_always", false, true, func(c lifeCard) error {
		return lifeSignature(c, pivtest.AlgECCP256, pivtest.PINPolicyAlways, pivtest.TouchPolicyAlways)
	})
	add("F.touch_cached", true, true, lifeCachedTouch)
	return probes
}

// Let pivtest do the ISO command/response chaining and the documented crypto
// protocols, while recording each physical APDU under its logical operation.
type lifeWire struct {
	smartcard.Conn
	s       *Session
	step    string
	count   int
	lastINS byte
}

func (w *lifeWire) Transmit(cmd []byte) ([]byte, error) {
	w.count++
	w.lastINS = cmd[1] // all callers use pivtest or locally constructed commands
	if w.count > 512 {
		return nil, fmt.Errorf("%s: too many APDUs", w.step)
	}
	data, sw, err := w.s.Exchange(fmt.Sprintf("%s.%d", w.step, w.count), cmd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", w.step, err)
	}
	return binary.BigEndian.AppendUint16(bytes.Clone(data), sw), nil
}

func (c lifeCard) at(step string) *pivtest.Conn {
	return pivtest.New(c.wire(step))
}

func (c lifeCard) wire(step string) *lifeWire {
	return &lifeWire{Conn: c.Conn, s: c.Session, step: step}
}

// cmd returns a status error only after reassembling successful continuations.
func (c lifeCard) cmd(step string, ins, p1, p2 byte, body []byte) ([]byte, error) {
	cmd := []byte{0, ins, p1, p2}
	if len(body) > 255 {
		if len(body) > 65535 {
			return nil, errors.New("APDU body exceeds extended Lc")
		}
		cmd = binary.BigEndian.AppendUint16(append(cmd, 0), uint16(len(body)))
	} else {
		cmd = append(cmd, byte(len(body)))
	}
	data, sw, err := c.at(step).Transmit(append(cmd, body...))
	if err == nil && sw != pivtest.SWOK {
		err = fmt.Errorf("%s: %w", step, pivtest.SWError(sw))
	}
	return data, err
}

func lifeOptional(err error, statuses ...uint16) error {
	for _, sw := range statuses {
		if errors.Is(err, pivtest.SWError(sw)) {
			return fmt.Errorf("%w: %w", errors.ErrUnsupported, err)
		}
	}
	return err
}

func lifeField(data []byte, path ...uint) ([]byte, error) {
	for _, tag := range path {
		tlvs, err := pivtest.ParseTLVs(data)
		if err != nil {
			return nil, err
		}
		found := false
		for _, field := range tlvs {
			if field.Tag == tag {
				if found {
					return nil, fmt.Errorf("duplicate TLV %x", tag)
				}
				data, found = field.Value, true
			}
		}
		if !found {
			return nil, fmt.Errorf("missing TLV %x", tag)
		}
	}
	return data, nil
}

func (c lifeCard) changePINPUK() error {
	if err := c.at("set_pin").ChangePIN(pivtest.DefaultPIN, lifePIN); err != nil {
		return fmt.Errorf("change factory PIN: %w", err)
	}
	if err := c.at("set_puk").ChangePUK(pivtest.DefaultPUK, lifePUK); err != nil {
		return fmt.Errorf("change factory PUK: %w", err)
	}
	return nil
}

func (c lifeCard) provision() error {
	if err := c.changePINPUK(); err != nil {
		return err
	}
	err := c.at("set_management").SetMgmtKey(pivtest.DefaultMgmtKey, []byte(lifeMgmt[:24]))
	if err != nil {
		return fmt.Errorf("rotate factory management key: %w", err)
	}
	return nil
}

func lifeRetries(err error, want int) error {
	var auth pivtest.AuthError
	if !errors.As(err, &auth) || auth.Retries != want {
		return fmt.Errorf("expected %d retries, got %v", want, err)
	}
	return nil
}

func lifeRecovery(c lifeCard) error {
	verified, total, err := c.at("initial_status").PINStatus()
	if err != nil {
		return err
	}
	if verified || total < 1 || total > 15 {
		return fmt.Errorf("unexpected factory PIN status: verified=%t, retries=%d", verified, total)
	}
	c.Fact("factory_pin_retries", total)
	if err := c.changePINPUK(); err != nil {
		return err
	}
	for left := total - 1; left >= 0; left-- {
		// The old, known factory PIN must now be wrong.
		err := c.at(fmt.Sprintf("old_pin_%d", total-left)).VerifyPIN(pivtest.DefaultPIN)
		if err := lifeRetries(err, left); err != nil {
			return err
		}
	}
	if err := lifeRetries(c.at("blocked_correct_pin").VerifyPIN(lifePIN), 0); err != nil {
		return err
	}
	verified, left, err := c.at("blocked_status").PINStatus()
	if err != nil {
		return err
	}
	if verified || left != 0 {
		return errors.New("PIN did not report blocked status")
	}
	var refused pivtest.AuthError
	err = c.at("old_puk").UnblockPIN(pivtest.DefaultPUK, lifeUnblockedPIN)
	if !errors.As(err, &refused) || refused.Retries == 0 {
		return fmt.Errorf("old PUK: expected refusal with retries remaining, got %v", err)
	}
	c.Fact("puk_retries_after_wrong_puk", refused.Retries)
	if err := c.at("unblock").UnblockPIN(lifePUK, lifeUnblockedPIN); err != nil {
		return err
	}
	verified, left, err = c.at("unblocked_status").PINStatus()
	if err != nil {
		return err
	}
	c.Fact("verified_after_unblock", verified)
	if !verified && left != total {
		return fmt.Errorf("unblocked PIN: %d retries, want %d", left, total)
	}
	if err := c.at("verify_new_pin").VerifyPIN(lifeUnblockedPIN); err != nil {
		return err
	}
	verified, _, err = c.at("verified_status").PINStatus()
	if err == nil && !verified {
		return errors.New("VERIFY succeeded but PIN status is unverified")
	}
	if err == nil {
		c.Fact("recovery_verified", true)
	}
	return err
}

func lifeSetRetries(c lifeCard) error {
	if err := c.provision(); err != nil {
		return err
	}
	if err := c.at("management_auth").AuthMgmt([]byte(lifeMgmt[:24])); err != nil {
		return err
	}
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	if _, err := c.cmd("set_retries_4_5", 0xfa, 4, 5, nil); err != nil {
		return lifeOptional(err, pivtest.SWInsNotSupported, pivtest.SWFunctionNotSupported, pivtest.SWConditionsNotMet)
	}
	// The documented command sets both credentials back to factory defaults.
	if err := lifeRetries(c.at("former_pin").VerifyPIN(lifePIN), 3); err != nil {
		return err
	}
	if err := lifeRetries(c.at("former_puk").ChangePUK(lifePUK, lifePUK), 4); err != nil {
		return err
	}
	if err := c.changePINPUK(); err != nil {
		return err
	}
	c.Fact("factory_values_and_retry_limits_verified", true)
	return nil
}

func (c lifeCard) setKey(alg byte, key []byte) error {
	body := append([]byte{alg, pivtest.KeyManagement, byte(len(key))}, key...)
	_, err := c.cmd("set_key", pivtest.InsSetManagement, 0xff, 0xff, body)
	return err
}

func lifeRotate(c lifeCard, alg byte, n int) error {
	if err := c.at("factory_mutual").AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		return err
	}
	key := []byte(lifeMgmt[:n])
	if err := c.setKey(alg, key); err != nil {
		return lifeOptional(err, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	got, err := c.at("active_algorithm").MgmtKeyAlg()
	if err != nil {
		return err
	}
	if got != alg {
		return fmt.Errorf("active management algorithm %02x, want %02x", got, alg)
	}
	if err := c.at("new_mutual").AuthMgmt(key); err != nil {
		return err
	}
	c.Fact("mutual_verified_algorithm", fmt.Sprintf("%02x", alg))
	return nil
}

func lifeOneWay(c lifeCard) error {
	alg, err := c.at("factory_algorithm").MgmtKeyAlg()
	if err != nil {
		return err
	}
	var block cipher.Block
	switch alg {
	case pivtest.Alg3DES:
		block, err = des.NewTripleDESCipher(pivtest.DefaultMgmtKey)
	case pivtest.AlgAES192:
		block, err = aes.NewCipher(pivtest.DefaultMgmtKey)
	default:
		return fmt.Errorf("%w: no factory credential fixture for algorithm %02x", errors.ErrUnsupported, alg)
	}
	if err != nil {
		return err
	}
	data, err := c.cmd("request_challenge", pivtest.InsAuthenticate, alg, pivtest.KeyManagement, pivtest.EncodeTLV(0x7c, pivtest.EncodeTLV(0x81, nil)))
	if err != nil {
		return lifeOptional(err, pivtest.SWIncorrectData, pivtest.SWFunctionNotSupported, pivtest.SWInsNotSupported)
	}
	challenge, err := lifeField(data, 0x7c, 0x81)
	if err != nil {
		return err
	}
	if len(challenge) != block.BlockSize() {
		return fmt.Errorf("challenge length %d, want %d", len(challenge), block.BlockSize())
	}
	answer := make([]byte, block.BlockSize())
	block.Encrypt(answer, challenge)
	data, err = c.cmd("answer_challenge", pivtest.InsAuthenticate, alg, pivtest.KeyManagement, pivtest.EncodeTLV(0x7c, pivtest.EncodeTLV(0x82, answer)))
	if err != nil {
		return err
	}
	if len(data) != 0 {
		return fmt.Errorf("unexpected one-way authentication response (%d bytes)", len(data))
	}
	// Confirm the documented administrative authorization with a normal rotation.
	key := []byte(lifeMgmt[:24])
	if err := c.setKey(alg, key); err != nil {
		return err
	}
	if err := c.at("confirm_rotated_key").AuthMgmt(key); err != nil {
		return err
	}
	c.Fact("one_way_authorized_rotation", true)
	return nil
}
