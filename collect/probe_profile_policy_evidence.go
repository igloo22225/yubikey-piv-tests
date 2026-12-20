package collect

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Consume the private evidence in order, including every 61xx continuation.
// Reuse the live fixture's parsers to check the public keys and the actual
// effective policy, not merely the presence of well-formed status words.
func validateProfilePolicy(id string, r ProbeResult) error {
	if r.Status != "ok" {
		return fmt.Errorf("%s: %s", id, r.Status)
	}
	record := policyRecord{remaining: r.Observations}
	f := policyFixture{at: record.at, auth: record.auth, facts: make(map[string]any)}
	if err := f.run(id); err != nil {
		return err
	}
	if len(record.remaining) != 0 {
		return fmt.Errorf("%s: unexpected exchange %s", id, record.remaining[0].Step)
	}
	if !maps.EqualFunc(f.facts, r.Facts, func(want, got any) bool {
		s, ok := got.(string)
		return ok && want == s
	}) {
		return fmt.Errorf("%s: policy facts disagree with transcript", id)
	}
	return nil
}

type policyRecord struct{ remaining []Observation }

type policyRecordWire struct {
	smartcard.Conn // only Transmit is used by pivtest
	*policyRecord
	step  string
	index int
}

func (r *policyRecord) at(step string) *pivtest.Conn {
	return pivtest.New(policyWire{&policyRecordWire{policyRecord: r, step: step}})
}

func (w *policyRecordWire) Transmit(cmd []byte) ([]byte, error) {
	w.index++
	step := fmt.Sprintf("%s.%d", w.step, w.index)
	if w.index > 512 || len(w.remaining) == 0 || w.remaining[0].Step != step || w.remaining[0].CommandHex != hex.EncodeToString(cmd) {
		return nil, fmt.Errorf("missing or unexpected command at %s", step)
	}
	o := w.remaining[0]
	if err := o.CheckTranscript(); err != nil {
		return nil, err
	}
	w.remaining = w.remaining[1:]
	return hex.DecodeString(o.ResponseHex)
}

// Live AuthMgmt uses a fresh random challenge. Offline, verify the same
// mutual-authentication exchange using its recorded host challenge and the
// specified synthetic key rather than generating a different challenge.
func (r *policyRecord) auth(step string, key []byte) error {
	c := r.at(step)
	alg, err := c.MgmtKeyAlg()
	if err != nil {
		return err
	}
	var block cipher.Block
	switch alg {
	case pivtest.Alg3DES:
		block, err = des.NewTripleDESCipher(key)
	case pivtest.AlgAES192:
		block, err = aes.NewCipher(key)
	default:
		return fmt.Errorf("%s: unexpected 24-byte management key algorithm %02x", step, alg)
	}
	if err != nil {
		return err
	}
	auth := func(body []byte) ([]byte, error) {
		cmd := idShortCommand(0, pivtest.InsAuthenticate, alg, pivtest.KeyManagement, pivtest.EncodeTLV(0x7c, body))
		data, sw, err := c.Transmit(cmd)
		if err == nil && sw != pivtest.SWOK {
			err = fmt.Errorf("%s: mutual authentication SW %04x", step, sw)
		}
		return data, err
	}
	data, err := auth([]byte{0x80, 0})
	if err != nil {
		return err
	}
	witness, err := lifeField(data, 0x7c, 0x80)
	if err != nil || len(witness) != block.BlockSize() || len(r.remaining) == 0 {
		return fmt.Errorf("%s: incomplete management witness exchange", step)
	}
	cmd, err := hex.DecodeString(r.remaining[0].CommandHex)
	if err != nil || len(cmd) < 5 {
		return fmt.Errorf("%s: missing management challenge", step)
	}
	challenge, err := lifeField(cmd[5:], 0x7c, 0x81)
	if err != nil || len(challenge) != block.BlockSize() {
		return fmt.Errorf("%s: invalid management challenge", step)
	}
	block.Decrypt(witness, witness)
	body := append(pivtest.EncodeTLV(0x80, witness), pivtest.EncodeTLV(0x81, challenge)...)
	data, err = auth(body)
	if err != nil {
		return err
	}
	response, err := lifeField(data, 0x7c, 0x82)
	want := make([]byte, block.BlockSize())
	block.Encrypt(want, challenge)
	if err != nil || !bytes.Equal(response, want) {
		return errors.New("management challenge response disagrees with synthetic credential")
	}
	return nil
}
