package collect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// A logical operation must occupy one consecutive, uniquely named group in
// the probe. Never join a partial first attempt to a later retry, or collect
// data from other APDUs that happen to have matching status words.
func recordedGroup(obs []Observation, step string) (start, end int) {
	start, end = -1, -1
	for i, o := range obs {
		if o.Step != step && !strings.HasPrefix(o.Step, step+".") {
			continue
		}
		if start < 0 {
			start = i
		} else if i != end {
			return -1, -1
		}
		end = i + 1
	}
	return start, end
}

func recordedFrameValid(o Observation) bool {
	return o.ResponseBytes >= 0 && o.ResponseBytes <= 65536 && len(o.ResponseHex) == 2*(o.ResponseBytes+2) &&
		len(o.CommandHex) <= 2*65544 && o.CheckTranscript() == nil
}

// Identity uses step, step.more.1, ...; pivtest uses step.1, step.2, ... .
// For GenerateKey, the metadata read and two management exchanges precede
// the generation within the same label. They are not part of the payload.
func recordedChain(obs []Observation, step string, cmd []byte, numbered bool) (data []byte, start, end int) {
	start, end = recordedGroup(obs, step)
	if start < 0 || end-start > 512 {
		return nil, -1, -1
	}
	expected := hex.EncodeToString(cmd)
	for i, o := range obs[start:end] {
		label := step
		if numbered {
			label = fmt.Sprintf("%s.%d", step, i+1)
		} else if i > 0 {
			label = fmt.Sprintf("%s.more.%d", step, i)
		}
		if o.Step != label || !recordedFrameValid(o) || o.ResponseBytes > 65536-len(data) {
			return nil, -1, -1
		}
		if step == "generate" && i < 3 {
			if !recordedGenerateSetup(i, o) {
				return nil, -1, -1
			}
			continue
		}
		if o.CommandHex != expected || strings.HasPrefix(expected, "00c0") && o.ResponseBytes == 0 {
			return nil, -1, -1
		}
		raw, _ := hex.DecodeString(o.ResponseHex) // validated together with SW and length above
		data = append(data, raw[:o.ResponseBytes]...)
		if o.SW == "9000" && start+i+1 == end {
			return data, start, end
		}
		if !strings.HasPrefix(o.SW, "61") {
			return nil, -1, -1
		}
		expected = "00c00000" + o.SW[2:]
	}
	return nil, -1, -1
}

func recordedGenerateSetup(i int, o Observation) bool {
	if i == 0 {
		return o.CommandHex == "00f7009b00" && (o.SW == "9000" || o.SW == "6d00" || o.SW == "6a81")
	}
	cmd, _ := hex.DecodeString(o.CommandHex)
	return len(cmd) >= 5 && cmd[0] == 0 && cmd[1] == pivtest.InsAuthenticate && cmd[3] == pivtest.KeyManagement && len(cmd) == 5+int(cmd[4]) && o.SW == "9000"
}

// The guarded handle starts in PIV. These specific probes never SELECT,
// RESET, change channels or reopen the handle. Stop crediting later reads on
// any such transition, including a failed SELECT (state is ambiguous).
func recordedPIVEnd(obs []Observation) int {
	for i, o := range obs {
		if len(o.CommandHex) < 10 || !recordedFrameValid(o) {
			return i
		}
		header, _ := hex.DecodeString(o.CommandHex[:4])
		if header[0] != 0 && header[0] != 0x10 || header[1] == 0xa4 || header[1] == 0xfb || header[1] == 0x70 {
			return i
		}
	}
	return len(obs)
}

func recoverIdentityFacts(id string, p ProbeResult) map[string]any {
	s := &Session{result: ProbeResult{Status: "ok", Facts: make(map[string]any)}}
	obs := p.Observations
	switch id {
	case "A.read_config":
		_, start, next := recordedChain(obs, "select_management", idShortCommand(0, 0xa4, 4, 0, pivtest.AIDManagement), false)
		if start != 0 {
			break
		}
		lastAdvertised := byte(0)
		for page := byte(0); page < 4; page++ {
			step := fmt.Sprintf("page_%d", page)
			data, first, end := recordedChain(obs, step, []byte{0, 0x1d, page, 0, 0}, false)
			if first != next {
				break
			}
			next = end
			// Same page accounting as idReadConfig.
			if len(data) == 0 && page > lastAdvertised {
				s.Fact(step+".empty_unadvertised", true)
				continue
			}
			fields, err := idConfigPage(data)
			if err != nil {
				continue // malformed; not a source of values
			}
			s.Fact(step+".tlvs", idShape(fields))
			for _, f := range fields {
				idConfigField(s, step, f)
				if f.tag == "10" && len(f.value) == 1 && f.value[0] <= 3-page {
					lastAdvertised = max(lastAdvertised, page+f.value[0])
				}
			}
		}
	case "A.attestation_certificate":
		if data, first, _ := recordedChain(obs, "get_data.5fff01", idObjectCmd(0x5fff01), false); first == 0 {
			idFactoryCertificateFacts(s, data)
		}
	case "F.touch_always", "F.touch_cached":
		recoverTouchFacts(id, s, p)
	default:
		pivEnd := recordedPIVEnd(obs)
		for _, slot := range evidenceSlots(id) {
			step := slotAttestStep(id, slot)
			der, first, end := recordedChain(obs, step, []byte{0, pivtest.InsAttest, slot, 0, 0}, true)
			if first >= 0 && end <= pivEnd {
				if cert, err := x509.ParseCertificate(der); err == nil {
					idSlotCertificateFacts(s, slot, step+".1", cert)
				}
			}
		}
	}
	return s.result.Facts
}

// Check each signature against the key returned in this probe, the selected
// slot/policy and the exact synthetic message. No duration or PC/SC result
// says how many times the operator physically touched the device.
func recoverTouchFacts(id string, s *Session, p ProbeResult) {
	policy, pin, touch, limit := "always", byte(pivtest.PINPolicyAlways), byte(pivtest.TouchPolicyAlways), 2
	message := "PIV synthetic signature fixture %d"
	if id == "F.touch_cached" {
		policy, pin, touch, limit = "cached", pivtest.PINPolicyOnce, pivtest.TouchPolicyCached, 3
		message = "PIV cached touch signature fixture %d"
	}
	const slot, alg = pivtest.SlotSignature, pivtest.AlgECCP256
	obs := p.Observations
	pivEnd := recordedPIVEnd(obs)
	cmd := idShortCommand(0, pivtest.InsGenerate, 0, slot, []byte{0xac, 9, 0x80, 1, alg, 0xaa, 1, pin, 0xab, 1, touch})
	data, first, next := recordedChain(obs, "generate", cmd, true)
	if first < 0 || next > pivEnd {
		return
	}
	s.Fact("requested_touch_policy", policy)
	key, err := lifeField(data, 0x7f49, 0x86)
	if err != nil {
		return
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	if err != nil {
		return
	}
	for i := 1; i <= limit; i++ {
		// The live probe issues only this successful PIN verification between
		// generation and sign_1 (and before every Always signature).
		if i == 1 || policy == "always" {
			step := "verify_pin"
			if policy == "always" {
				step = fmt.Sprintf("verify_pin_%d", i)
			}
			data, start, end := recordedChain(obs, step, idShortCommand(0, 0x20, 0, 0x80, []byte(lifePIN)), true)
			if start != next || len(data) != 0 {
				return
			}
			next = end
		}
		digest := sha256.Sum256(fmt.Appendf(nil, message, i))
		input := append([]byte{0x82, 0, 0x81, 32}, digest[:]...)
		cmd := idShortCommand(0, pivtest.InsAuthenticate, alg, slot, pivtest.EncodeTLV(0x7c, input))
		step := fmt.Sprintf("sign_%d", i)
		// Wait is a host observation; retain the explicit fact only if the
		// delayed request was actually reached, even when the card refused it.
		if i == 3 && next < len(obs) && obs[next].Step == step+".1" && obs[next].CommandHex == hex.EncodeToString(cmd) {
			s.Fact("cache_wait_seconds", p.Facts["cache_wait_seconds"])
		}
		data, first, end := recordedChain(obs, step, cmd, true)
		if first != next || end > pivEnd {
			return
		}
		sig, err := lifeField(data, 0x7c, 0x82)
		if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return
		}
		s.Fact("signatures_verified", i)
		next = end
	}
}

// CheckTouchEvidence uses the same signature verifier as public export. A
// counter, an elapsed time, or an unrelated successful APDU proves no touch
// signature. PC/SC does not provide a physical-touch count.
func CheckTouchEvidence(id string, p ProbeResult) error {
	expected := 2
	switch id {
	case "F.touch_always":
	case "F.touch_cached":
		expected = 3
	default:
		return fmt.Errorf("unknown touch probe %q", id)
	}
	facts := recoverIdentityFacts(id, p)
	claimed := smallNumber(normalizedFact(p.Facts["signatures_verified"]), expected, expected)
	if p.Status != "ok" || facts["signatures_verified"] != expected || claimed != expected {
		return fmt.Errorf("missing %d verified signing exchanges for %s", expected, id)
	}
	if id == "F.touch_cached" && smallNumber(normalizedFact(facts["cache_wait_seconds"]), 20, 20) != 20 {
		return fmt.Errorf("cached signature has no recorded 20-second wait")
	}
	return nil
}
