package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/hwtest"
)

// CheckProfileIdentity binds the report's device label to its private
// identity probes. Use the live inspector's decoder for the version qualifier
// and factory certificate so pre-release and FIPS labels have one meaning.
func CheckProfileIdentity(r *Report) error {
	if r == nil || r.Redacted || r.Device.Serial == 0 {
		return errors.New("missing private identity evidence")
	}
	identity := r.Probes["A.version_serial"]
	record := fragileRecord{remaining: identity.Observations}
	if identity.Status != "ok" || !record.frames(func(s *Session) bool { idVersionSerial(s); return true }) || len(record.remaining) != 0 {
		return errors.New("incomplete version/serial sequence")
	}
	matched := false
	for _, query := range []struct {
		step string
		cmd  []byte
	}{
		{"piv_serial", []byte{0, 0xf8, 0, 0, 0}}, {"otp_serial", []byte{0, 1, 0x10, 0, 0}},
	} {
		data, start, _ := recordedChain(identity.Observations, query.step, query.cmd, false)
		if start < 0 {
			continue
		}
		if len(data) != 4 || binary.BigEndian.Uint32(data) != r.Device.Serial {
			return errors.New("serial readback disagrees with selected device")
		}
		matched = true
	}
	if !matched {
		return errors.New("no matching serial readback")
	}
	version, start, end := recordedChain(identity.Observations, "get_version", []byte{0, 0xfd, 0, 0, 0}, false)
	if start != 0 || len(version) != 3 {
		return errors.New("missing GET VERSION response")
	}
	profile := append([]Observation(nil), identity.Observations[:end]...)
	if bytes.Equal(version, []byte{0, 0, 1}) {
		// Match the same page-1 query that Inspect uses, in its actual
		// management applet context (the enumeration also reads other pages).
		config := r.Probes["A.read_config"]
		record.remaining = config.Observations
		if config.Status != "ok" || !record.frames(func(s *Session) bool { idReadConfig(s); return true }) || len(record.remaining) != 0 {
			return errors.New("missing qualified version config sequence")
		}
		for _, step := range []string{"select_management", "page_1", "restore_piv"} {
			first, after := recordedGroup(config.Observations, step)
			if first < 0 {
				return fmt.Errorf("missing version qualifier step %s", step)
			}
			profile = append(profile, config.Observations[first:after]...)
		}
	}
	cert := r.Probes["A.attestation_certificate"]
	first, after := recordedGroup(cert.Observations, "get_data.5fff01")
	if first != 0 || after != len(cert.Observations) {
		return errors.New("missing factory attestation read for FIPS identity")
	}
	record.remaining = append(profile, cert.Observations...)
	fw, fips, err := hwtest.ReadProfile(&record)
	if err != nil {
		return fmt.Errorf("recorded device profile: %w", err)
	}
	if len(record.remaining) != 0 || fw != r.Device.Firmware || fips != r.Device.FIPS {
		return fmt.Errorf("firmware/FIPS label disagrees with device evidence (%s, fips=%t)", fw, fips)
	}
	return nil
}
