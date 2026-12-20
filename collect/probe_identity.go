package collect

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

func identityProbes() []Probe {
	probes := []Probe{
		{ID: "A.version_serial", Group: "A", Run: idVersionSerial},
		{ID: "A.read_config", Group: "A", Run: idReadConfig},
		{ID: "A.objects", Group: "A", Run: idObjects},
		{ID: "A.objects.bitgt", Group: "A", Run: func(s *Session) { idReadObject(s, 0x7f61) }},
		{ID: "A.attestation_certificate", Group: "A", Run: idAttestationCertificate},
		{ID: "A.metadata", Group: "A", Run: idMetadata},
		{ID: "B.framing", Group: "B", Run: idFraming},
		{ID: "B.discovery.command_chaining", Group: "B", Run: idChainedDiscovery},
		{ID: "B.response_chaining", Group: "B", Run: func(s *Session) {
			idRead(s, "read_certificate", idObjectCmd(0x5fff01))
		}},
	}
	// Each optional SELECT gets an independent handle: an unmodeled applet
	// or a PC/SC error must not mask the remaining selection matrix.
	for _, tc := range []struct {
		name   string
		aid    []byte
		p1, p2 byte
	}{
		{"piv_5", pivtest.AIDPIV, 4, 0},
		{"piv_9", []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0}, 4, 0},
		{"piv_11", []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}, 4, 0},
		{"management", pivtest.AIDManagement, 4, 0},
		{"otp", pivtest.AIDOTP[:7], 4, 0},
		{"openpgp", pivtest.AIDOpenPGP, 4, 0},
		{"oath", []byte{0xa0, 0, 0, 5, 0x27, 0x21, 1}, 4, 0},
		{"fido", []byte{0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1}, 4, 0},
		{"hsmauth", []byte{0xa0, 0, 0, 5, 0x27, 0x21, 7, 1}, 4, 0},
		{"absent", []byte{0xa0, 0, 0, 3, 9}, 4, 0},
		{"piv_fcp", pivtest.AIDPIV, 4, 4},
		{"piv_invalid_p1", pivtest.AIDPIV, 0x7f, 0},
		{"piv_invalid_p2", pivtest.AIDPIV, 4, 0xff},
	} {
		probes = append(probes, Probe{ID: "A.select." + tc.name, Group: "A", Run: func(s *Session) {
			if _, err := idSelect(s, "select", tc.aid, tc.p1, tc.p2); err == nil {
				idRestorePIV(s)
			}
		}})
	}
	for _, ref := range []byte{0x96, 0x99, 0x00} {
		probes = append(probes, Probe{ID: fmt.Sprintf("A.metadata.%02x", ref), Group: "A", Run: func(s *Session) {
			idReadMetadata(s, ref)
		}})
	}
	return append(probes, idFramingVariants()...)
}

// idRead does not hide intermediate APDUs or retry 6Cxx: both are observable
// framing behavior. Do not interpret a partial reply as a complete object.
func idRead(s *Session, step string, cmd []byte) ([]byte, uint16, error) {
	chunk, sw, err := s.Exchange(step, cmd)
	if err != nil {
		return nil, 0, err
	}
	data := []byte{}
	firstSW := sw
	sizes := []int{len(chunk)}
	defer func() {
		summary := map[string]any{"start_sw": fmt.Sprintf("%04x", firstSW), "chunk_bytes": sizes}
		if err == nil && sw>>8 != 0x61 {
			summary["end_sw"] = fmt.Sprintf("%04x", sw)
			if firstSW>>8 == 0x61 && sw == 0x9000 {
				summary["bytes_remaining_after_start"] = len(data) - sizes[0]
			}
		}
		s.Fact(step, summary)
	}()
	// Bound even a stream of nonempty 61xx replies to the offline transcript
	// limits: 512 frames and 64 KiB of payload, checked before each chunk
	// (including the final one) is retained.
	for {
		if len(chunk) > 65536-len(data) {
			err = fmt.Errorf("%s: response exceeds 65536 bytes", step)
			s.Fail(err.Error())
			return nil, sw, err
		}
		data = append(data, chunk...)
		if sw>>8 != 0x61 {
			return data, sw, nil
		}
		if len(sizes) >= 512 {
			err = fmt.Errorf("%s: GET RESPONSE collection limit reached", step)
			s.Fail(err.Error())
			return nil, sw, err
		}
		chunk, sw, err = s.Exchange(fmt.Sprintf("%s.more.%d", step, len(sizes)), []byte{0, 0xc0, 0, 0, byte(sw)})
		if err != nil {
			return nil, 0, err
		}
		sizes = append(sizes, len(chunk))
		if len(chunk) == 0 && sw>>8 == 0x61 {
			err = fmt.Errorf("%s: empty GET RESPONSE with %04x", step, sw)
			s.Fail(err.Error())
			return nil, sw, err
		}
	}
}

func idShortCommand(cla, ins, p1, p2 byte, body []byte) []byte {
	return append([]byte{cla, ins, p1, p2, byte(len(body))}, body...)
}

func idSelect(s *Session, name string, aid []byte, p1, p2 byte) (uint16, error) {
	_, sw, err := idRead(s, name, idShortCommand(0, 0xa4, p1, p2, aid))
	return sw, err
}

func idRestorePIV(s *Session) {
	if sw, err := idSelect(s, "restore_piv", pivtest.AIDPIV, 4, 0); err == nil && sw != 0x9000 {
		s.Fail(fmt.Sprintf("restoring PIV selection: %04x", sw))
	}
}

func idVersionSerial(s *Session) {
	version, sw, err := idRead(s, "get_version", []byte{0, 0xfd, 0, 0, 0})
	if err == nil && sw == 0x9000 {
		if len(version) == 3 {
			s.Fact("piv_version", idVersionString(version))
		} else {
			s.Fail("GET VERSION returned a value other than three bytes")
		}
	}
	serial, sw, err := idRead(s, "piv_serial", []byte{0, 0xf8, 0, 0, 0})
	pivOK := err == nil && sw == 0x9000
	if pivOK && len(serial) != 4 {
		s.Fail("PIV GET SERIAL returned a value other than four bytes")
	}
	sw, err = idSelect(s, "select_otp", pivtest.AIDOTP, 4, 0)
	if err != nil {
		return
	}
	if sw == 0x9000 {
		otp, sw, err := idRead(s, "otp_serial", []byte{0, 1, 0x10, 0, 0})
		if err != nil {
			return
		}
		if sw == 0x9000 {
			if len(otp) != 4 {
				s.Fail("OTP GET SERIAL returned a value other than four bytes")
			} else if pivOK && len(serial) == 4 {
				s.Fact("serials_match", bytes.Equal(serial, otp))
			}
		}
	}
	idRestorePIV(s)
}

func idVersionString(v []byte) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

func idReadConfig(s *Session) {
	sw, err := idSelect(s, "select_management", pivtest.AIDManagement, 4, 0)
	if err != nil {
		return
	}
	if sw != 0x9000 {
		idRestorePIV(s)
		s.Skip(fmt.Sprintf("Management SELECT returned %04x", sw))
		return
	}
	lastAdvertised := byte(0)
	for page := byte(0); page < 4; page++ {
		step := fmt.Sprintf("page_%d", page)
		data, sw, err := idRead(s, step, []byte{0, 0x1d, page, 0, 0})
		if err != nil {
			return
		}
		if sw != 0x9000 {
			if page > 0 && page <= lastAdvertised {
				s.Fail(step + ": advertised READ CONFIG page was refused")
			}
			break
		}
		// Some firmware returns an empty successful response beyond the
		// advertised range. Retain that observation without parsing absent TLVs.
		if len(data) == 0 && page > lastAdvertised {
			s.Fact(step+".empty_unadvertised", true)
			continue
		}
		fields, err := idConfigPage(data)
		if err != nil {
			s.Fail(step + ": " + err.Error())
			continue
		}
		s.Fact(step+".tlvs", idShape(fields))
		for _, f := range fields {
			idConfigField(s, step, f)
			if f.tag == "10" {
				if len(f.value) != 1 || f.value[0] > 3-page {
					s.Fail(step + ": invalid page count")
					continue
				}
				lastAdvertised = max(lastAdvertised, page+f.value[0])
			}
		}
	}
	idRestorePIV(s)
}

func idConfigPage(data []byte) ([]idTLV, error) {
	if len(data) == 0 || int(data[0]) != len(data)-1 {
		return nil, errors.New("READ CONFIG length does not match page")
	}
	fields, err := idParseTLVs(data[1:])
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	for _, f := range fields {
		if seen[f.tag] {
			return nil, errors.New("duplicate READ CONFIG tag")
		}
		seen[f.tag] = true
	}
	return fields, nil
}

// Tag assignments and widths follow yubikit.management (DeviceInfo.parse,
// DeviceConfig.get_bytes). IAP detection has a tag assignment but no decoded
// enum there; retain only its observed 0/1 code without assigning a meaning.
func idConfigMeasurement(f idTLV) (string, any) {
	v := f.value
	switch f.tag {
	case "06":
		if len(v) == 2 {
			return "auto_eject_timeout_seconds", binary.BigEndian.Uint16(v)
		}
	case "07":
		if len(v) == 1 {
			return "challenge_response_timeout_seconds", v[0]
		}
	case "0f", "16", "17":
		if len(v) == 1 && v[0] <= 1 {
			switch f.tag {
			case "0f":
				return "iap_detection_code", v[0]
			case "16":
				return "pin_complexity", v[0] == 1
			case "17":
				return "nfc_restricted", v[0] == 1
			}
		}
	case "20", "21":
		if len(v) == 3 {
			if f.tag == "20" {
				return "fps_version", idVersionString(v)
			}
			return "stm_version", idVersionString(v)
		}
	}
	return "", nil
}

func idConfigField(s *Session, step string, f idTLV) {
	v := f.value
	if name, value := idConfigMeasurement(f); name != "" {
		s.Fact(step+"."+name, value)
		return
	}
	if name, ok := idConfigMasks[f.tag]; ok {
		s.Fact(step+"."+name, hex.EncodeToString(v))
		return
	}
	switch f.tag {
	case "04":
		if len(v) == 1 {
			s.Fact(step+".form_factor", v[0]&0x0f)
			s.Fact(step+".fips", v[0]&0x80 != 0)
		}
	case "05":
		if len(v) == 3 {
			s.Fact(step+".version", idVersionString(v))
		}
	case "0a":
		if len(v) == 1 {
			s.Fact(step+".config_lock_flag", v[0])
		}
	case "19":
		fields, err := idParseTLVs(v)
		if err != nil {
			s.Fail(step + ": invalid version qualifier: " + err.Error())
			return
		}
		s.Fact(step+".qualifier_tlvs", idShape(fields))
		// Version, release type, and iteration (yubikit VersionQualifier).
		// A repeated or mis-sized field is rejected rather than letting the
		// last occurrence silently win.
		var version, kind, iteration []byte
		for _, q := range fields {
			var dst *[]byte
			var width int
			switch q.tag {
			case "01":
				dst, width = &version, 3
			case "02":
				dst, width = &kind, 1
			case "03":
				dst, width = &iteration, 4
			default:
				continue
			}
			if *dst != nil {
				s.Fail(step + ": invalid version qualifier: duplicate tag " + q.tag)
				return
			}
			if len(q.value) != width {
				s.Fail(fmt.Sprintf("%s: invalid version qualifier: tag %s has %d bytes, want %d", step, q.tag, len(q.value), width))
				return
			}
			*dst = q.value
		}
		if version != nil {
			s.Fact(step+".qualified_version", idVersionString(version))
		}
		if kind != nil {
			s.Fact(step+".release_type", hex.EncodeToString(kind))
		}
		if iteration != nil {
			s.Fact(step+".release_iteration", hex.EncodeToString(iteration))
		}
	}
}

// Only these known device configuration fields are copied into stable facts.
// Retain the tag and length (but not the value) for serials and unknown tags.
var idConfigMasks = map[string]string{
	"01": "usb_supported", "03": "usb_enabled", "08": "device_flags",
	"0d": "nfc_supported", "0e": "nfc_enabled", "10": "more_data",
	"14": "fips_capable", "15": "fips_approved", "18": "reset_blocked",
}
