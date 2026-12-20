package collect

import (
	"bytes"
	"fmt"
)

func idFraming(s *Session) {
	version := []byte{0, 0xfd, 0, 0}
	discovery := idObjectCmd(0x7e)
	idRead(s, "version.case1", version)
	idRead(s, "discovery.case3", discovery)
	for _, le := range []byte{0, 1, 3, 64} {
		idRead(s, fmt.Sprintf("version.case2.le_%02x", le), append(version, le))
		idRead(s, fmt.Sprintf("discovery.case4.le_%02x", le), append(discovery, le))
	}
}

// The guard explicitly permits only this Discovery selector across GET DATA
// fragments. Acknowledge the first fragment before sending the exact suffix.
func idChainedDiscovery(s *Session) {
	want, sw, err := idRead(s, "discovery.case3", idObjectCmd(0x7e))
	if err != nil {
		return
	}
	baselineOK := sw == 0x9000
	first := idShortCommand(0x10, 0xcb, 0x3f, 0xff, []byte{0x5c, 1})
	data, sw, err := s.Exchange("first_fragment", first)
	if err != nil {
		return
	}
	s.Fact("start_sw", fmt.Sprintf("%04x", sw))
	s.Fact("start_bytes", len(data))
	if sw != 0x9000 || len(data) != 0 {
		return
	}
	got, sw, err := idRead(s, "last_fragment", idShortCommand(0, 0xcb, 0x3f, 0xff, []byte{0x7e}))
	if err == nil && sw == 0x9000 && baselineOK {
		s.Fact("matches_unchained", bytes.Equal(want, got))
	}
}

func idFramingVariants() []Probe {
	var probes []Probe
	for _, tc := range []struct {
		name string
		cmd  []byte
	}{
		// Equivalent extended-length encodings (Le=256).
		{"version.case2_extended", []byte{0, 0xfd, 0, 0, 0, 1, 0}},
		{"discovery.case4_extended", []byte{0, 0xcb, 0x3f, 0xff, 0, 0, 3, 0x5c, 1, 0x7e, 1, 0}},
		{"discovery.ber_length_81", idShortCommand(0, 0xcb, 0x3f, 0xff, []byte{0x5c, 0x81, 1, 0x7e})},
		{"discovery.ber_length_82", idShortCommand(0, 0xcb, 0x3f, 0xff, []byte{0x5c, 0x82, 0, 1, 0x7e})},
		{"version.nonzero_p1", []byte{0, 0xfd, 1, 0, 0}},
		{"version.nonzero_p2", []byte{0, 0xfd, 0, 1, 0}},
		{"serial.nonzero_p1", []byte{0, 0xf8, 1, 0, 0}},
		{"serial.nonzero_p2", []byte{0, 0xf8, 0, 1, 0}},
		{"metadata_pin.nonzero_p1", []byte{0, 0xf7, 1, 0x80, 0}},
		{"discovery.other_parameters", idShortCommand(0, 0xcb, 0, 0, []byte{0x5c, 1, 0x7e})},
		{"get_response.no_pending", []byte{0, 0xc0, 0, 0, 0}},
	} {
		probes = append(probes, Probe{ID: "B." + tc.name, Group: "B", Run: func(s *Session) {
			idRead(s, tc.name, tc.cmd)
		}})
	}
	for _, tc := range []struct {
		name string
		cmd  []byte
	}{
		{"nonzero_p1", []byte{0, 0xc0, 1, 0, 0}},
		{"nonzero_p2", []byte{0, 0xc0, 0, 1, 0}},
		{"interrupt_with_version", []byte{0, 0xfd, 0, 0, 0}},
	} {
		probes = append(probes, Probe{ID: "B.pending." + tc.name, Group: "B", Run: func(s *Session) {
			idPendingResponse(s, tc.name, tc.cmd)
		}})
	}
	return probes
}

func idPendingResponse(s *Session, name string, command []byte) {
	// Deliberately leave 61xx pending: idRead would drain it before we could
	// measure the effect of the next command.
	first, sw, err := s.Exchange("start", idObjectCmd(0x5fff01))
	if err != nil {
		return
	}
	s.Fact("start_sw", fmt.Sprintf("%04x", sw))
	s.Fact("start_bytes", len(first))
	if sw>>8 != 0x61 {
		// Setup did not reach the state under test; leave it retryable.
		s.Fail("GET DATA did not leave a 61xx response pending")
		return
	}
	cmd := append([]byte(nil), command...)
	if cmd[1] == 0xc0 {
		cmd[4] = byte(sw) // Change only the parameter under test.
	}
	if _, _, err := idRead(s, name, cmd); err == nil {
		idRead(s, "subsequent_get_response", []byte{0, 0xc0, 0, 0, 0})
	}
}
