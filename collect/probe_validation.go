package collect

// Record the firmware's validation order for read-only GET DATA cases. In
// particular, keep an absent object distinct from a malformed selector and
// from a correctly encoded request with invalid P1/P2. Do not install objects
// or infer an authorization decision from the SW alone.
func validationProbes() []Probe {
	return []Probe{{ID: "I.get_data_validation", Group: "I", Run: func(s *Session) {
		for _, obj := range []struct {
			name     string
			selector []byte
		}{
			{"empty_certificate", []byte{0x5c, 3, 0x5f, 0xc1, 5}},
			{"printed_info", []byte{0x5c, 3, 0x5f, 0xc1, 9}},
			{"short_selector", []byte{0x5c, 3, 0x5f, 0xc1}},
		} {
			for _, params := range []struct {
				name   string
				p1, p2 byte
			}{
				{"normal", 0x3f, 0xff}, {"invalid_params", 0, 0},
			} {
				step := obj.name + "." + params.name
				_, _, err := idRead(s, step, idShortCommand(0, 0xcb, params.p1, params.p2, obj.selector))
				if err != nil {
					return
				}
			}
		}
	}}}
}
