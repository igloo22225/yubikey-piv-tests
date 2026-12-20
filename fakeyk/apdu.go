package fakeyk

import "fmt"

// transmit processes a command APDU. The caller must hold c.mu.
func (c *Card) transmit(cmd []byte) ([]byte, error) {
	cla, ins, p1, p2, data, le, err := parseAPDU(cmd)
	if err != nil {
		return nil, err
	}
	if cla != 0x00 && cla != 0x10 {
		return nil, notModeled("class byte %#02x", cla)
	}
	// An extended APDU has 00 and a two-byte length after the header.
	if len(cmd) > 5 && cmd[4] == 0x00 && c.fw.framing != featureSupported {
		return nil, notModeled("extended command APDU on firmware %v", c.fw)
	}

	if ins == insGetResponse {
		return c.getResponse(cla, p1, p2, data, le)
	}
	// Any other command discards the rest of a previous response.
	c.pending = nil

	if c.chain != nil || cla == 0x10 {
		data = append(c.chain, data...)
		c.chain = nil
	}
	if len(data) > c.fw.maxCommand {
		// Real hardware rejects the chunk that pushes the command past maxCommand.
		if ins != insPutData {
			return nil, notModeled("command %#02x with %d bytes of data", ins, len(data))
		}
		// The rejected command intervenes like any other, so it consumes a
		// pending one-way management key challenge (see pivCommand).
		c.oneWayChallenge = nil
		return c.respond(nil, swWrongLength, 0), nil
	}
	if cla == 0x10 {
		c.chain = data
		return c.respond(nil, swOK, 0), nil
	}

	resp, sw, err := c.dispatch(ins, p1, p2, data)
	if err != nil {
		return nil, err
	}
	if sw == swOK && le > 0 && le < len(resp) && le < c.fw.chunk && c.fw.framing != featureSupported {
		return nil, notModeled("a %d-byte response truncated to Le %d on firmware %v", len(resp), le, c.fw)
	}
	return c.respond(resp, sw, le), nil
}

// framingStatus returns status word sw for a case of the measured framing and
// parameter validation (see Firmware.framing), and ErrNotModeled on firmware
// without it.
func (c *Card) framingStatus(sw uint16, format string, args ...any) ([]byte, uint16, error) {
	if c.fw.framing != featureSupported {
		return nil, 0, notModeled("%s on firmware %v", fmt.Sprintf(format, args...), c.fw)
	}
	return nil, sw, nil
}

// parseAPDU splits a command APDU into its header, command data, and expected
// response length (ISO/IEC 7816-4 cases 1 through 4, short and extended).
// An le of 0 means the full response, up to the firmware's chunk size.
func parseAPDU(cmd []byte) (cla, ins, p1, p2 byte, data []byte, le int, err error) {
	if len(cmd) < 4 {
		return 0, 0, 0, 0, nil, 0, notModeled("command APDU of %d bytes", len(cmd))
	}
	data, le, err = parseAPDUBody(cmd[4:])
	return cmd[0], cmd[1], cmd[2], cmd[3], data, le, err
}

// parseAPDUBody parses the Lc, command data, and Le fields that follow the
// four header bytes of a command APDU.
func parseAPDUBody(body []byte) (data []byte, le int, err error) {
	switch {
	case len(body) == 0: // case 1: no data, no Le
		return nil, 0, nil

	case len(body) == 1: // case 2S: Le
		return nil, int(body[0]), nil

	case body[0] != 0: // cases 3S and 4S: Lc, data, and optional Le
		lc := int(body[0])
		switch len(body) {
		case 1 + lc:
			return body[1 : 1+lc], 0, nil
		case 2 + lc:
			return body[1 : 1+lc], int(body[1+lc]), nil
		}
		return nil, 0, notModeled("command APDU with Lc %d and %d bytes after the header", lc, len(body))

	case len(body) == 3: // case 2E: 00 and a two-byte Le
		le = int(body[1])<<8 | int(body[2])
		if le == 0 {
			return nil, 0, notModeled("extended Le 0000")
		}
		return nil, le, nil

	case len(body) > 3: // cases 3E and 4E: 00, a two-byte Lc, data, and optional two-byte Le
		lc := int(body[1])<<8 | int(body[2])
		if lc == 0 || lc > 0xff {
			return nil, 0, notModeled("extended Lc %d", lc)
		}
		switch len(body) {
		case 3 + lc:
			return body[3 : 3+lc], 0, nil
		case 5 + lc:
			le = int(body[3+lc])<<8 | int(body[4+lc])
			if le == 0 {
				return nil, 0, notModeled("extended Le 0000")
			}
			return body[3 : 3+lc], le, nil
		}
		return nil, 0, notModeled("extended command APDU with Lc %d and %d bytes after the header", lc, len(body))
	}
	return nil, 0, notModeled("command APDU with %d bytes after the header", len(body))
}

// getResponse returns the next part of a response that did not fit in the
// previous response APDU. With Firmware.framing, hardware ignores P1 and P2,
// and answers SW 6A80 when nothing is pending, including after another
// command discarded the rest of a response.
func (c *Card) getResponse(cla, p1, p2 byte, data []byte, le int) ([]byte, error) {
	switch {
	case cla != 0x00 || len(data) != 0:
		return nil, notModeled("GET RESPONSE with class %#02x and %d bytes of data", cla, len(data))
	case c.chain != nil:
		return nil, notModeled("GET RESPONSE during a chained command")
	case (p1 != 0x00 || p2 != 0x00) && c.fw.framing != featureSupported:
		return nil, notModeled("GET RESPONSE with parameters %#02x %#02x on firmware %v", p1, p2, c.fw)
	case c.pending == nil && c.fw.framing != featureSupported:
		return nil, notModeled("GET RESPONSE with no response left on firmware %v", c.fw)
	case c.pending == nil:
		return c.respond(nil, swIncorrectData, 0), nil
	case le > 0 && le < len(c.pending) && le < c.fw.chunk:
		return nil, notModeled("GET RESPONSE with Le %d smaller than %d pending bytes", le, len(c.pending))
	}
	return c.respond(nil, swOK, le), nil
}

// respond formats a response APDU. A successful response is limited to le
// bytes (if nonzero) and to the firmware's chunk size; the excess is buffered
// in c.pending for subsequent GET RESPONSE commands and announced with SW 61xx.
func (c *Card) respond(data []byte, sw uint16, le int) []byte {
	if sw == swOK {
		data = append(c.pending, data...)
		c.pending = nil
		limit := c.fw.chunk
		if le > 0 && le < limit {
			limit = le
		}
		if len(data) > limit {
			c.pending = data[limit:]
			data = data[:limit]
			sw = swMoreData | uint16(min(len(c.pending), 0xff))
			if len(c.pending) > 0xff && c.fw.moreZero {
				sw = swMoreData
			}
		}
	}
	resp := make([]byte, 0, len(data)+2)
	resp = append(resp, data...)
	return append(resp, byte(sw>>8), byte(sw))
}
