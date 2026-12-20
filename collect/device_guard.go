package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// ErrGuardRejected means the collector refused an operation locally. It must
// not be reported as a card status word or a PC/SC transport failure.
var ErrGuardRejected = errors.New("collect: rejected by device guard")

const (
	devicePIV        = "\xa0\x00\x00\x03\x08"
	deviceOTP        = "\xa0\x00\x00\x05\x27\x20\x01"
	deviceOTPLegacy  = deviceOTP + "\x01"
	deviceManagement = "\xa0\x00\x00\x05\x27\x47\x11\x17"

	deviceAbsentSelect = "\x00\xa4\x04\x00\x05\xa0\x00\x00\x03\x09"
	deviceVersionRead  = "\x00\xfd\x00\x00\x00"
)

// Only exact AIDs are recognized. A successful selection of a sibling may
// never authorize a PIV command, even if the opcode exists on both applets.
func deviceApplet(aid []byte) string {
	switch string(aid) {
	case devicePIV, devicePIV + "\x00\x00\x10\x00", devicePIV + "\x00\x00\x10\x00\x01\x00":
		return devicePIV
	case deviceOTP, deviceOTPLegacy:
		return deviceOTP
	case deviceManagement:
		return deviceManagement
	case "\xd2\x76\x00\x01\x24\x01", // OpenPGP
		"\xa0\x00\x00\x05\x27\x21\x01",     // OATH
		"\xa0\x00\x00\x06\x47\x2f\x00\x01", // FIDO
		"\xa0\x00\x00\x05\x27\x21\x07\x01", // YubiHSM Auth
		"\xa0\x00\x00\x03\x09":             // absent test AID
		return string(aid)
	}
	return ""
}

type deviceConn struct {
	mu             sync.Mutex     // applet/chain checks and transmission must be atomic
	raw            smartcard.Conn // never embed or expose this handle
	serial         uint32
	verified       bool
	simulated      bool   // immutable after connection setup
	legacyRetries  bool   // identified pre-5.0 firmware, which can report 630N
	app, selecting string // selecting is pending completion via GET RESPONSE
	chain          deviceChain
	emptyCertSlot  byte  // one-shot: immediately preceding GET proved this ordinary certificate absent
	refused        error // until close/reconnect if card/host state may disagree

	versionAfterAbsent    bool // one exact read; never establishes applet identity
	fragileVersionPending bool // one fixed old-handle diagnostic after the isolated trigger fails
}

func (c *deviceConn) Begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emptyCertSlot = 0
	c.versionAfterAbsent = false
	if c.refused != nil {
		return c.refused
	}
	if err := c.raw.Begin(); err != nil {
		return c.poison(err)
	}
	return nil
}

func (c *deviceConn) End() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emptyCertSlot = 0
	c.versionAfterAbsent = false
	if c.refused != nil {
		return c.refused
	}
	if err := c.raw.End(); err != nil {
		return c.poison(err)
	}
	return nil
}

func (c *deviceConn) Close(d smartcard.Disposition) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raw == nil {
		return fmt.Errorf("%w: closed connection", ErrGuardRejected)
	}
	if d != smartcard.LeaveCard && d != smartcard.ResetCard && d != smartcard.UnpowerCard {
		return fmt.Errorf("%w: invalid disposition", ErrGuardRejected)
	}
	err := c.raw.Close(d)
	c.raw = nil
	c.poison(fmt.Errorf("%w: connection is closed", ErrGuardRejected))
	return err
}

func (c *deviceConn) poison(err error) error {
	c.refused = fmt.Errorf("%w: fresh connection required", ErrGuardRejected)
	return err // preserve the original PCSC error on the failed exchange
}

func (c *deviceConn) CardInfo() (smartcard.CardInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.versionAfterAbsent = false
	if c.refused != nil {
		return smartcard.CardInfo{}, c.refused
	}
	p, ok := c.raw.(smartcard.CardInfoProvider)
	if !ok {
		return smartcard.CardInfo{}, errors.ErrUnsupported
	}
	return p.CardInfo()
}

type deviceCommand struct {
	cla, ins, p1, p2 byte
	data             []byte
}

// ISO 7816 cases 1–4. Never reinterpret trailing junk or ambiguous zero-Lc
// encodings as command data; permitted Le bytes are not part of the payload.
func decodeDeviceCommand(cmd []byte) (deviceCommand, bool) {
	if len(cmd) < 4 {
		return deviceCommand{}, false
	}
	p := deviceCommand{cla: cmd[0], ins: cmd[1], p1: cmd[2], p2: cmd[3]}
	if len(cmd) <= 5 {
		return p, true
	}
	offset, n, le := 5, int(cmd[4]), 1
	if n == 0 {
		if len(cmd) < 7 {
			return p, false
		}
		if len(cmd) == 7 {
			return p, true
		} // extended Le
		offset, n, le = 7, int(binary.BigEndian.Uint16(cmd[5:7])), 2
	}
	if n == 0 || len(cmd) != offset+n && len(cmd) != offset+n+le {
		return p, false
	}
	p.data = cmd[offset : offset+n]
	return p, true
}

func (p deviceCommand) getResponse() bool {
	return p.cla == 0 && p.ins == 0xc0 && p.p1 == 0 && p.p2 == 0 && len(p.data) == 0
}
func (p deviceCommand) serialQuery(app string) bool {
	return p.cla == 0 && p.p2 == 0 && len(p.data) == 0 &&
		(app == devicePIV && p.ins == 0xf8 && p.p1 == 0 || app == deviceOTP && p.ins == 1 && p.p1 == 0x10)
}

func deviceKeySlot(slot byte) bool {
	switch slot {
	case 0x82, 0x83, 0x85, 0x9a, 0x9c, 0x9d, 0x9e:
		return true
	}
	return false
}

// Bound the guard independently of the probe's list of target slots.
func residentSlot(slot byte) bool {
	switch slot {
	case pivtest.SlotAuthentication, pivtest.SlotSignature, pivtest.SlotKeyManagement, pivtest.SlotCardAuthentication:
		return true
	}
	return slot >= 0x82 && slot <= 0x95
}

// inspected reports whether the instruction and its target have reviewed
// semantics on this applet. PUT DATA is handled separately: its target is in
// the data rather than the header. No command can change logical channels.
func (p deviceCommand) inspected(c *deviceConn, cmd []byte) bool {
	if p.cla != 0 {
		return false
	}
	if p.ins == 0xa4 {
		app := deviceApplet(p.data)
		if app == "" {
			return false
		}
		if !c.verified {
			return p.p1 == 4 && p.p2 == 0 && (app == devicePIV || app == deviceOTP)
		}
		if p.p1 == 4 && (p.p2 == 0 || p.p2 == 4) {
			return true
		}
		// Only these precisely framed SELECT parameter probes; even a 9000
		// response to one of them cannot establish a known applet.
		return string(p.data) == devicePIV && (p.p1 == 0x7f && p.p2 == 0 || p.p1 == 4 && p.p2 == 0xff)
	}
	if p.getResponse() {
		return c.verified && c.app != "" || c.selecting != ""
	}
	if p.serialQuery(c.app) {
		return true
	}
	if !c.verified {
		return false
	}
	if c.app == deviceManagement {
		return p.ins == 0x1d && p.p1 <= 3 && p.p2 == 0 && len(p.data) == 0
	}
	if c.app != devicePIV {
		return false
	}
	switch p.ins {
	case 0xfd, 0xf7, 0xf8, 0xc0: // version, metadata, serial, GET RESPONSE
		return len(p.data) == 0
	case 0xcb: // GET DATA
		return true
	case 0x20: // VERIFY/LOGOUT (other key references can be shared with FIDO)
		return p.p2 == 0x80 && (p.p1 == 0 || p.p1 == 0xff) && (len(p.data) == 0 || p.p1 == 0 && devicePIN(p.data))
	case 0x24, 0x2c: // change PIN/PUK, unblock PIN
		if p.ins == pivtest.InsChangeReference && deviceCredentialRuleChange(cmd) {
			return true
		}
		return p.p1 == 0 && (p.p2 == 0x80 || p.ins == 0x24 && p.p2 == 0x81) && len(p.data) == 16 && devicePIN(p.data[:8]) && devicePIN(p.data[8:])
	case 0xfa: // SET PIN RETRIES, approved recovery fixture only
		return p.p1 == 4 && p.p2 == 5 && len(p.data) == 0
	case 0x47: // GENERATE
		if p.p1 == 0 && p.p2 == 0x9c && (bytes.Equal(p.data, []byte{0xac, 9, 0x80, 1, 0x06, 0xaa, 1, 3, 0xab, 1, 1}) || bytes.Equal(p.data, []byte{0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 2, 0xab, 1, 3})) {
			// Legacy RSA-1024 and cached-touch P-256 signing fixtures.
			return true
		}
		if p.p1 != 0 || !deviceGenerate(p.p2, p.data) {
			return false
		}
		if deviceKeySlot(p.p2) {
			return true
		}
		// Additional retired slots: only the exact resident probe template.
		return residentSlot(p.p2) && len(p.data) == 11 && p.data[7] == pivtest.PINPolicyOnce && p.data[10] == pivtest.TouchPolicyNever &&
			(p.data[4] == pivtest.AlgECCP256 || deviceResidentRSA(p.data[4]))
	case 0x87: // GENERAL AUTHENTICATE
		return deviceAuthenticate(p)
	case 0xf6: // MOVE 82 -> 83, or delete 83
		return len(p.data) == 0 && (p.p1 == 0x83 && p.p2 == 0x82 || p.p1 == 0xff && p.p2 == 0x83)
	case 0xfe: // IMPORT exactly the public synthetic P-256 private-key fixture
		scalar := sha256.Sum256([]byte("collector public synthetic P-256 private key fixture"))
		body := append(pivtest.EncodeTLV(6, scalar[:]), 0xaa, 1, 2, 0xab, 1, 1)
		return p.p1 == 0x11 && p.p2 == 0x82 && bytes.Equal(p.data, body)
	case 0xf9: // ATTEST a disposable slot
		return residentSlot(p.p1) && p.p2 == 0 && len(p.data) == 0
	case 0xfb: // PIV RESET; other applets' resets are never allowed
		return p.p1 == 0 && p.p2 == 0 && len(p.data) == 0
	case 0xff: // SET MANAGEMENT KEY has an *embedded* key reference
		if p.p1 != 0xff || p.p2 != 0xff || len(p.data) < 3 || p.data[1] != 0x9b {
			return false
		}
		n := deviceManagementLength(p.data[0])
		return n > 0 && int(p.data[2]) == n && string(p.data[3:]) == lifeMgmt[:n]
	}
	return false
}

type deviceChain struct {
	ins, p1, p2 byte
	remaining   int
	suffix      []byte // remaining bytes of a fixed GET DATA or RSA fixture
}

// Match only the collector's scratch tag and its twenty retired certificate
// objects. Validate the framing, including the exact end of the
// 53 value, so alternate selectors, duplicate tags and trailing TLVs cannot
// be interpreted differently by the guard and the card.
func (p deviceCommand) putFragment(prior deviceChain) (deviceChain, bool) {
	if p.ins != 0xdb || p.p1 != 0x3f || p.p2 != 0xff || p.cla != 0 && p.cla != 0x10 || len(p.data) == 0 {
		return deviceChain{}, false
	}
	b := p.data
	remaining := prior.remaining
	if remaining == 0 {
		if len(b) < 7 || b[0] != 0x5c || b[1] != 3 || b[5] != 0x53 {
			return deviceChain{}, false
		}
		id := uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4])
		if id != 0x5fa1ff && !(0x5fc10d <= id && id <= 0x5fc120) {
			return deviceChain{}, false
		}
		remaining, b = int(b[6]), b[7:]
		switch {
		case remaining == 0x81 && len(b) >= 1 && b[0] >= 128:
			remaining, b = int(b[0]), b[1:]
		case remaining == 0x82 && len(b) >= 2 && b[0] != 0:
			remaining, b = int(binary.BigEndian.Uint16(b)), b[2:]
		case remaining >= 0x80:
			return deviceChain{}, false
		}
		if remaining > 4096 {
			return deviceChain{}, false
		}
	} else if b[0] == 0x5c {
		// A suffix which might address another object on its own is unsafe
		// if firmware has discarded the previous fragments. Even a split
		// selector (only the 5c in this chunk) must not be forwarded.
		return deviceChain{}, false
	}
	remaining -= len(b)
	if remaining < 0 || (remaining > 0) != (p.cla == 0x10) {
		return deviceChain{}, false
	}
	return deviceChain{ins: p.ins, p1: p.p1, p2: p.p2, remaining: remaining}, true
}

func (p deviceCommand) fragment(prior deviceChain) (deviceChain, bool) {
	if prior.remaining != 0 && (p.ins != prior.ins || p.p1 != prior.p1 || p.p2 != prior.p2) {
		return deviceChain{}, false
	}
	if p.ins == 0xdb {
		return p.putFragment(prior)
	}
	if p.cla != 0 && p.cla != 0x10 || len(p.data) == 0 {
		return deviceChain{}, false
	}
	expected := prior.suffix
	if prior.remaining == 0 {
		switch {
		case p.ins == 0xcb && p.p1 == 0x3f && p.p2 == 0xff:
			expected = []byte{0x5c, 1, 0x7e}
		case p.ins == 0x87 && deviceRSASlot(p.p2, p.p1):
			expected = deviceRSARequest(p.p1)
		default:
			return deviceChain{}, false
		}
	}
	if !bytes.HasPrefix(expected, p.data) {
		return deviceChain{}, false
	}
	expected = expected[len(p.data):]
	if (p.cla == 0x10) != (len(expected) > 0) {
		return deviceChain{}, false
	}
	return deviceChain{ins: p.ins, p1: p.p1, p2: p.p2, remaining: len(expected), suffix: expected}, true
}

func (c *deviceConn) Transmit(cmd []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused != nil {
		return nil, c.refused
	}
	emptyCertSlot := c.emptyCertSlot
	c.emptyCertSlot = 0
	versionAfterAbsent := c.versionAfterAbsent
	c.versionAfterAbsent = false
	// Inspect and send the same snapshot. Do not retain a caller-owned slice.
	if len(cmd) > 7+65535+2 {
		err := fmt.Errorf("%w: oversized APDU", ErrGuardRejected)
		if c.chain.remaining != 0 {
			c.poison(err)
		}
		return nil, err
	}
	cmd = bytes.Clone(cmd)
	p, ok := decodeDeviceCommand(cmd)
	var next deviceChain
	if ok && (p.ins == 0xdb || p.cla == 0x10 || c.chain.remaining != 0) {
		switch {
		case !c.verified || c.app != devicePIV:
			ok = false
		case c.chain.remaining == 0 && bytes.Equal(cmd, protectedObjectWriteCommand()):
			// Only the standalone Printed Information name fixture.
		case c.chain.remaining == 0 && emptyCertSlot != 0 && bytes.Equal(cmd, residentObjectCommand(emptyCertSlot)):
			// Only the exact certificate fixture immediately after an absent read.
		default:
			next, ok = p.fragment(c.chain)
		}
	} else if ok {
		ok = p.inspected(c, cmd) || versionAfterAbsent && string(cmd) == deviceVersionRead
	}
	if !ok {
		err := fmt.Errorf("%w: APDU header %x", ErrGuardRejected, cmd[:min(4, len(cmd))])
		if c.chain.remaining != 0 {
			c.poison(err)
		}
		return nil, err
	}
	resp, err := c.raw.Transmit(cmd)
	if err != nil {
		if c.verified && c.app == devicePIV && p.ins == pivtest.InsPutData && c.chain.remaining == 0 &&
			(bytes.Equal(cmd, fragileTriggerCommand("overwrite")) || bytes.Equal(cmd, fragileTriggerCommand("delete"))) {
			c.fragileVersionPending = true
		}
		return nil, c.poison(err)
	}
	if len(resp) < 2 {
		return nil, c.poison(errors.New("collect: truncated response status"))
	}
	sw := binary.BigEndian.Uint16(resp[len(resp)-2:])
	if c.verified && c.app == devicePIV && p.ins == pivtest.InsGetData && sw == pivtest.SWFileNotFound && len(resp) == 2 {
		for _, slot := range [...]byte{pivtest.SlotAuthentication, pivtest.SlotSignature, pivtest.SlotKeyManagement, pivtest.SlotCardAuthentication} {
			if bytes.Equal(cmd, idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, storageSelector(pivtest.SlotObjectID(slot)))) {
				c.emptyCertSlot = slot
				break
			}
		}
	}
	if c.serial != 0 && p.serialQuery(c.app) && sw == 0x9000 && (len(resp) != 6 || binary.BigEndian.Uint32(resp) != c.serial) {
		return nil, c.poison(fmt.Errorf("%w: card identity does not match serial %d", ErrGuardRejected, c.serial))
	}
	// The exclusive handle owns this card session. A non-successful chained
	// exchange leaves the firmware's input buffer uncertain. A fresh handle
	// must SELECT and identify before it can send another write.
	if (c.chain.remaining != 0 || next.remaining != 0) && p.cla == 0x10 && (sw != 0x9000 || len(resp) != 2) {
		c.poison(ErrGuardRejected)
	}
	c.chain = next
	if p.ins == 0xa4 {
		c.versionAfterAbsent = c.verified && c.app == devicePIV && string(cmd) == deviceAbsentSelect && len(resp) == 2 && sw == pivtest.SWFileNotFound
		c.app, c.selecting = "", ""
		if p.p1 == 4 && (p.p2 == 0 || p.p2 == 4) {
			c.selecting = deviceApplet(p.data)
		}
	} else if !p.getResponse() {
		c.selecting = ""
	}
	if c.selecting != "" && sw>>8 != 0x61 {
		if sw == 0x9000 {
			c.app = c.selecting
		}
		c.selecting = ""
	}
	return resp, nil
}
