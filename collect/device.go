package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/hwtest"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"github.com/igloo22225/yubikey-piv-tests/smartcard/pcsc"
)

// DiscoverHardware identifies cards on all PC/SC readers. No PIN, challenge,
// or write command is sent. Selection can affect the volatile applet session.
// An unidentified card, unavailable reader, or duplicate identity fails the
// entire discovery; an empty list of readers produces an empty map.
func DiscoverHardware() (map[uint32]string, error) {
	if err := hwtest.CheckNoConflictingProcesses([]string{"yubikey-agent", "lugh", "scdaemon", "gpg-agent"}); err != nil {
		return nil, err
	}
	return discoverReaders(pcsc.Backend())
}

// OpenHardware selects one explicitly allowlisted, disposable device. The
// caller must already have obtained the operator's destructive confirmation.
// Every subsequent Connect re-identifies the card on its own exclusive handle.
func OpenHardware(serial uint32) (smartcard.Backend, string, error) {
	if serial == 0 {
		return nil, "", errors.New("collect: a positive target serial is required")
	}
	readers, err := DiscoverHardware()
	if err != nil {
		return nil, "", err
	}
	reader, ok := readers[serial]
	if !ok {
		return nil, "", fmt.Errorf("collect: no reader identified target serial %d", serial)
	}
	return guardForSource("hardware", pcsc.Backend(), reader, serial), reader, nil
}

func discoverReaders(b smartcard.Backend) (map[uint32]string, error) {
	readers, err := b.Readers()
	if err != nil {
		return nil, err
	}
	result := make(map[uint32]string, len(readers))
	seen := make(map[string]bool, len(readers))
	for _, reader := range readers {
		if !validReader(reader) || seen[reader] {
			return nil, fmt.Errorf("collect: invalid or duplicate reader %q", reader)
		}
		seen[reader] = true
		c, serial, err := identifyReader(b, reader, 0, false, nil)
		if err != nil {
			return nil, fmt.Errorf("collect: identifying reader %q: %w", reader, err)
		}
		if err := c.Close(smartcard.LeaveCard); err != nil {
			return nil, err
		}
		if other, ok := result[serial]; ok {
			return nil, fmt.Errorf("collect: duplicate serial %d on readers %q and %q", serial, other, reader)
		}
		result[serial] = reader
	}
	return result, nil
}

type deviceBackend struct {
	b        smartcard.Backend
	reader   string
	serial   uint32
	physical bool                  // explicitly hardware: cannot be downgraded by rewrapping
	fragile  *fragileReaderBinding // isolated G.3 only; nil for ordinary runs
}

// GuardBackend pins b to one reader and nonzero serial. Connections are
// exclusive, since PC/SC shared handles share applet and chaining state.
// Invalid guard parameters are rejected before opening any connection.
func GuardBackend(b smartcard.Backend, reader string, serial uint32) smartcard.Backend {
	return guardForSource("", b, reader, serial)
}

func guardForSource(source string, b smartcard.Backend, reader string, serial uint32) smartcard.Backend {
	physical := source == "hardware"
	if g, ok := b.(*deviceBackend); ok && g.reader == reader && g.serial == serial {
		if physical && !g.physical {
			return &deviceBackend{b: g.b, reader: reader, serial: serial, physical: true}
		}
		return g
	}
	return &deviceBackend{b: b, reader: reader, serial: serial, physical: physical}
}

func validReader(r string) bool { return r != "" && !strings.ContainsRune(r, '\x00') }

func (g *deviceBackend) valid() bool { return g.b != nil && validReader(g.reader) && g.serial != 0 }

func (g *deviceBackend) Readers() ([]string, error) {
	if !g.valid() {
		return nil, errors.New("collect: missing backend, exact reader name or target serial")
	}
	names, err := g.b.Readers()
	if err != nil || !slices.Contains(names, g.activeReaderName()) {
		return nil, err
	}
	return []string{g.reader}, nil
}

func (g *deviceBackend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	return g.connect(reader, mode, nil)
}

func (g *deviceBackend) connect(reader string, mode smartcard.ShareMode, sample *idleReopenSample) (smartcard.Conn, error) {
	if !g.valid() || reader != g.reader || mode != smartcard.Exclusive {
		return nil, fmt.Errorf("%w: exclusive connection to the pinned reader and serial required", ErrGuardRejected)
	}
	if g.fragile != nil {
		return g.fragileConnect(false)
	}
	c, _, err := identifyReader(g.b, g.reader, g.serial, g.physical, sample)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// An expected serial of zero means discovery only. Identification APDUs use
// the same transmit policy as probe commands, with writes still disabled.
func identifyReader(b smartcard.Backend, reader string, expected uint32, physical bool, sample *idleReopenSample) (admitted *deviceConn, serial uint32, err error) {
	raw, err := b.Connect(reader, smartcard.Exclusive)
	if err != nil {
		return nil, 0, err
	}
	c := &deviceConn{raw: raw, serial: expected}
	defer func() {
		if admitted == nil {
			err = errors.Join(err, c.Close(smartcard.LeaveCard))
		}
	}()
	serial, err = identifyPIV(c, sample)
	if err != nil {
		return nil, 0, err
	}
	if serial == 0 || expected != 0 && serial != expected {
		return nil, 0, fmt.Errorf("collect: serial %d does not identify target %d", serial, expected)
	}
	c.verified = expected != 0
	// The model check below may switch away from PIV, which itself can log
	// out the PIN. Only the fixed, empty status query may run at this point;
	// no caller receives this handle before all admission checks complete.
	var pinStatus []byte
	if c.verified && sample != nil {
		r, err := c.Transmit(idleStatusCommand())
		if err != nil {
			return nil, 0, fmt.Errorf("reading PIN status on reopen: %w", err)
		}
		sample.readAt = time.Now()
		pinStatus = bytes.Clone(r)
	}
	// Trust only the actual simulator or a sealed connection we identified
	// ourselves. Absence of CardInfo and a caller's "fake" source label are
	// never evidence that an arbitrary backend is safe to reset.
	c.simulated = reflect.TypeOf(b) == simulatedDeviceBackend
	if inner, ok := raw.(*deviceConn); ok {
		c.simulated = inner.simulated
	}
	if c.verified && (physical || !c.simulated) {
		if err := independentPIV(c); err != nil {
			return nil, 0, err
		}
	}
	if sample != nil {
		sample.response = pinStatus
	}
	return c, serial, nil
}

// fakeyk.NewBackend returns its implementation behind smartcard.Backend, so
// its concrete type cannot be named in a type assertion here.
var simulatedDeviceBackend = reflect.TypeOf(fakeyk.NewBackend())

// Device identity and configuration exchanges must finish on this handle.
// Bound both the number of response APDUs and the accumulated bytes.
func deviceRead(c *deviceConn, cmd []byte) ([]byte, uint16, error) {
	var data []byte
	for range 16 {
		resp, err := c.Transmit(cmd)
		if err != nil {
			return nil, 0, err
		}
		n := len(resp) - 2 // deviceConn checked the status bytes
		sw := binary.BigEndian.Uint16(resp[n:])
		if n > 4096-len(data) {
			return nil, 0, errors.New("collect: device info response too large")
		}
		data = append(data, resp[:n]...)
		if sw>>8 != 0x61 {
			return data, sw, nil
		}
		cmd = []byte{0, 0xc0, 0, 0, byte(sw)}
	}
	return nil, 0, errors.New("collect: device response exceeded continuation limit")
}

func selectDeviceApplet(c *deviceConn, aid string) error {
	cmd := append([]byte{0, 0xa4, 4, 0, byte(len(aid))}, aid...)
	_, sw, err := deviceRead(c, cmd)
	if err != nil {
		return err
	}
	if sw != 0x9000 {
		return fmt.Errorf("collect: SELECT %x: %w", aid, pivtest.SWError(sw))
	}
	return nil
}

func identifyPIV(c *deviceConn, sample *idleReopenSample) (uint32, error) {
	if err := selectDeviceApplet(c, devicePIV); err != nil {
		return 0, err
	}
	resp, err := c.Transmit([]byte{0, 0xf8, 0, 0, 0})
	if err != nil {
		return 0, err
	}
	if string(resp) == "\x6d\x00" { // pre-5.0: GET SERIAL lives in OTP
		if sample != nil {
			sample.viaOTP = true
		}
		if err := selectDeviceApplet(c, deviceOTPLegacy); err != nil {
			return 0, err
		}
		resp, err = c.Transmit([]byte{0, 1, 0x10, 0, 0})
		if err != nil {
			return 0, err
		}
		// A custom transport may reuse its receive buffer on SELECT below.
		resp = bytes.Clone(resp)
		if err := selectDeviceApplet(c, devicePIV); err != nil {
			return 0, err
		}
	}
	if len(resp) != 6 || string(resp[4:]) != "\x90\x00" {
		return 0, fmt.Errorf("collect: serial response: %d bytes, status %04x", len(resp)-2, binary.BigEndian.Uint16(resp[len(resp)-2:]))
	}
	return binary.BigEndian.Uint32(resp), nil
}
