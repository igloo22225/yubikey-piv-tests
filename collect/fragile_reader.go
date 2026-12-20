package collect

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/igloo22225/yubikey-piv-tests/hwtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

type fragileReaderBinding struct {
	device DeviceInfo
	run    RunInfo
	active atomic.Pointer[string]
}

// PC/SC can assign a different two-digit instance number to the same USB
// reader when it re-enumerates. Neither its model prefix nor its slot changes.
// Name matching selects a candidate; it never authorizes a device operation.
func sameFragileReader(a, b string) bool {
	if a == b {
		return validReader(a)
	}
	if !validReader(a) || !validReader(b) || len(a) != len(b) || len(a) < 7 {
		return false
	}
	n := len(a) - 5
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	return a[n-1] == ' ' && a[n+2] == ' ' && a[:n] == b[:n] && a[n+2:] == b[n+2:] &&
		isDigit(a[n]) && isDigit(a[n+1]) && isDigit(b[n]) && isDigit(b[n+1]) && isDigit(a[n+3]) && isDigit(a[n+4])
}

// BindFragileHardware keeps the checkpoint's original reader as its logical
// name. The freshly inspected reader must already have passed unique-serial,
// firmware, FIPS and transport checks. Normal runs keep strict name equality.
func BindFragileHardware(b smartcard.Backend, expected, inspected *Report) (smartcard.Backend, error) {
	g, ok := b.(*deviceBackend)
	if !ok || !g.physical || expected == nil || inspected == nil || expected.Source != "hardware" || inspected.Source != "hardware" ||
		inspected.Redacted || g.serial != inspected.Device.Serial || g.reader != inspected.Device.Reader || !sameFragileReader(expected.Device.Reader, g.reader) {
		return nil, errors.New("isolated reader or hardware identity mismatch")
	}
	identity := inspected.Device
	identity.Reader = expected.Device.Reader // retain the run's original name after checking the PC/SC instance change above
	if err := expected.CheckDevice("hardware", identity); err != nil {
		return nil, errors.New("isolated checkpoint identity, reader, build or runtime mismatch")
	}
	old, now := expected.Runs[expected.RunID], inspected.Runs[inspected.RunID]
	if old.ATRHex == "" || old.Protocol == "" || old.StackVersion == "" || old.Backend != "pcsc" || old.ATRHex != now.ATRHex || old.Protocol != now.Protocol || old.StackVersion != now.StackVersion {
		return nil, errors.New("isolated checkpoint transport mismatch")
	}
	f := &fragileReaderBinding{device: expected.Device, run: old}
	actual := g.reader
	f.active.Store(&actual)
	return &deviceBackend{b: g.b, reader: expected.Device.Reader, serial: g.serial, physical: true, fragile: f}, nil
}

func (g *deviceBackend) activeReaderName() string {
	if g.fragile == nil {
		return g.reader
	}
	return *g.fragile.active.Load()
}

func (g *deviceBackend) fragileReconnect() (smartcard.Conn, error) {
	if g.fragile != nil {
		return g.fragileConnect(true)
	}
	return g.Connect(g.reader, smartcard.Exclusive)
}

func (g *deviceBackend) fragileConnect(afterDisruption bool) (smartcard.Conn, error) {
	names, err := g.b.Readers()
	if err != nil {
		return nil, err
	}
	last := g.activeReaderName()
	name := last
	if !slices.Contains(names, last) {
		name = ""
		for _, candidate := range names {
			if sameFragileReader(g.reader, candidate) {
				if name != "" {
					return nil, fmt.Errorf("%w: ambiguous re-enumerated reader", ErrGuardRejected)
				}
				name = candidate
			}
		}
		if name == "" {
			// Ask PC/SC for the original name so its observed error, not
			// a synthetic code for an empty listing, appears in the trace.
			name = last
		}
	}
	c, _, err := identifyReader(g.b, name, g.serial, true, nil)
	if err != nil {
		return nil, err
	}
	if afterDisruption || name != last {
		if err := g.fragile.verifyRebound(c); err != nil {
			return nil, errors.Join(err, c.Close(smartcard.LeaveCard))
		}
	}
	if name != last {
		g.fragile.active.Store(&name)
	}
	return c, nil
}

func (f *fragileReaderBinding) verifyRebound(c *deviceConn) error {
	fw, fips, err := hwtest.ReadProfile(c)
	if err != nil {
		return err
	}
	info, err := c.CardInfo()
	if err != nil {
		return err
	}
	stack := info.Stack
	if info.BuildVersion != "" {
		stack += " (headers " + info.BuildVersion + ")"
	}
	if fw != f.device.Firmware || fips != f.device.FIPS || hex.EncodeToString(info.ATR) != f.run.ATRHex || info.Protocol != f.run.Protocol || stack != f.run.StackVersion {
		return fmt.Errorf("%w: firmware, FIPS or transport changed on reader re-enumeration", ErrGuardRejected)
	}
	return nil
}
