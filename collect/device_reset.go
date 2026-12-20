package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// ResetPIV exhausts the disposable PIV PIN and PUK retries with fixed test
// inputs, then restores factory PIV credentials with a single PIV RESET. It
// accepts only a pinned collector backend and rechecks identity on a fresh
// exclusive handle. On any error the previous PIV state may be partially
// changed; there is no other reset command or fallback to a user credential.
func ResetPIV(b smartcard.Backend, reader string) error {
	return resetPIV(context.Background(), b, reader)
}

var errResetNotStarted = errors.New("reset canceled before consuming any retry")

func resetPIV(ctx context.Context, b smartcard.Backend, reader string) (err error) {
	if err := ctx.Err(); err != nil {
		return errors.Join(errResetNotStarted, err)
	}
	g, ok := b.(*deviceBackend)
	if !ok || g == nil {
		return fmt.Errorf("%w: ResetPIV requires a serial-pinned backend", ErrGuardRejected)
	}
	c, err := g.Connect(reader, smartcard.Exclusive)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close(smartcard.LeaveCard)) }()
	// Connect may have blocked identifying the serial or reading management
	// pages. Honor a cancellation on this verified handle, before consuming
	// the first retry. Once begun, finish the reset even if the caller cancels.
	if err := ctx.Err(); err != nil {
		return errors.Join(errResetNotStarted, err)
	}
	for _, ref := range []byte{0x80, 0x81} {
		if err := exhaustDeviceCredential(c.(*deviceConn), ref); err != nil {
			return err
		}
	}
	sw, err := resetDeviceStatus(c, []byte{0, 0xfb, 0, 0, 0})
	if err != nil {
		return err
	}
	if sw != 0x9000 {
		return fmt.Errorf("collect: PIV RESET: %w", pivtest.SWError(sw))
	}
	return nil
}

func resetDeviceStatus(c smartcard.Conn, cmd []byte) (uint16, error) {
	resp, err := c.Transmit(cmd)
	if err != nil {
		return 0, err
	}
	if len(resp) != 2 {
		err := errors.New("collect: reset operation returned unexpected response data")
		if len(resp) > 2 {
			sw := binary.BigEndian.Uint16(resp[len(resp)-2:])
			if sw != 0x9000 {
				return 0, fmt.Errorf("%w: %w", err, pivtest.SWError(sw))
			}
		}
		return 0, err
	}
	return binary.BigEndian.Uint16(resp), nil
}

func exhaustDeviceCredential(c *deviceConn, ref byte) error {
	// Retry counters can be as large as 255. A candidate might coincidentally
	// match once; then use the distinct alternate, never guess further values.
	candidate := "01020304"
	var last uint16
	for range 257 {
		cmd := []byte{0, 0x20, 0, ref, 8}
		cmd = append(cmd, candidate...)
		if ref == 0x81 {
			cmd[1], cmd[4] = 0x24, 16
			cmd = append(cmd, "23456789"...)
		}
		sw, err := resetDeviceStatus(c, cmd)
		if err != nil {
			return err
		}
		previous := last
		last = sw
		switch {
		case sw == 0x6983 || sw == 0x63c0:
			return nil
		case c.legacyRetries && sw == 0x6300 && previous == 0x6301:
			// 6300 alone can also be generic verification failure. Rely
			// on this encoding only after observing the last retry.
			return nil
		case c.legacyRetries && sw > 0x6300 && sw <= 0x630f:
			continue
		case sw&0xfff0 == 0x63c0:
			continue
		case candidate == "01020304" && (sw == 0x9000 || sw == 0x6985):
			candidate = "10203040"
		default:
			return fmt.Errorf("collect: blocking PIV reference %02x: %w", ref, pivtest.SWError(sw))
		}
	}
	return fmt.Errorf("collect: blocking PIV reference %02x exceeded retry limit; last %w", ref, pivtest.SWError(last))
}
