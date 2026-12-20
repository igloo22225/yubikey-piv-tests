package collect

import (
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Bio multi-protocol devices may share credentials with FIDO, or require a
// device-wide reset. Do not even attempt to block a credential on them. A
// YubiKey 4 predates Bio; newer models must positively identify a non-Bio
// form factor in Management READ CONFIG. No management writes are permitted.
func independentPIV(c *deviceConn) error {
	v, err := c.Transmit([]byte{0, 0xfd, 0, 0, 0})
	if err != nil {
		return err
	}
	if len(v) != 5 || string(v[3:]) != "\x90\x00" {
		return fmt.Errorf("%w: no PIV firmware version", ErrGuardRejected)
	}
	if v[0] == 4 {
		c.legacyRetries = true
		return nil
	}
	if err := selectDeviceApplet(c, deviceManagement); err != nil {
		return err
	}
	var form, lastPage byte
	var sawBlocked bool
	for page := byte(0); page <= lastPage; page++ {
		data, sw, err := deviceRead(c, []byte{0, 0x1d, page, 0, 0})
		if err != nil {
			return err
		}
		if sw != 0x9000 {
			return fmt.Errorf("%w: reading management page %d: %w", ErrGuardRejected, page, pivtest.SWError(sw))
		}
		if len(data) < 1 || int(data[0]) != len(data)-1 {
			return fmt.Errorf("%w: incomplete management info page %d", ErrGuardRejected, page)
		}
		fields, err := pivtest.ParseTLVs(data[1:])
		if err != nil {
			return fmt.Errorf("%w: malformed management info", ErrGuardRejected)
		}
		var hasMore bool
		for _, f := range fields {
			switch f.Tag {
			case 0x04: // form factor (upper bits are flags)
				if form != 0 || len(f.Value) != 1 {
					return fmt.Errorf("%w: malformed or duplicate form factor", ErrGuardRejected)
				}
				form = f.Value[0] & 0x0f
				if f.Value[0]&0x30 != 0 || form < 1 || form > 5 {
					return fmt.Errorf("%w: Bio, unknown or ambiguous form factor", ErrGuardRejected)
				}
			case 0x10: // number of additional pages (older format: 1 for next)
				if hasMore || len(f.Value) != 1 || f.Value[0] > 3-page {
					return fmt.Errorf("%w: invalid management page continuation", ErrGuardRejected)
				}
				hasMore = true
				// Later pages may omit this field. Never shorten an earlier
				// announcement: reset capabilities may be on the last page.
				lastPage = max(lastPage, page+f.Value[0])
			case 0x18: // blocked applet-reset capabilities
				if sawBlocked || len(f.Value) == 0 || len(f.Value) > 2 {
					return fmt.Errorf("%w: malformed or duplicate reset capability mask", ErrGuardRejected)
				}
				sawBlocked = true
				var blocked uint16
				for _, octet := range f.Value {
					blocked = blocked<<8 | uint16(octet)
				}
				// Only known, non-PIV capability bits: OTP, U2F, OpenPGP,
				// OATH, HSM Auth and FIDO2. Unknown blockers fail closed.
				const knownNonPIV = 0x01 | 0x02 | 0x08 | 0x20 | 0x100 | 0x200
				if blocked&^knownNonPIV != 0 {
					return fmt.Errorf("%w: independent PIV reset not available", ErrGuardRejected)
				}
			}
		}
	}
	if form == 0 {
		return fmt.Errorf("%w: device did not identify a supported form factor", ErrGuardRejected)
	}
	return selectDeviceApplet(c, devicePIV)
}
