package fakeyk

import (
	"bytes"
	"fmt"
	"slices"
)

type applet int

const (
	appletNone applet = iota
	appletPIV
	appletOTP
	appletManagement
	appletOpenPGP
)

var (
	aidPIV        = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	aidOTP        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	aidManagement = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	aidOpenPGP    = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	// aidNone is an unknown AID that returns SW 6A82 on real hardware,
	// exercising failedSelectDeselects.
	aidNone = []byte{0xa0, 0x00, 0x00, 0x03, 0x09}

	// defaultOTPSelectTail is the OTP status that follows the version in the
	// SELECT OTP response unless Firmware.otpSelectTail overrides it.
	defaultOTPSelectTail = []byte{0x01, 0x05, 0x00, 0x05, 0x0f, 0x00, 0x00}
)

func (c *Card) dispatch(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if ins == insSelect {
		return c.selectApplet(p1, p2, data)
	}
	switch c.applet {
	case appletPIV:
		return c.piv(ins, p1, p2, data)
	case appletOTP:
		switch {
		case ins == 0x01 && p1 == 0x10 && len(data) == 0:
			return be32(c.serial), swOK, nil
		case ins == insVerify, ins == insGenerate:
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("OTP application instruction %#02x %#02x", ins, p1)
	case appletManagement:
		if ins == insReadConfig && p2 == 0x00 && len(data) == 0 && (c.fw.prerelease || c.fw.readConfig != readConfigUnmodeled) {
			return c.deviceInfo(p1)
		}
		if ins == insVerify || ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("management application instruction %#02x", ins)
	case appletOpenPGP:
		if ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		// OpenPGP uses different VERIFY key references than PIV, so PIV's empty
		// VERIFY (P2=0x80) returns 6B00 (wrong P1/P2).
		if ins == insVerify && p1 == 0x00 && p2 == 0x80 && len(data) == 0 {
			return nil, 0x6b00, nil
		}
		return nil, 0, notModeled("OpenPGP application instruction %#02x", ins)
	default:
		if ins == insVerify || ins == insGenerate || ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("instruction %#02x with no application selected", ins)
	}
}

func (c *Card) selectApplet(p1, p2 byte, aid []byte) ([]byte, uint16, error) {
	// Like every PIV command, SELECT consumes a pending one-way management
	// key challenge (see pivCommand), even when it keeps the PIV session.
	c.oneWayChallenge = nil
	// With Firmware.framing, hardware selects only by application identifier
	// (P1=04, P2=00) and rejects any other parameters, including a request
	// for FCP, with SW 6D00.
	if p1 != 0x04 || p2 != 0x00 {
		return c.framingStatus(swInsNotSupported, "SELECT with parameters %#02x %#02x", p1, p2)
	}
	switch {
	case bytes.HasPrefix(aid, aidPIV):
		switch {
		case c.applet != appletPIV || c.fw.selectForgets:
			c.pivSession = pivSession{}
		case c.fw.commandsAgePIN && c.pinAge == pinFresh:
			// Re-selecting PIV keeps PIN and management key authentication
			// (P.reselect), and PINPolicyAlways needs VERIFY immediately before
			// the key (P.pin_always_intervening), but hardware measured the two
			// separately, never VERIFY, SELECT PIV, and a PINPolicyAlways key,
			// so that sequence fails closed.
			c.pinAge = pinUnknown
		}
		c.applet = appletPIV
		return []byte{
			0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
			0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
		}, swOK, nil
	case bytes.HasPrefix(aid, aidOTP) && c.fw.otp:
		c.applet = appletOTP
		c.pivSession = pivSession{}
		// Trailing bytes are the OTP slot status (see Firmware.otpSelectTail).
		tail := c.fw.otpSelectTail
		if len(tail) == 0 {
			tail = defaultOTPSelectTail
		}
		return slices.Concat(c.fw.reported(), tail), swOK, nil
	case bytes.HasPrefix(aid, aidManagement):
		c.applet = appletManagement
		c.pivSession = pivSession{}
		v := c.fw.reported()
		return fmt.Appendf(nil, "Virtual mgr - FW version %d.%d.%d", v[0], v[1], v[2]), swOK, nil
	case bytes.HasPrefix(aid, aidOpenPGP) && c.fw.openpgp == featureSupported:
		c.applet = appletOpenPGP
		c.pivSession = pivSession{}
		return nil, swOK, nil
	case bytes.HasPrefix(aid, aidOTP), bytes.HasPrefix(aid, aidNone),
		bytes.HasPrefix(aid, aidOpenPGP) && c.fw.openpgp == featureUnsupported:
		if c.fw.failedSelectDeselects {
			c.applet = appletNone
			c.pivSession = pivSession{}
		}
		return nil, swFileNotFound, nil
	default:
		// Applications the firmware profile leaves unmodeled, and non-PIV
		// applications that the fake does not model at all.
		return nil, 0, notModeled("SELECT of application %x", aid)
	}
}

// insReadConfig is the management applet instruction that returns a page of
// device info.
const insReadConfig = 0x1d

// deviceInfo returns a page of the management application's device
// information (READ CONFIG), with only the fields that matter to PIV (see
// readConfigLayout). Hardware pages hold these fields among others, so
// hwtest.Compare accepts a fake page whose TLVs all appear in the key's.
func (c *Card) deviceInfo(page byte) ([]byte, uint16, error) {
	if c.fw.prerelease {
		return c.prereleaseDeviceInfo(page)
	}
	if c.fw.readConfig == readConfigSinglePage {
		// Single-page firmware answers pages 0 to 3 with the same device
		// information; later pages were not measured.
		if page > 3 {
			return nil, 0, notModeled("page %d of the device information", page)
		}
		return deviceInfoPage(c.readConfigIdentity()...), swOK, nil
	}
	switch page {
	case 0:
		return deviceInfoPage(append(c.readConfigIdentity(),
			encodeTLV(0x10, []byte{0x01}), // more data: page 1
		)...), swOK, nil
	case 1:
		// Hardware (A.read_config) was measured only with factory
		// credentials, which report no FIPS-approved applications (tag 15),
		// so FIPS firmware fails closed once any of them changed.
		if c.fw.fips && !c.factoryCredentials() {
			return nil, 0, notModeled("READ CONFIG page 1 after a FIPS credential changed")
		}
		var pinComplexity byte
		if c.fw.pinComplexity {
			pinComplexity = 0x01
		}
		return deviceInfoPage(
			encodeTLV(0x15, []byte{0x00, 0x00}),    // FIPS-approved applications
			encodeTLV(0x16, []byte{pinComplexity}), // PIN complexity
			encodeTLV(0x18, []byte{0x00, 0x00}),    // reset-blocked applications
		), swOK, nil
	case 2, 3:
		// Page 0 announces only page 1 (tag 10 = 01); pages 2 and 3 are empty.
		return nil, swOK, nil
	default:
		return nil, 0, notModeled("page %d of the device information", page)
	}
}

// readConfigIdentity returns the fields that start the device information in
// both layouts, in hardware order: the serial number, form factor, and
// firmware version.
func (c *Card) readConfigIdentity() [][]byte {
	return [][]byte{
		encodeTLV(0x02, be32(c.serial)),          // serial number
		encodeTLV(0x04, []byte{c.fw.formFactor}), // form factor
		encodeTLV(0x05, c.fw.reported()),         // firmware version
	}
}

// prereleaseDeviceInfo returns a page of management device info for
// pre-release firmware. Page 0 advertises 3 additional pages; page 1 contains
// the version qualifier TLV (version, release type, and iteration). Other
// fields and pages 2–3 are not modeled.
func (c *Card) prereleaseDeviceInfo(page byte) ([]byte, uint16, error) {
	switch page {
	case 0:
		return deviceInfoPage(
			encodeTLV(0x02, be32(c.serial)),
			encodeTLV(0x05, c.fw.reported()),
			encodeTLV(0x10, []byte{3}),
		), swOK, nil
	case 1:
		const beta = 1
		qualifier := slices.Concat(
			encodeTLV(0x01, c.fw.version[:]),
			encodeTLV(0x02, []byte{beta}),
			encodeTLV(0x03, be32(1)),
		)
		return deviceInfoPage(encodeTLV(0x19, qualifier)), swOK, nil
	default:
		return nil, 0, notModeled("page %d of the device information", page)
	}
}

// deviceInfoPage concatenates TLVs into a page of device information, which
// starts with a byte holding the length of the TLVs.
func deviceInfoPage(tlvs ...[]byte) []byte {
	info := slices.Concat(tlvs...)
	return append([]byte{byte(len(info))}, info...)
}
