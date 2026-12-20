package fakeyk

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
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
	appletHSMAUTH
	appletOATH
)

var (
	aidPIV        = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	aidOTP        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	aidManagement = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	aidOpenPGP    = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	aidOATH       = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01}
	aidHSMAUTH    = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01}
	aidFIDO       = []byte{0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01}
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
		if ins == insReadConfig && p2 == 0x00 && len(data) == 0 && (c.fw.prerelease || c.fw.readConfig != nil) {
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
	case appletHSMAUTH:
		return nil, 0, notModeled("YubiHSM Auth application instruction %#02x", ins)
	case appletOATH:
		return nil, 0, notModeled("OATH application instruction %#02x", ins)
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
	case bytes.HasPrefix(aid, aidHSMAUTH) && c.fw.hsmauth == featureSupported:
		c.applet = appletHSMAUTH
		c.pivSession = pivSession{}
		// The YubiHSM Auth application answers with its version (tag 79).
		return encodeTLV(0x79, c.fw.reported()), swOK, nil
	case bytes.HasPrefix(aid, aidOATH) && c.fw.oath == featureSupported:
		c.applet = appletOATH
		c.pivSession = pivSession{}
		// The OATH application answers with its version (tag 79) and an
		// 8-byte device identifier (tag 71), which the fake derives from the
		// serial number.
		id := sha256.Sum256(be32(c.serial))
		return slices.Concat(encodeTLV(0x79, c.fw.reported()), encodeTLV(0x71, id[:8])), swOK, nil
	case bytes.HasPrefix(aid, aidOTP), bytes.HasPrefix(aid, aidNone),
		bytes.HasPrefix(aid, aidOpenPGP) && c.fw.openpgp == featureUnsupported,
		bytes.HasPrefix(aid, aidHSMAUTH) && c.fw.hsmauth == featureUnsupported,
		bytes.HasPrefix(aid, aidOATH) && c.fw.oath == featureUnsupported,
		bytes.HasPrefix(aid, aidFIDO) && c.fw.fido == featureUnsupported:
		if c.fw.failedSelectDeselects {
			c.applet = appletNone
			c.pivSession = pivSession{}
		}
		return nil, swFileNotFound, nil
	default:
		// Applications the firmware profile leaves unmodeled, and the FIDO
		// application even where it is available.
		return nil, 0, notModeled("SELECT of application %x", aid)
	}
}

// insReadConfig is the management applet instruction that returns a page of
// device info.
const insReadConfig = 0x1d

// deviceInfo returns a page of the management application's device
// information (READ CONFIG).
func (c *Card) deviceInfo(page byte) ([]byte, uint16, error) {
	if c.fw.prerelease {
		return c.prereleaseDeviceInfo(page)
	}
	rc := c.fw.readConfig
	if !rc.paged {
		// Single-page firmware answers pages 0 to 3 with the same device
		// information; later pages were not measured.
		if page > 3 {
			return nil, 0, notModeled("page %d of the device information", page)
		}
		return c.readConfigSinglePage(rc), swOK, nil
	}
	switch page {
	case 0:
		return c.readConfigPage0(rc), swOK, nil
	case 1:
		// Hardware (A.read_config) was measured only with factory
		// credentials, which report no FIPS-approved applications (tag 15),
		// so FIPS firmware fails closed once any of them changed.
		if c.fw.fips && !c.factoryCredentials() {
			return nil, 0, notModeled("READ CONFIG page 1 after a FIPS credential changed")
		}
		return c.readConfigPage1(rc), swOK, nil
	case 2, 3:
		// Page 0 announces only page 1 (tag 10 = 01); pages 2 and 3 are empty.
		return nil, swOK, nil
	default:
		return nil, 0, notModeled("page %d of the device information", page)
	}
}

// readConfigHead returns tags 01 to 08, which start the device information
// in both layouts.
func (c *Card) readConfigHead(rc *readConfigProfile) [][]byte {
	return [][]byte{
		encodeTLV(0x01, binary.BigEndian.AppendUint16(nil, rc.usbSupported)), // USB applications supported
		encodeTLV(0x03, binary.BigEndian.AppendUint16(nil, rc.usbEnabled)),   // USB applications enabled
		encodeTLV(0x02, be32(c.serial)),                                      // serial number
		encodeTLV(0x04, []byte{c.fw.formFactor}),                             // form factor
		encodeTLV(0x05, c.fw.reported()),                                     // firmware version
		encodeTLV(0x06, []byte{0x00, 0x00}),                                  // auto-eject timeout
		encodeTLV(0x07, []byte{0x0f}),                                        // challenge-response timeout
		encodeTLV(0x08, []byte{0x00}),                                        // device flags
	}
}

// readConfigSinglePage returns the only page of the device information, with
// the tags in the order a YubiKey 5.2.4 or 5.4.3 sends them: 38 bytes of
// TLVs, or 46 with the NFC tags.
func (c *Card) readConfigSinglePage(rc *readConfigProfile) []byte {
	tlvs := c.readConfigHead(rc)
	if rc.nfcSupported != 0 {
		tlvs = append(tlvs,
			encodeTLV(0x0d, binary.BigEndian.AppendUint16(nil, rc.nfcSupported)), // NFC applications supported
			encodeTLV(0x0e, binary.BigEndian.AppendUint16(nil, rc.nfcEnabled)),   // NFC applications enabled
		)
	}
	return deviceInfoPage(append(tlvs,
		encodeTLV(0x0a, []byte{0x00}), // configuration lock
		encodeTLV(0x0f, []byte{0x00}), // IAP detection
	)...)
}

// readConfigPage0 returns page 0 of the device information, with the tags in
// the order a YubiKey 5.7.4 sends them.
func (c *Card) readConfigPage0(rc *readConfigProfile) []byte {
	return deviceInfoPage(append(c.readConfigHead(rc),
		encodeTLV(0x0a, []byte{0x00}),             // configuration lock
		encodeTLV(0x0f, []byte{0x00}),             // IAP detection
		encodeTLV(0x20, []byte{0x00, 0x00, 0x00}), // fingerprint sensor version
		encodeTLV(0x21, []byte{0x00, 0x00, 0x00}), // STM version
		encodeTLV(0x10, []byte{0x01}),             // more data: page 1
	)...)
}

// readConfigPage1 returns page 1 of the device information.
func (c *Card) readConfigPage1(rc *readConfigProfile) []byte {
	var pinComplexity byte
	if c.fw.pinComplexity {
		pinComplexity = 0x01
	}
	return deviceInfoPage(
		encodeTLV(0x11, []byte{0x00, 0x00, 0x00, 0x00}),                     // free-form data
		encodeTLV(0x12, []byte{0x00}),                                       // HID initialization delay
		encodeTLV(0x13, []byte(rc.partNumber)),                              // part number
		encodeTLV(0x14, binary.BigEndian.AppendUint16(nil, rc.fipsCapable)), // FIPS-capable applications
		encodeTLV(0x15, []byte{0x00, 0x00}),                                 // FIPS-approved applications
		encodeTLV(0x16, []byte{pinComplexity}),                              // PIN complexity
		encodeTLV(0x17, []byte{0x00}),                                       // NFC restricted
		encodeTLV(0x18, []byte{0x00, 0x00}),                                 // reset-blocked applications
	)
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
