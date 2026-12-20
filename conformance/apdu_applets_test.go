package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// shortAPDU returns a short command APDU with CLA 00, data, and no Le.
func shortAPDU(ins, p1, p2 byte, data []byte) []byte {
	return append([]byte{0x00, ins, p1, p2, byte(len(data))}, data...)
}

// measuredFirmwares are the firmware profiles modeled on hardware reports
// (testdata/hardware): 5.2.4, 5.4.2 FIPS, 5.4.3 FIPS, 5.7.4, and 5.7.4 FIPS.
var measuredFirmwares = []*fakeyk.Firmware{
	fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS, fakeyk.Firmware574, fakeyk.Firmware574FIPS,
}

// measured574 are the firmware profiles modeled on the 5.7.4 hardware reports
// (testdata/hardware/5.7.4.json and 5.7.4-fips.json).
var measured574 = []*fakeyk.Firmware{fakeyk.Firmware574, fakeyk.Firmware574FIPS}

// measuredFraming reports whether fw models the APDU framing and parameter
// validation measured on hardware (Firmware.framing in fakeyk): extended
// APDUs, short Le truncation with 61xx, GET RESPONSE without a pending
// response or with nonzero P1/P2, and invalid SELECT, GET DATA, and GET
// METADATA parameters and references. Every measured profile does; legacy
// firmware fails closed with fakeyk.ErrNotModeled in those cases.
func measuredFraming(fw *fakeyk.Firmware) bool {
	return slices.Contains(measuredFirmwares, fw)
}

// TestAPDUFraming checks command and response APDU framing on every measured
// firmware: short and extended lengths, Le truncation with 61xx, command
// chaining, GET RESPONSE, and SELECT PIV with an FCP request (P2=04) or
// invalid P1 or P2, as measured on each key (B and A.select.piv_* probes).
func TestAPDUFraming(t *testing.T) {
	discovery := []byte{
		0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10,
		0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x40, 0x00,
	}
	getVersion := func(le byte) []byte {
		return []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, le}
	}
	getDiscovery := func(le byte) []byte {
		return []byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x03, 0x5c, 0x01, 0x7e, le}
	}
	getResponse := func(p1, p2, le byte) []byte {
		return []byte{0x00, pivtest.InsGetResponse, p1, p2, le}
	}
	selectPIV := func(p1, p2 byte) []byte { return shortAPDU(pivtest.InsSelect, p1, p2, pivtest.AIDPIV) }

	type exchange struct {
		cmd  []byte
		data []byte
		sw   uint16
	}
	for _, fw := range measuredFirmwares {
		v := fw.Version()
		version := []byte{byte(v.Major), byte(v.Minor), byte(v.Patch)}
		tests := []struct {
			name      string
			exchanges []exchange
		}{
			{"Case1", []exchange{
				{[]byte{0x00, pivtest.InsGetVersion, 0x00, 0x00}, version, pivtest.SWOK},
			}},
			{"Case2FullLe", []exchange{
				{getVersion(0x00), version, pivtest.SWOK},
				{getVersion(0x40), version, pivtest.SWOK},
			}},
			{"Case2ShortLe", []exchange{
				{getVersion(0x01), version[:1], 0x6102},
				{getResponse(0x00, 0x00, 0x02), version[1:], pivtest.SWOK},
			}},
			{"Case4ShortLe", []exchange{
				{getDiscovery(0x01), discovery[:1], 0x6113},
				{getResponse(0x00, 0x00, 0x13), discovery[1:], pivtest.SWOK},
				{getDiscovery(0x03), discovery[:3], 0x6111},
				{getResponse(0x00, 0x00, 0x11), discovery[3:], pivtest.SWOK},
			}},
			{"Case2Extended", []exchange{
				{[]byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x00, 0x01, 0x00}, version, pivtest.SWOK},
			}},
			{"Case4Extended", []exchange{
				{[]byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x00, 0x00, 0x03, 0x5c, 0x01, 0x7e, 0x01, 0x00}, discovery, pivtest.SWOK},
			}},
			{"CommandChaining", []exchange{
				{[]byte{0x10, pivtest.InsGetData, 0x3f, 0xff, 0x02, 0x5c, 0x01}, nil, pivtest.SWOK},
				{[]byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x01, 0x7e}, discovery, pivtest.SWOK},
			}},
			{"GetResponseIdle", []exchange{
				{getResponse(0x00, 0x00, 0x00), nil, pivtest.SWIncorrectData},
			}},
			{"GetResponseIgnoresP1P2", []exchange{
				{getDiscovery(0x01), discovery[:1], 0x6113},
				{getResponse(0x01, 0x00, 0x00), discovery[1:], pivtest.SWOK},
				{getDiscovery(0x01), discovery[:1], 0x6113},
				{getResponse(0x00, 0x01, 0x00), discovery[1:], pivtest.SWOK},
			}},
			{"GetResponseAfterOtherCommand", []exchange{
				{getDiscovery(0x01), discovery[:1], 0x6113},
				{getVersion(0x00), version, pivtest.SWOK},
				{getResponse(0x00, 0x00, 0x00), nil, pivtest.SWIncorrectData},
			}},
			// SELECT PIV with an FCP request (P2=04), and with invalid P1 and
			// P2, keeps PIV selected.
			{"SelectParameters", []exchange{
				{selectPIV(0x04, 0x04), nil, pivtest.SWInsNotSupported},
				{selectPIV(0x7f, 0x00), nil, pivtest.SWInsNotSupported},
				{selectPIV(0x04, 0xff), nil, pivtest.SWInsNotSupported},
				{getVersion(0x00), version, pivtest.SWOK},
			}},
		}
		for _, tt := range tests {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).connect(t)
				for _, ex := range tt.exchanges {
					data, sw, err := yk.RawTransmit(ex.cmd)
					if err != nil || sw != ex.sw || !bytes.Equal(data, ex.data) {
						t.Fatalf("%x = %x, SW %04x, %v, want %x, SW %04x", ex.cmd, data, sw, err, ex.data, ex.sw)
					}
				}
			})
		}
	}
}

// TestAPDUFramingUnmeasured checks that firmware without measured APDU
// framing fails closed on the framing that TestAPDUFraming checks.
func TestAPDUFramingUnmeasured(t *testing.T) {
	selectPIV := func(p1, p2 byte) []byte { return shortAPDU(pivtest.InsSelect, p1, p2, pivtest.AIDPIV) }
	for _, tc := range []struct {
		name string
		cmd  []byte
	}{
		{"Case2Extended", []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x00, 0x01, 0x00}},
		{"Case4Extended", []byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x00, 0x00, 0x03, 0x5c, 0x01, 0x7e, 0x01, 0x00}},
		{"Case2ShortLe", []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x01}},
		{"GetResponseIdle", []byte{0x00, pivtest.InsGetResponse, 0x00, 0x00, 0x00}},
		{"SelectFCP", selectPIV(0x04, 0x04)},
		{"SelectInvalidP1", selectPIV(0x7f, 0x00)},
		{"SelectInvalidP2", selectPIV(0x04, 0xff)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yk := fakeTarget(t, fakeyk.Firmware571, 12345678, fakeyk.PCSCProfileMacOS).connect(t)
			if data, sw, err := yk.RawTransmit(tc.cmd); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("%x on %v = %x, SW %04x, %v, want ErrNotModeled", tc.cmd, fakeyk.Firmware571, data, sw, err)
			}
		})
	}
}

// TestAppletSelectAndReadConfig checks the YubiHSM Auth, OATH, and FIDO
// applications, and the paged management application's device information
// (READ CONFIG) on firmware 5.7.4 and 5.7.4 FIPS. The single-page READ CONFIG
// of 5.2.4 and 5.4 is compared with their hardware reports
// (parityReadConfig).
func TestAppletSelectAndReadConfig(t *testing.T) {
	for _, dev := range []deviceInfo574{
		// A YubiKey 5C: USB-C keychain.
		{fakeyk.Firmware574, []byte{0x03, 0x3f}, []byte{0x03, 0x1e}, 0x03, []byte{0x00, 0x00}, 0x00},
		// A YubiKey 5C Nano FIPS: USB-C nano with the FIPS bit (80), and
		// without U2F (02) among its USB applications.
		{fakeyk.Firmware574FIPS, []byte{0x03, 0x3d}, []byte{0x03, 0x1c}, 0x84, []byte{0x00, 0x1f}, 0x01},
	} {
		t.Run(dev.fw.String(), func(t *testing.T) { testAppletSelectAndReadConfig(t, dev) })
	}
}

// deviceInfo574 is the READ CONFIG device information that differs between
// the measured 5.7.4 keys.
type deviceInfo574 struct {
	fw                       *fakeyk.Firmware
	usbSupported, usbEnabled []byte // tags 01 and 03
	formFactor               byte   // tag 04
	fipsCapable              []byte // tag 14
	pinComplexity            byte   // tag 16
}

func testAppletSelectAndReadConfig(t *testing.T, dev deviceInfo574) {
	const serial = 12345678
	open := func(t *testing.T) *pivtest.Conn {
		t.Helper()
		return fakeTarget(t, dev.fw, serial, fakeyk.PCSCProfileMacOS).connect(t)
	}

	t.Run("SelectApplications", func(t *testing.T) {
		yk := open(t)
		for _, tt := range []struct {
			name string
			aid  []byte
			data []byte
			sw   uint16
		}{
			// The YubiHSM Auth application answers with its version (tag 79).
			{"YubiHSM Auth", pivtest.AIDHSMAUTH, []byte{0x79, 0x03, 0x05, 0x07, 0x04}, pivtest.SWOK},
			// OATH is disabled over USB on the measured keys (absent from the
			// enabled masks 031E and 031C). FIDO is enabled over USB, but the
			// CCID interface does not expose it, so its SELECT fails all the
			// same.
			{"OATH", pivtest.AIDOATH, nil, pivtest.SWFileNotFound},
			{"FIDO", pivtest.AIDFIDO, nil, pivtest.SWFileNotFound},
		} {
			if data, sw, err := yk.SelectApplet(tt.aid); err != nil || sw != tt.sw || !bytes.Equal(data, tt.data) {
				t.Errorf("SELECT %s = %x, SW %04x, %v, want %x, SW %04x", tt.name, data, sw, err, tt.data, tt.sw)
			}
		}
	})

	t.Run("ReadConfig", func(t *testing.T) {
		yk := open(t)
		if _, err := yk.SelectManagement(); err != nil {
			t.Fatal(err)
		}
		pages := []struct {
			page byte
			size int // including the leading length byte
			want []pivtest.TLV
		}{
			{0, 52, []pivtest.TLV{
				{Tag: 0x01, Value: dev.usbSupported},                           // USB applications supported
				{Tag: 0x03, Value: dev.usbEnabled},                             // USB applications enabled
				{Tag: 0x02, Value: binary.BigEndian.AppendUint32(nil, serial)}, // serial number
				{Tag: 0x04, Value: []byte{dev.formFactor}},                     // form factor
				{Tag: 0x05, Value: []byte{0x05, 0x07, 0x04}},                   // firmware version
				{Tag: 0x06, Value: []byte{0x00, 0x00}},                         // auto-eject timeout
				{Tag: 0x07, Value: []byte{0x0f}},                               // challenge-response timeout
				{Tag: 0x08, Value: []byte{0x00}},                               // device flags
				{Tag: 0x0a, Value: []byte{0x00}},                               // configuration lock
				{Tag: 0x0f, Value: []byte{0x00}},                               // IAP detection
				{Tag: 0x20, Value: []byte{0x00, 0x00, 0x00}},                   // fingerprint sensor version
				{Tag: 0x21, Value: []byte{0x00, 0x00, 0x00}},                   // STM version
				{Tag: 0x10, Value: []byte{0x01}},                               // more data: page 1
			}},
			{1, 42, []pivtest.TLV{
				{Tag: 0x11, Value: []byte{0x00, 0x00, 0x00, 0x00}}, // free-form data
				{Tag: 0x12, Value: []byte{0x00}},                   // HID initialization delay
				{Tag: 0x13, Value: []byte("78CLUFX5000P")},         // part number
				{Tag: 0x14, Value: dev.fipsCapable},                // FIPS-capable applications
				{Tag: 0x15, Value: []byte{0x00, 0x00}},             // FIPS-approved applications
				{Tag: 0x16, Value: []byte{dev.pinComplexity}},      // PIN complexity
				{Tag: 0x17, Value: []byte{0x00}},                   // NFC restricted
				{Tag: 0x18, Value: []byte{0x00, 0x00}},             // reset-blocked applications
			}},
			// Pages 2 and 3 are not announced and return no data.
			{2, 0, nil},
			{3, 0, nil},
		}
		equalTLV := func(a, b pivtest.TLV) bool { return a.Tag == b.Tag && bytes.Equal(a.Value, b.Value) }
		for _, p := range pages {
			data, sw, err := yk.ReadConfig(p.page)
			if err != nil || sw != pivtest.SWOK || len(data) != p.size {
				t.Errorf("READ CONFIG page %d = %x, SW %04x, %v, want %d bytes, SW 9000", p.page, data, sw, err, p.size)
				continue
			}
			if p.size == 0 {
				continue
			}
			if int(data[0]) != len(data)-1 {
				t.Errorf("READ CONFIG page %d = %x, want a leading length byte of %02x", p.page, data, len(data)-1)
				continue
			}
			got, err := pivtest.ParseTLVs(data[1:])
			if err != nil || !slices.EqualFunc(got, p.want, equalTLV) {
				t.Errorf("READ CONFIG page %d = %x (%v), want TLVs %x", p.page, got, err, p.want)
			}
		}
	})

	if dev.fw.FIPS() {
		// Hardware reported the FIPS-approved applications (page 1, tag 15)
		// only with the factory credentials, so page 1 fails closed once any
		// of them changed. Page 0 holds no FIPS approval and stays readable.
		for _, tc := range []struct {
			name          string
			pin, puk, key bool
		}{
			{"PINChanged", true, false, false},
			{"PINAndPUKChanged", true, true, false},
			{"ManagementKeyChanged", false, false, true},
			{"CredentialsChanged", true, true, true},
		} {
			t.Run("ReadConfigWith"+tc.name, func(t *testing.T) {
				yk := fakeTarget(t, dev.fw, serial, fakeyk.PCSCProfileMacOS).open(t)
				if tc.pin {
					if err := yk.ChangePIN(pivtest.DefaultPIN, testPIN); err != nil {
						t.Fatal(err)
					}
				}
				if tc.puk {
					if err := yk.ChangePUK(pivtest.DefaultPUK, testPIN); err != nil {
						t.Fatal(err)
					}
				}
				if tc.key {
					if err := yk.SetMgmtKey(pivtest.DefaultMgmtKey, testKey); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := yk.SelectManagement(); err != nil {
					t.Fatal(err)
				}
				if data, sw, err := yk.ReadConfig(0); err != nil || sw != pivtest.SWOK || len(data) != 52 {
					t.Errorf("READ CONFIG page 0 = %x, SW %04x, %v, want 52 bytes, SW 9000", data, sw, err)
				}
				if data, sw, err := yk.ReadConfig(1); !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("READ CONFIG page 1 = %x, SW %04x, %v, want ErrNotModeled", data, sw, err)
				}
			})
		}
	}
}
