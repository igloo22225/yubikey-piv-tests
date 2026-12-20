package hwtest

import (
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// profileConn answers the commands ReadProfile sends: GET VERSION, management
// device info page 1, and an absent attestation certificate.
type profileConn struct {
	smartcard.Conn
	version, qualifier []byte
}

func (c profileConn) Transmit(cmd []byte) ([]byte, error) {
	ok := []byte{0x90, 0x00}
	switch cmd[1] {
	case insSelect:
		return ok, nil
	case insGetVersion:
		return slices.Concat(c.version, ok), nil
	case insReadConfig:
		info := slices.Concat([]byte{0x19, byte(len(c.qualifier))}, c.qualifier)
		return slices.Concat([]byte{byte(len(info))}, info, ok), nil
	case insGetData:
		return []byte{0x6a, 0x82}, nil
	}
	return []byte{0x6d, 0x00}, nil
}

func TestReadProfile(t *testing.T) {
	version := []byte{0x01, 0x03, 6, 0, 0}
	beta := []byte{0x02, 0x01, 0x01}
	iteration := []byte{0x03, 0x04, 0, 0, 0, 1}
	for _, tc := range []struct {
		name               string
		version, qualifier []byte
		want               string // empty means ReadProfile must fail
	}{
		{"GA", []byte{5, 7, 1}, nil, "5.7.1"},
		{"beta", []byte{0, 0, 1}, slices.Concat(version, beta, iteration), "6.0.0-beta.1"},
		{"unknown release type", []byte{0, 0, 1}, slices.Concat(version, []byte{0x02, 0x01, 0x07}, iteration),
			"6.0.0-qualifier.0103060000020107030400000001"},
		{"conflicting release types", []byte{0, 0, 1}, slices.Concat(version, beta, iteration, []byte{0x02, 0x01, 0x07}), ""},
		{"conflicting iterations", []byte{0, 0, 1}, slices.Concat(version, beta, iteration, []byte{0x03, 0x04, 0, 0, 0, 2}), ""},
		{"trailing bytes", []byte{0, 0, 1}, slices.Concat(version, beta, iteration, []byte{0x03}), ""},
		{"short iteration", []byte{0, 0, 1}, slices.Concat(version, beta, []byte{0x03, 0x02, 0, 1}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, fips, err := ReadProfile(profileConn{version: tc.version, qualifier: tc.qualifier})
			if tc.want == "" {
				if err == nil {
					t.Fatalf("ReadProfile = %q, want error", got)
				}
				return
			}
			if err != nil || got != tc.want || fips {
				t.Fatalf("ReadProfile = %q, %v, %v; want %q, false, nil", got, fips, err, tc.want)
			}
		})
	}
}

type endlessResponse struct {
	smartcard.Conn
	frames, chunk int
}

func (c *endlessResponse) Transmit([]byte) ([]byte, error) {
	c.frames++
	b := make([]byte, c.chunk+2)
	b[c.chunk] = 0x61
	return b, nil
}

// transmit must stop an endless 0x61 chain at the continuation budget and
// reject data beyond the 65536-byte extended Le, before requesting more.
func TestTransmitContinuationBudgets(t *testing.T) {
	for _, tc := range []struct{ chunk, frames int }{
		{1, 513},   // initial frame + 512 continuations
		{32768, 3}, // third frame would exceed 65536 bytes
		{65537, 1}, // initial frame alone exceeds the limit
	} {
		c := &endlessResponse{chunk: tc.chunk}
		if _, _, err := transmit(c, cmdSelectPIV); err == nil || c.frames != tc.frames {
			t.Errorf("chunk=%d: frames=%d err=%v; want %d frames and an error", tc.chunk, c.frames, err, tc.frames)
		}
	}
}
