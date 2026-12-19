//go:build !((hardware || pcsc) && cgo && (linux || darwin))

package pcsc

import (
	"errors"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

var errUnsupported = errors.New("smartcard/pcsc: PC/SC backend disabled; build with -tags pcsc (or -tags hardware) and cgo on Linux or macOS")

type backend struct{}

func (backend) Readers() ([]string, error) { return nil, errUnsupported }
func (backend) Connect(string, smartcard.ShareMode) (smartcard.Conn, error) {
	return nil, errUnsupported
}
