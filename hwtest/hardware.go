// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package hwtest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"github.com/igloo22225/yubikey-piv-tests/smartcard/pcsc"
)

// keys holds the connected test keys verified by Main.
var keys []*Key

// Main validates the connected hardware keys according to cfg, runs m, and
// exits. Call it from TestMain in packages with hardware tests.
//
// If cfg.AllowedSerials is empty, any connected YubiKey is not in the allowlist
// or cannot be identified, any process in cfg.ConflictingProcesses is running,
// or cfg.PreFlight fails, Main aborts without running any tests.
//
// After the tests finish, Main resets any used keys to the idle state (PIV
// reset, PIN and PUK set to cfg.IdlePIN or [PIN], default management key) if
// all tests passed. On failure, keys are left as-is and their last observed
// credentials are printed to stderr.
func Main(m *testing.M, cfg Config) {
	os.Exit(run(m, cfg))
}

func run(m *testing.M, cfg Config) int {
	var err error
	keys, err = gate(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "hwtest: not running any test")
		return 1
	}

	code := m.Run()

	if err := finish(keys, code == 0, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return code
}

// Keys returns the connected test keys verified by [Main].
func Keys(t testing.TB) []*Key {
	t.Helper()
	if keys == nil {
		t.Fatal("hwtest: the tests of this package are not run by hwtest.Main")
	}
	return keys
}

// gate verifies that only allowlisted test keys are connected and no
// conflicting process is running, then returns the discovered keys.
func gate(cfg Config) ([]*Key, error) {
	if len(cfg.AllowedSerials) == 0 {
		return nil, errors.New("hwtest: no allowed test key serials configured")
	}
	if err := CheckNoConflictingProcesses(cfg.ConflictingProcesses); err != nil {
		return nil, err
	}
	if cfg.PreFlight != nil {
		if err := cfg.PreFlight(); err != nil {
			return nil, err
		}
	}
	var backend smartcard.Backend = cfg.PCSC
	if backend == nil {
		backend = pcsc.Backend()
	}
	usb, err := usbYubiKeys()
	if err != nil {
		return nil, err
	}
	keys, err := enumerate(backend, cfg.AllowedSerials, cfg.IdlePIN)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("hwtest: no test key is connected")
	}
	if len(keys) != usb {
		return nil, fmt.Errorf("hwtest: %d YubiKeys are connected over USB, and only %d are test keys with a smart card reader", usb, len(keys))
	}
	if err := validateIdlePIN(cfg.IdlePIN, keys); err != nil {
		return nil, err
	}
	return keys, nil
}

// usbYubiKeys counts connected USB devices with Yubico's vendor ID (0x1050),
// including keys whose CCID interface is disabled or hidden from PC/SC.
func usbYubiKeys() (int, error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("ioreg", "-p", "IOUSB", "-l", "-w", "0").Output()
		if err != nil {
			return 0, fmt.Errorf("hwtest: listing USB devices: %w", err)
		}
		n := 0
		for line := range bytes.Lines(out) {
			if strings.TrimLeft(string(bytes.TrimSpace(line)), "| ") == `"idVendor" = 4176` {
				n++
			}
		}
		return n, nil
	case "linux":
		files, err := filepath.Glob("/sys/bus/usb/devices/*/idVendor")
		if err != nil {
			return 0, err
		}
		n := 0
		for _, f := range files {
			id, err := os.ReadFile(f)
			if err != nil {
				return 0, fmt.Errorf("hwtest: listing USB devices: %w", err)
			}
			if strings.TrimSpace(string(id)) == "1050" {
				n++
			}
		}
		return n, nil
	}
	return 0, fmt.Errorf("hwtest: listing USB devices is not implemented on %s", runtime.GOOS)
}
