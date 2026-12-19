// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package hwtest

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func TestMain(m *testing.M) {
	serials, err := SerialsFromEnv("HWTEST_SERIALS")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	Main(m, Config{
		AllowedSerials:       serials,
		ConflictingProcesses: []string{"yubikey-agent", "lugh", "scdaemon"},
	})
}

// TestKeys logs all connected test keys without modifying them.
func TestKeys(t *testing.T) {
	for _, k := range Keys(t) {
		t.Logf("test key %v on reader %q", k, k.reader)
	}
}

// TestHardwareReset resets each connected test key and verifies it returns to
// factory defaults.
func TestHardwareReset(t *testing.T) {
	for _, k := range Keys(t) {
		t.Run(k.String(), func(t *testing.T) {
			k.Reset(t)
			c := pivtest.New(k.Connect(t, smartcard.Exclusive))
			if n, err := c.Retries(); err != nil || n != 3 {
				t.Errorf("Retries() = %d, %v", n, err)
			}
			if err := c.VerifyPIN(pivtest.DefaultPIN); err != nil {
				t.Errorf("the default PIN: %v", err)
			}
			checkDefaultPUK(t, c)
			if _, err := c.GetObject(pivtest.SlotObjectID(pivtest.SlotAuthentication)); !errors.Is(err, pivtest.ErrNotFound) {
				t.Errorf("GetObject(9a) of an empty slot: %v", err)
			}
		})
	}
}
