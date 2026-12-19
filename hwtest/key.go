// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// PIN is the default PIN and PUK configured on idle test keys between test runs.
const PIN = "testtest"

// Key represents a connected, allowlisted hardware test YubiKey.
type Key struct {
	Serial  uint32
	Version smartcard.Version
	FIPS    bool

	reader  string
	allowed []uint32
	idlePIN string
	backend smartcard.Backend
	used    bool

	// creds tracks the last PIN, PUK, and management key observed on backend.
	creds credentials
}

// String returns the key's firmware version and serial number.
func (k *Key) String() string {
	if k.FIPS {
		return fmt.Sprintf("%s FIPS #%d", k.Version.String(), k.Serial)
	}
	return fmt.Sprintf("%s #%d", k.Version.String(), k.Serial)
}

func (k *Key) isFIPS57() bool {
	return k.FIPS && (k.Version.Major > 5 || k.Version.Major == 5 && k.Version.Minor >= 7)
}

// validateIdlePIN checks that idlePIN (defaulting to [PIN] when empty) can be
// set as both PIN and PUK on all discovered keys.
func validateIdlePIN(idlePIN string, keys []*Key) error {
	if idlePIN == "" {
		idlePIN = PIN
	}
	if len(idlePIN) < 6 || len(idlePIN) > 8 {
		return fmt.Errorf("hwtest: IdlePIN length %d must be between 6 and 8 bytes", len(idlePIN))
	}
	for _, k := range keys {
		if !k.isFIPS57() {
			continue
		}
		if len(idlePIN) != 8 {
			return fmt.Errorf("hwtest: IdlePIN must be 8 bytes for FIPS key %v", k)
		}
		if idlePIN == defaultPUK || strings.Count(idlePIN, idlePIN[:1]) == len(idlePIN) {
			return fmt.Errorf("hwtest: IdlePIN rejected by FIPS key %v complexity rules", k)
		}
	}
	return nil
}

// Backend returns a guarded [smartcard.Backend] scoped exclusively to this key.
//
// Connections start read-only and reject mutating commands until the key's
// serial number is read (for example via [Key.Connect] or [UnlockOnConnect]).
func (k *Key) Backend() smartcard.Backend {
	k.used = true
	return k.backend
}

// Reader returns the PC/SC reader name for this key.
func (k *Key) Reader() string { return k.reader }

// Connect opens a connection to the key, selects the PIV applet, verifies its
// serial number to unlock writes, and registers Close with t.Cleanup.
func (k *Key) Connect(t testing.TB, mode smartcard.ShareMode) smartcard.Conn {
	t.Helper()
	c, err := k.connect(mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(smartcard.LeaveCard) })
	return c
}

func (k *Key) connect(mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := k.Backend().Connect(k.reader, mode)
	if err != nil {
		return nil, fmt.Errorf("hwtest: opening key %v: %w", k, err)
	}
	if err := selectPIV(c); err != nil {
		_ = c.Close(smartcard.LeaveCard)
		return nil, fmt.Errorf("hwtest: selecting PIV on key %v: %w", k, err)
	}
	if _, err := readSerial(c); err != nil {
		_ = c.Close(smartcard.LeaveCard)
		return nil, fmt.Errorf("hwtest: reading the serial number of key %v: %w", k, err)
	}
	return c, nil
}

// Reset wipes the key's PIV applet back to factory defaults (no keys, default
// PIN, PUK, and management key).
func (k *Key) Reset(t testing.TB) {
	t.Helper()
	if err := k.reset(false); err != nil {
		t.Fatal(err)
	}
}

// reset wipes the key's PIV applet. If rest is true, it also sets the PIN and
// PUK to the configured idle PIN (defaulting to [PIN]) to leave the key in the
// idle state between runs.
func (k *Key) reset(rest bool) error {
	c, err := k.connect(smartcard.Exclusive)
	if err != nil {
		return err
	}
	defer c.Close(smartcard.LeaveCard)

	// Re-verify the serial number right before wiping, independent of the
	// underlying APDU guard.
	serial, err := readSerial(c)
	if err != nil {
		return fmt.Errorf("hwtest: reading the serial number of key %v: %w", k, err)
	}
	if serial != k.Serial || !slices.Contains(k.allowed, serial) {
		return fmt.Errorf("hwtest: not resetting the card with serial number %d: %w", serial, errNotTestKey)
	}

	if err := resetPIV(c); err != nil {
		return fmt.Errorf("hwtest: resetting key %v: %w", k, err)
	}
	if !rest {
		return nil
	}
	idlePIN := k.idlePIN
	if idlePIN == "" {
		idlePIN = PIN
	}
	if err := changeRef(c, keyRefPIN, defaultPIN, idlePIN); err != nil {
		return fmt.Errorf("hwtest: setting the PIN of key %v: %w", k, err)
	}
	if err := changeRef(c, keyRefPUK, defaultPUK, idlePIN); err != nil {
		return fmt.Errorf("hwtest: setting the PUK of key %v: %w", k, err)
	}
	return nil
}

// enumerate discovers all readers on b using read-only commands and returns
// them as Keys. It fails if any reader holds a card that cannot be identified
// or whose serial number is not in allowed.
func enumerate(b smartcard.Backend, allowed []uint32, idlePIN string) ([]*Key, error) {
	readOnly := &guard{b: b}
	readers, err := readOnly.Readers()
	if err != nil {
		return nil, fmt.Errorf("hwtest: listing smart card readers: %w", err)
	}
	if len(allowed) == 0 {
		if len(readers) > 0 {
			return nil, fmt.Errorf("hwtest: no allowed test key serials: %w", errNotTestKey)
		}
		return nil, nil
	}
	allowedCopy := slices.Clone(allowed)

	var keys []*Key
	for _, reader := range readers {
		c, err := readOnly.Connect(reader, smartcard.Exclusive)
		if err != nil {
			return nil, fmt.Errorf("hwtest: reader %q: %w: %w", reader, err, errNotTestKey)
		}
		if err := selectPIV(c); err != nil {
			_ = c.Close(smartcard.LeaveCard)
			return nil, fmt.Errorf("hwtest: reader %q: %w: %w", reader, err, errNotTestKey)
		}
		serial, err := readSerial(c)
		if err != nil {
			_ = c.Close(smartcard.LeaveCard)
			return nil, fmt.Errorf("hwtest: reader %q: reading the serial number: %w: %w", reader, err, errNotTestKey)
		}
		if !slices.Contains(allowedCopy, serial) {
			_ = c.Close(smartcard.LeaveCard)
			return nil, fmt.Errorf("hwtest: reader %q: YubiKey with serial number %d: %w", reader, serial, errNotTestKey)
		}
		if slices.ContainsFunc(keys, func(k *Key) bool { return k.Serial == serial }) {
			_ = c.Close(smartcard.LeaveCard)
			return nil, fmt.Errorf("hwtest: reader %q: second card with serial number %d", reader, serial)
		}
		version, err := readVersion(c)
		if err != nil {
			_ = c.Close(smartcard.LeaveCard)
			return nil, fmt.Errorf("hwtest: reader %q: %w", reader, err)
		}
		fips, err := isFIPSConn(c)
		_ = c.Close(smartcard.LeaveCard)
		if err != nil {
			return nil, fmt.Errorf("hwtest: reader %q: checking FIPS status: %w", reader, err)
		}

		k := &Key{
			Serial:  serial,
			Version: version,
			FIPS:    fips,
			reader:  reader,
			allowed: allowedCopy,
			idlePIN: idlePIN,
		}
		k.backend = &guard{b: b, reader: reader, serial: serial, creds: &k.creds}
		keys = append(keys, k)
	}
	return keys, nil
}

// finish handles post-test cleanup for all keys used during a test run.
//
// If passed is true, each used key is reset to the idle state (PIV reset, PIN
// and PUK set to [Config.IdlePIN] or [PIN], default management key). Otherwise,
// keys are left untouched for inspection and their last observed credentials
// are written to w.
func finish(keys []*Key, passed bool, w io.Writer) error {
	var errs []error
	for _, k := range keys {
		if !k.used {
			continue
		}
		if passed {
			errs = append(errs, k.reset(true))
			continue
		}
		fmt.Fprintf(w, "hwtest: key %v was not reset\n", k)
		fmt.Fprintf(w, "hwtest: it was left with %v\n", &k.creds)
	}
	return errors.Join(errs...)
}
