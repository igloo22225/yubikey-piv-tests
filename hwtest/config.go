package hwtest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Config configures [Main] for a hardware test run.
type Config struct {
	// AllowedSerials is the allowlist of dedicated test YubiKey serial numbers
	// that tests may wipe. Main fails closed if empty.
	AllowedSerials []uint32

	// ConflictingProcesses lists process names (matched with `pgrep -x`) that
	// must not be running during hardware tests.
	ConflictingProcesses []string

	// PreFlight is an optional hook run during startup gating before
	// enumerating smart card readers.
	PreFlight func() error

	// IdlePIN is the PIN and PUK configured on used keys when resetting them to
	// the idle state after a passing test run. If empty, [PIN] is used.
	IdlePIN string

	// PCSC overrides the smart card backend used for hardware tests. If nil,
	// [pcsc.Backend] is used.
	PCSC smartcard.Backend
}

// SerialsFromEnv parses a comma-separated list of positive uint32 YubiKey
// serial numbers from the named environment variable. It returns (nil, nil) if
// the variable is unset or empty.
func SerialsFromEnv(envVar string) ([]uint32, error) {
	raw := os.Getenv(envVar)
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var serials []uint32
	for token := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(token)
		if s == "" {
			continue
		}
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("hwtest: invalid serial %q in %s", s, envVar)
		}
		serials = append(serials, uint32(v))
	}
	return serials, nil
}

// CheckNoConflictingProcesses returns an error if any named process is running
// or the process check cannot be completed. It never stops a process.
func CheckNoConflictingProcesses(procs []string) error {
	for _, name := range procs {
		if name == "" {
			continue
		}
		err := exec.Command("pgrep", "-x", name).Run()
		var exitErr *exec.ExitError
		switch {
		case err == nil:
			return fmt.Errorf("hwtest: a %s process is running, stop it first", name)
		case errors.As(err, &exitErr) && exitErr.ExitCode() == 1:
			continue
		default:
			return fmt.Errorf("hwtest: looking for a %s process: %w", name, err)
		}
	}
	return nil
}
