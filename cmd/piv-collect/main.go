// Command piv-collect characterizes a disposable PIV applet or a fakeyk fixture.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/collect"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"github.com/igloo22225/yubikey-piv-tests/smartcard/pcsc"
)

const usage = `piv-collect list                         list probe IDs, groups, and modes
piv-collect readers                      identify attached YubiKey serials (read-only)
piv-collect run -serial N -transcript -out FILE  approve RESET N, then collect unattended probes
piv-collect run -fake PROFILE -out FILE  run the same probes entirely in memory
piv-collect fragile -serial N -out FILE  isolated G.3 storage/recovery trials (last; allow for replug)
piv-collect merge -out NEW A B [...]     combine compatible private reports
piv-collect check -serial N PRIVATE      check ordinary probes; -scope fragile checks G.3; -scope upstream checks both
piv-collect redact -out NEW PRIVATE      write a separate public report` + "\n\n" + ordinaryWorkflow

const ordinaryWorkflow = `Fresh disposable hardware key (N is the decimal serial from readers; PRIVATE is a new file):
  piv-collect run -serial N -interactive -only F.touch_always,F.touch_cached -transcript -out PRIVATE
  piv-collect run -serial N -confirm-reset N -resume -transcript -out PRIVATE
  piv-collect check -scope current -serial N PRIVATE
Approve RESET N in the first phase and touch on each blink. Use that approval and the same
executable for the unattended second phase. Hardware records a private transcript by default;
-transcript=false is summary-only. Resume cannot add missing wire bytes to a terminal result.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := dispatch(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "piv-collect:", err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, args []string, in io.Reader, out, log io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return errors.New("list accepts no arguments")
		}
		for _, p := range collect.Probes() {
			fmt.Fprintf(out, "%s\t%s\tslow=%t interactive=%t mutates=%t\n", p.Group, p.ID, p.Slow, p.Interactive, p.Mutates)
		}
		return nil
	case "readers":
		if len(args) != 1 {
			return errors.New("readers accepts no arguments")
		}
		watch := time.AfterFunc(time.Minute, func() { fmt.Fprintln(log, "piv-collect: read-only inventory timed out"); os.Exit(2) })
		defer watch.Stop()
		devices, err := collect.DiscoverHardware()
		if err != nil {
			return err
		}
		if len(devices) == 0 {
			return errors.New("no YubiKey readers found")
		}
		var inspectErr error
		for _, serial := range slices.Sorted(maps.Keys(devices)) {
			reader := devices[serial]
			r, err := collect.Inspect("hardware", pcsc.Backend(), reader, serial)
			if err != nil {
				fmt.Fprintf(out, "%d\tprofile unavailable\t%s\n", serial, reader)
				inspectErr = errors.Join(inspectErr, fmt.Errorf("inspecting serial %d: %w", serial, err))
				continue
			}
			fmt.Fprintf(out, "%d\t%s\tfips=%t\t%s\n", serial, r.Device.Firmware, r.Device.FIPS, reader)
		}
		return inspectErr
	case "run", "fragile":
		return run(ctx, args[0], args[1:], in, log)
	case "check":
		return checkReport(args[1:], out, log)
	case "merge", "redact":
		return reportCommand(args[0], args[1:], log)
	case "help", "-h", "--help":
		fmt.Fprintln(out, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func firmware(name string) (*fakeyk.Firmware, error) {
	var choices []string
	// Firmwares omits this profile only for the conformance suite.
	for _, f := range append(fakeyk.Firmwares(), fakeyk.Firmware542FIPS) {
		n := strings.ReplaceAll(strings.ReplaceAll(f.String(), ".beta.", "-beta."), " FIPS", "-fips")
		if strings.EqualFold(n, name) || strings.EqualFold(f.String(), name) {
			return f, nil
		}
		choices = append(choices, n)
	}
	return nil, fmt.Errorf("unknown fake profile %q; use %s", name, strings.Join(choices, ", "))
}

func validSHA256(s string) bool {
	digest, err := hex.DecodeString(s)
	return err == nil && len(digest) == sha256.Size
}

const shellSafe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@%+=:,./_-"

// shellJoin quotes args for a POSIX shell, leaving plain flags and values as typed.
func shellJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = a
		if a == "" || strings.Trim(a, shellSafe) != "" {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(quoted, " ")
}

func approve(ctx context.Context, serial uint32, confirmation string, in io.Reader, log io.Writer) error {
	return approveOperation(ctx, serial, confirmation, "RESET", in, log)
}

func approveOperation(ctx context.Context, serial uint32, confirmation, action string, in io.Reader, log io.Writer) error {
	want := strconv.FormatUint(uint64(serial), 10)
	if confirmation != "" {
		if confirmation == want {
			return nil
		}
		return errors.New("confirmation must match the selected serial exactly")
	}
	fmt.Fprintf(log, "This run can repeatedly factory-reset PIV on YubiKey %s, erasing its PIV keys, certificates and credentials. Type %s %s to approve: ", want, action, want)
	approved := make(chan bool, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(in, 128)).ReadString('\n')
		approved <- err == nil && strings.TrimSpace(line) == action+" "+want
	}()
	select {
	case <-ctx.Done():
		return ctx.Err() // main exits, releasing stdin and the serial lock
	case ok := <-approved:
		if !ok {
			return errors.New("reset not confirmed; no collection started")
		}
		return ctx.Err()
	}
}

func reserveOutput(path string, resume bool) (func(), error) {
	if path == "" {
		return nil, errors.New("-out FILE is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	unlock, err := lockResource("report:" + filepath.Join(dir, filepath.Base(abs)))
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil && !info.Mode().IsRegular():
		err = errors.New("output is not a regular file")
	case err == nil && !resume:
		err = errors.New("output already exists; a new output file is required")
	case errors.Is(err, os.ErrNotExist) && !resume:
		err = nil
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func run(ctx context.Context, command string, args []string, in io.Reader, log io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(log)
	serialArg := f.String("serial", "", "explicit decimal YubiKey serial to allowlist for this run")
	var confirm string
	fake := f.String("fake", "", "use a named in-memory firmware profile instead of hardware")
	output := f.String("out", "", "private checkpointed JSON file (directory must exist)")
	resume := f.Bool("resume", false, "continue an existing private single-run checkpoint with its original executable and device")
	deadline := f.Duration("timeout", 10*time.Minute, "hard inactivity watchdog for setup, each probe or cleanup; resets on progress; native calls can block")
	var o collect.Options
	var only string
	var fragileSeed string
	var cleanupOnly bool
	if command == "run" {
		f.Usage = func() {
			fmt.Fprintln(log, ordinaryWorkflow+"\n\nRun flags:")
			f.PrintDefaults()
		}
		f.StringVar(&confirm, "confirm-reset", "", "noninteractive approval: repeat the serial whose PIV applet may be wiped")
		f.StringVar(&only, "only", "", "comma-separated probe IDs or groups (P selects just the zero-touch profile measurements)")
		f.BoolVar(&o.Quick, "quick", false, "omit slow probes")
		f.BoolVar(&o.Interactive, "interactive", false, "include touch probes; touch and release the hardware key on each blink (touches are automatic with -fake)")
	} else {
		f.StringVar(&confirm, "confirm-fragile", "", "approve G.3 on this disposable serial, including PIV erasure and possible outage requiring replug")
		f.StringVar(&o.FragileOperation, "operation", "", "isolated arm: overwrite or delete; omit for both; keep the same selection on resume")
		f.StringVar(&fragileSeed, "seed", "", "continue an explicit -operation from a private factory-clean search prefix; keep the original seed for resume, cleanup and merge")
		f.BoolVar(&cleanupOnly, "cleanup-only", false, "finalize a partial isolated checkpoint after survivor reads; requires -resume, does not sign off the measurement")
	}
	transcript := f.Bool("transcript", false, "record private raw APDU bytes for check (default on for hardware and fragile, off for ordinary fake runs)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (*serialArg == "") == (*fake == "") {
		return errors.New("specify exactly one of -serial N or -fake PROFILE; no positional arguments")
	}
	o.Transcript = *serialArg != "" || command == "fragile"
	f.Visit(func(set *flag.Flag) {
		if set.Name == "transcript" {
			o.Transcript = *transcript
		}
	})
	if *deadline <= 0 {
		return errors.New("-timeout must be positive")
	}
	if only != "" {
		for _, name := range strings.Split(only, ",") {
			o.Only = append(o.Only, strings.TrimSpace(name))
		}
	}
	if command == "fragile" {
		if err := collect.ValidateFragileOperation(o.FragileOperation); err != nil {
			return err
		}
		if fragileSeed != "" {
			if o.FragileOperation == "" {
				return errors.New("-seed requires -operation overwrite or delete")
			}
			seed, err := collect.LoadReport(fragileSeed)
			if err != nil {
				return fmt.Errorf("loading isolated seed: %w", err)
			}
			if err := collect.ValidateFragileSeed(seed, o.FragileOperation); err != nil {
				return fmt.Errorf("invalid isolated seed: %w", err)
			}
			o.FragileSeed = seed
		}
		if cleanupOnly && !*resume {
			return errors.New("-cleanup-only requires -resume on the original isolated checkpoint")
		}
		if !o.Transcript {
			return errors.New("isolated fragile collection requires a private transcript")
		}
	} else if _, err := o.Selected(); err != nil {
		return err
	}
	unlock, err := reserveOutput(*output, *resume)
	if err != nil {
		return err
	}
	defer unlock()
	var prior *collect.Report
	if *resume {
		prior, err = collect.LoadReport(*output)
		if err != nil {
			return err
		}
		if collect.IsFragileCheckpoint(prior) != (command == "fragile") {
			return errors.New("checkpoint belongs to a different collection phase; use the original run or fragile command")
		}
		if command == "run" && o.Transcript {
			if err := collect.CheckResumeTranscript(prior); err != nil {
				return err
			}
		}
	}
	var b smartcard.Backend
	var reader, source string
	var serial uint32
	var timer *time.Timer
	startWatch := func() {
		timer = time.AfterFunc(*deadline, func() {
			fmt.Fprintln(log, "piv-collect: no progress within -timeout; exiting. Check the last checkpoint; if a reset was pending, cleanup is unverified. Resume with the same serial.")
			os.Exit(2)
		})
	}
	if *fake != "" {
		if confirm != "" {
			return errors.New("destructive confirmation flags are only for hardware")
		}
		fw, err := firmware(*fake)
		if err != nil {
			return err
		}
		source, serial = "fake", 12345678
		profile := fakeyk.PCSCProfileLinuxPCSCLite
		if runtime.GOOS == "darwin" {
			profile = fakeyk.PCSCProfileMacOS
		}
		b = fakeyk.NewBackend(fakeyk.New(fw, serial, fakeyk.WithPCSCProfile(profile)))
		readers, err := b.Readers()
		if err != nil {
			return err
		}
		reader = readers[0]
		startWatch()
	} else {
		n, err := strconv.ParseUint(*serialArg, 10, 32)
		if err != nil || n == 0 {
			return errors.New("-serial must be a positive decimal uint32")
		}
		source, serial = "hardware", uint32(n)
		if prior != nil && (prior.Source != source || prior.Device.Serial != serial) {
			return errors.New("checkpoint does not belong to this serial and source")
		}
		unlockCard, err := lockResource("serial:" + strconv.FormatUint(n, 10))
		if err != nil {
			return err
		}
		defer unlockCard()
		if err := guardRecoveryPath(serial, command, *output, *resume); err != nil {
			return err
		}
		if command == "fragile" {
			fmt.Fprintf(log, "Isolated storage recovery on serial %d can leave the key unavailable until physical replug. Keep it connected unless recovery asks for a replug.\n", serial)
			err = approveOperation(ctx, serial, confirm, "FRAGILE", in, log)
		} else {
			err = approve(ctx, serial, confirm, in, log)
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		startWatch()
		b, reader, err = collect.OpenHardware(serial)
		if err != nil {
			timer.Stop()
			return err
		}
	}
	defer timer.Stop()
	r, err := collect.Inspect(source, b, reader, serial)
	if err != nil {
		return err
	}
	// Resume, merge and check bind hardware evidence to this exact build.
	if source == "hardware" && !validSHA256(r.Runs[r.RunID].ExecutableSHA256) {
		return errors.New("cannot hash the running executable; hardware collection and resume require its SHA-256")
	}
	if command == "fragile" && source == "hardware" {
		expected := r
		if prior != nil {
			expected = prior
		}
		b, err = collect.BindFragileHardware(b, expected, r)
		if err != nil {
			return fmt.Errorf("cannot verify isolated storage connection; preserve the checkpoint: %w", err)
		}
		r = expected
	} else if prior != nil {
		if err := prior.CheckDevice(source, r.Device); err != nil {
			if command == "fragile" {
				return errors.New("isolated checkpoint device, reader, source or build mismatch; preserve the original card and checkpoint and resume with the matching equipment and binary; do not reset")
			}
			return fmt.Errorf("incompatible checkpoint: %w", err)
		}
		old, now := prior.Runs[prior.RunID], r.Runs[r.RunID]
		if old.ATRHex != now.ATRHex || old.Protocol != now.Protocol || old.StackVersion != now.StackVersion {
			if command == "fragile" {
				return errors.New("transport changed since isolated checkpoint; preserve the card and report, restore the original reader/transport before resume; do not reset")
			}
			return errors.New("transport changed since checkpoint; start a new report")
		}
		prior.Device = r.Device
		r = prior
	}
	if command == "fragile" {
		args := []string{"piv-collect", "fragile", "-fake", *fake, "-out", *output}
		if source == "hardware" {
			args[2], args[3] = "-serial", strconv.FormatUint(uint64(serial), 10)
		}
		if o.FragileOperation != "" {
			args = append(args, "-operation", o.FragileOperation)
		}
		if fragileSeed != "" {
			args = append(args, "-seed", fragileSeed)
		}
		o.FragileCommand = shellJoin(args)
	}
	o.ConfirmReset = serial
	o.Notice = func(msg string) { timer.Reset(*deadline); fmt.Fprintln(log, msg) }
	o.Checkpoint = func(r *collect.Report) error {
		timer.Reset(*deadline)
		if command == "fragile" && source == "hardware" {
			return saveFragileCheckpoint(*output, r)
		}
		return collect.SaveReport(*output, r)
	}
	if cleanupOnly {
		if err := collect.CleanupFragile(ctx, b, r, o); err != nil {
			return err
		}
		fmt.Fprintln(log, "Factory PIV cleanup confirmed. The partial isolated report is preserved; no measurement signoff was performed.")
		return nil
	}
	if command == "fragile" {
		err = collect.RunFragile(ctx, b, r, o)
		if err == nil {
			var lines []string
			lines, err = collect.CheckFragileOperationWithSeed(r, o.FragileOperation, o.FragileSeed)
			for _, line := range lines {
				fmt.Fprintln(log, line)
			}
		}
	} else {
		err = collect.Run(ctx, b, r, o)
	}
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, p := range r.Probes {
		counts[p.Status]++
	}
	fmt.Fprintf(log, "%s: %d probes; cleanup=%s", *output, len(r.Probes), r.Cleanup)
	for _, s := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprintf(log, " %s=%d", s, counts[s])
	}
	fmt.Fprintln(log)
	if incomplete := counts["error"] + counts["failed_transport"] + counts["guard_rejected"] + counts["interrupted"]; incomplete != 0 {
		return fmt.Errorf("%d incomplete or failed probes; observations saved to %s", incomplete, *output)
	}
	return nil
}

func reportCommand(cmd string, args []string, log io.Writer) error {
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(log)
	out := f.String("out", "", "new output file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if cmd == "merge" && f.NArg() < 2 || cmd == "redact" && f.NArg() != 1 {
		return fmt.Errorf("wrong number of inputs for %s", cmd)
	}
	unlock, err := reserveOutput(*out, false)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := collect.LoadReport(f.Arg(0))
	if err != nil {
		return err
	}
	if cmd == "redact" {
		r = collect.RedactReport(r)
	} else {
		for _, path := range f.Args()[1:] {
			next, err := collect.LoadReport(path)
			if err != nil {
				return err
			}
			r, err = collect.MergeReports(r, next)
			if err != nil {
				return err
			}
		}
	}
	return collect.SaveReport(*out, r)
}
