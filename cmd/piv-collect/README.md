# piv-collect: capturing a hardware PIV report

`piv-collect` runs a fixed set of PIV probes against a YubiKey and writes the
results to a JSON report. Capture everything your key supports in one broad
report. Probes the key refuses or does not support are recorded as such, so do
not skip any probes and do not change the steps for a particular key.

## Before you start

> **Use a disposable YubiKey only.** `piv-collect` factory-resets the PIV
> applet many times. This erases all PIV keys, certificates, the PIN, the PUK
> and the management key. Other applets (FIDO, OTP, OpenPGP) are not reset.

- **Stop other smartcard users.** Stop `yubikey-agent`, `lugh`, `scdaemon` and
  `gpg-agent` (for example `gpgconf --kill all` for the GnuPG ones), and keep
  them stopped for the whole capture. Hardware discovery refuses to start while
  any of them is running (`pgrep -x`). This is a preflight check, not
  continuous monitoring, and `-fake` runs skip it.
- **Build with PC/SC support** from the repository root:

  ```sh
  go build -tags pcsc ./cmd/piv-collect
  ```

  This needs CGo and the PC/SC library: `libpcsclite` with headers on Linux
  (for example `libpcsclite-dev` or `pcsc-lite-devel`, plus a running `pcscd`),
  or `PCSC.framework` on macOS.
- **Use the same binary for every step.** Each report records the SHA-256 of
  the executable, and `-resume` refuses a different build. Do not rebuild until
  you are done. Keep the key on the same reader for the whole capture.
- `check` only accepts reports collected on **Linux** through PC/SC.
- Every `-out` file must be new, unless you are resuming it with `-resume`.

In the commands below, `N` is your key's decimal serial number.

## Capture workflow

**1. Find the serial (read-only).**

```sh
./piv-collect readers
```

The first column of each line is the decimal serial `N`. Discovery checks every
attached PC/SC reader. It fails if any card cannot be identified or two readers
report the same serial; if so, disconnect the unrelated readers and cards and
try again.

**2. Run the touch probes (interactive).**

```sh
./piv-collect run -serial N -interactive -only F.touch_always,F.touch_cached -transcript -out private.json
```

When prompted, type `RESET N` and press Enter. Each time the key blinks, touch
it and let go. `-transcript` is the default for hardware runs; keeping it
explicit is harmless.

**3. Run the full unattended sweep.** Use the same file and the same binary:

```sh
./piv-collect run -serial N -confirm-reset N -resume -transcript -out private.json
```

`-confirm-reset N` approves the reset without a prompt. This step takes a while.
Do not add `-quick` or `-only`.

**4. Check the sweep.**

```sh
./piv-collect check -scope current -serial N private.json
```

This prints one line per probe and ends with a summary. Open checks are either:

- **Retryable:** `missing`, `awaiting operator action`, or a failure (`error`,
  `failed_transport`, `guard_rejected`, `interrupted`). Rerun the step that
  covers them with `-resume` (step 2 for the `F.touch_*` probes, otherwise
  step 3), then check again. Resume reruns only these.
- **Completed but unaccepted:** any other open line. Resume keeps completed
  results as they are, so retrying does not change them. Share the private
  report privately to have it investigated, or start a new capture in a new
  file.

**5. Run the storage/recovery trials (always last).**

```sh
./piv-collect fragile -serial N -out fragile.json
```

When prompted, type `FRAGILE N` and press Enter.

- Keep the key plugged in. Unplug and replug it only if the tool asks you to:
  if the key stays unresponsive after the automatic recovery window, the tool
  saves its evidence and tells you when to replug and the exact command to run
  next.
- If the run is interrupted, or after a replug, resume it by adding `-resume` to
  the same command. If the tool prints a different command (for example one
  ending in `-cleanup-only`), run that exactly.
- `-cleanup-only` finishes the factory PIV cleanup and keeps the partial report,
  but does not certify the inconclusive trial. To certify, start a new capture
  in a new file.
- Never reset the key by hand (for example with `ykman`) during this step.
  Until the trials finish, `piv-collect` refuses other `run` and `fragile`
  commands for this serial. This guard uses local state for this user account
  on this host only (`$XDG_STATE_HOME/piv-collect`, by default
  `~/.local/state/piv-collect` on Linux or
  `~/Library/Application Support/piv-collect` on macOS).

Then check it:

```sh
./piv-collect check -scope fragile -serial N fragile.json
```

**6. Merge and check the full report.**

```sh
./piv-collect merge -out full-private.json private.json fragile.json
./piv-collect check -scope upstream -serial N full-private.json
```

**7. Redact before sharing.**

```sh
./piv-collect redact -out public.json full-private.json
```

> **Never commit or post a private report** (`private.json`, `fragile.json`,
> `full-private.json`). They contain the device serial, the reader name, raw
> APDU bytes and certificates. Commit or share only the redacted `public.json`.
> Share a private report only privately, and only if someone asks for it to
> debug an unexpected result.

## Notes

- **Interrupted run:** run the same command again with `-resume`, using the same
  binary, serial and file. `-resume` requires that existing checkpoint; it
  never starts a new file. Completed probes are kept. Probes that failed or
  were interrupted run again.
- **Failed probes:** `run` exits with an error if any probe ended as `error`,
  `failed_transport`, `guard_rejected` or `interrupted`. The results are already
  saved, so resume to retry them. `unsupported` and `skipped` are normal results.
- **Timeouts:** `-timeout` (default `10m`) is an inactivity watchdog for setup,
  each probe and cleanup. Progress and checkpoints reset it. When it expires
  the tool exits with status 2 (other errors exit with status 1); resume as
  above.
- **Dry run without hardware:** `./piv-collect list` lists the ordinary probes
  (the `fragile` trials are scheduled during that run and are not listed).
  `./piv-collect run -fake PROFILE -out fake.json` runs the unattended probes
  against an in-memory key (add `-interactive` to include the touch probes;
  touches are simulated). If you give an unknown profile name, the error lists
  the valid ones.
