// Package collect records PIV interoperability observations from one disposable
// card at a time. Real and simulated devices use the same probe registry.
package collect

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/hwtest"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Probe describes one independently repeatable experiment. ID is stable across
// reports. Mutates requests a factory reset immediately after the experiment.
type Probe struct {
	ID, Group                  string
	Slow, Interactive, Mutates bool
	Run                        func(*Session)
}

// Probes lists all current probes in execution order. Group P contains the
// separately selectable unattended profile measurements.
func Probes() []Probe {
	p := identityProbes()
	p = append(p, lifecycleProbes()...)
	p = append(p, storageProbes()...)
	p = append(p, residentProbes()...)
	p = append(p, idleProbes()...)
	p = append(p, validationProbes()...)
	return append(p, ProfileProbes()...)
}

type Options struct {
	// ConfirmReset must equal the explicitly approved nonzero serial, even when
	// resuming or selecting only read probes: all runs start at factory state.
	ConfirmReset     uint32
	Only             []string // exact probe IDs or group names; empty selects all
	FragileOperation string   // isolated storage only: overwrite, delete, or empty for both
	FragileSeed      *Report  // immutable, factory-clean evidence from a previous isolated arm
	// FragileCommand is the optional base CLI invocation of the isolated arm
	// (e.g. "piv-collect fragile -serial N -out FILE", with its -operation and
	// -seed flags). Resume and cleanup hints append -resume or -cleanup-only.
	FragileCommand                 string
	Quick, Interactive, Transcript bool
	Checkpoint                     func(*Report) error
	Notice                         func(string)
}

// Selected validates the selection before any card is opened.
func (o Options) Selected() ([]Probe, error) {
	var chosen []Probe
	matched := make(map[string]bool)
	for _, p := range Probes() {
		matched[p.ID], matched[p.Group] = true, true
		if len(o.Only) != 0 && !slices.Contains(o.Only, p.ID) && !slices.Contains(o.Only, p.Group) {
			continue
		}
		if p.Slow && o.Quick || p.Interactive && !o.Interactive {
			continue
		}
		chosen = append(chosen, p)
	}
	for _, selector := range o.Only {
		if !matched[selector] {
			return nil, fmt.Errorf("unknown probe or group %q", selector)
		}
	}
	if len(chosen) == 0 {
		return nil, errors.New("selection is empty (check quick/interactive filters)")
	}
	return chosen, nil
}

// Inspect rechecks the serial on the same exclusive handle used to read the
// profile. No PIV reset is performed.
func Inspect(source string, b smartcard.Backend, reader string, serial uint32) (*Report, error) {
	if source != "fake" && source != "hardware" {
		return nil, errors.New("unknown collection source")
	}
	if b == nil || reader == "" || serial == 0 {
		return nil, errors.New("reader and positive serial required")
	}
	c, err := guardForSource(source, b, reader, serial).Connect(reader, smartcard.Exclusive)
	if err != nil {
		return nil, err
	}
	fw, fips, err := hwtest.ReadProfile(c)
	var transport smartcard.CardInfo
	if provider, ok := c.(smartcard.CardInfoProvider); err == nil && ok {
		transport, err = provider.CardInfo()
		if errors.Is(err, errors.ErrUnsupported) {
			err = nil
		}
	}
	err = errors.Join(err, c.Close(smartcard.LeaveCard))
	if err != nil {
		return nil, err
	}
	r := NewReport(source, DeviceInfo{Reader: reader, Serial: serial, Firmware: fw, FIPS: fips})
	info := r.Runs[r.RunID]
	info.ATRHex, info.Protocol = hex.EncodeToString(transport.ATR), transport.Protocol
	if transport.Stack != "" {
		info.StackVersion = transport.Stack
		if transport.BuildVersion != "" {
			info.StackVersion += " (headers " + transport.BuildVersion + ")"
		}
	}
	r.Runs[r.RunID] = info
	return r, nil
}

// Session belongs to one probe. Exchange records the raw status and payload
// length at each physical APDU boundary, including 61xx continuations.
type Session struct {
	Backend     smartcard.Backend
	Reader      string
	Conn        smartcard.Conn
	Notice      func(string)
	ctx         context.Context
	result      ProbeResult
	transcript  bool
	broken      error
	saveFragile func(ProbeResult) error // installed only by the isolated scheduler
}

func (s *Session) Fact(name string, value any) { s.result.Facts[name] = value }
func (s *Session) Skip(reason string)          { s.setStatus("skipped", reason) }
func (s *Session) Fail(reason string)          { s.setStatus("error", reason) }
func (s *Session) Unsupported(reason string)   { s.setStatus("unsupported", reason) }
func (s *Session) setStatus(status, detail string) {
	if s.result.Status == "ok" {
		s.result.Status, s.result.Detail = status, detail
	}
}

var pcscNames = map[uint32]string{
	0x80100002: "SCARD_E_CANCELLED", 0x80100003: "SCARD_E_INVALID_HANDLE", 0x80100004: "SCARD_E_INVALID_PARAMETER",
	0x80100008: "SCARD_E_INSUFFICIENT_BUFFER", 0x80100009: "SCARD_E_UNKNOWN_READER", 0x8010000a: "SCARD_E_TIMEOUT",
	0x8010000b: "SCARD_E_SHARING_VIOLATION", 0x8010000c: "SCARD_E_NO_SMARTCARD", 0x8010000f: "SCARD_E_PROTO_MISMATCH",
	0x80100016: "SCARD_E_NOT_TRANSACTED", 0x80100017: "SCARD_E_READER_UNAVAILABLE", 0x8010001d: "SCARD_E_NO_SERVICE",
	0x8010001e: "SCARD_E_SERVICE_STOPPED", 0x8010002e: "SCARD_E_NO_READERS_AVAILABLE", 0x80100066: "SCARD_W_UNRESPONSIVE_CARD",
	0x80100067: "SCARD_W_UNPOWERED_CARD", 0x80100068: "SCARD_W_RESET_CARD", 0x80100069: "SCARD_W_REMOVED_CARD",
}

func classifyFailure(o *Observation, err error) {
	var code smartcard.PCSCErr
	var sw pivtest.SWError
	if errors.As(err, &code) {
		o.PCSCCode = fmt.Sprintf("0x%08x", code.PCSCCode())
		o.PCSCName = pcscNames[code.PCSCCode()]
	}
	if errors.As(err, &sw) {
		o.SW = fmt.Sprintf("%04x", uint16(sw))
	}
	switch {
	case errors.Is(err, fakeyk.ErrNotModeled):
		o.Failure = "unmodeled"
	case errors.Is(err, ErrGuardRejected):
		o.Failure = "guard_rejected"
	case o.SW != "":
		o.Failure = "error"
	default:
		o.Failure = "failed_transport"
	}
}

func (s *Session) recordError(o *Observation, err error) {
	classifyFailure(o, err)
	s.setStatus(o.Failure, o.Step+": "+err.Error())
	if o.Failure == "failed_transport" {
		s.broken = err
	}
}

func (s *Session) Exchange(step string, cmd []byte) ([]byte, uint16, error) {
	if err := s.ctx.Err(); err != nil {
		s.setStatus("interrupted", "run canceled")
		return nil, 0, err
	}
	if s.broken != nil {
		return nil, 0, s.broken
	}
	o := Observation{Step: step}
	if s.transcript {
		o.CommandHex = hex.EncodeToString(cmd)
	}
	raw, err := s.Conn.Transmit(cmd)
	if s.transcript {
		o.ResponseHex = hex.EncodeToString(raw)
	}
	if err == nil && len(raw) < 2 {
		err = fmt.Errorf("short RAPDU: %d bytes", len(raw))
	}
	if err != nil {
		s.recordError(&o, err)
		s.result.Observations = append(s.result.Observations, o)
		return nil, 0, err
	}
	n := len(raw) - 2
	sw := binary.BigEndian.Uint16(raw[n:])
	o.SW = fmt.Sprintf("%04x", sw)
	o.ResponseBytes = n
	s.result.Observations = append(s.result.Observations, o)
	return raw[:n], sw, nil
}

func exercise(ctx context.Context, b smartcard.Backend, reader string, p Probe, o Options) (result ProbeResult, handleErr error) {
	return exerciseWithDisposition(ctx, b, reader, p, o, smartcard.ResetCard)
}

func exerciseWithDisposition(ctx context.Context, b smartcard.Backend, reader string, p Probe, o Options, closeWith smartcard.Disposition) (result ProbeResult, handleErr error) {
	s := &Session{Backend: b, Reader: reader, Notice: o.Notice, ctx: ctx, transcript: o.Transcript, result: ProbeResult{Status: "ok", Facts: make(map[string]any)}}
	c, err := b.Connect(reader, smartcard.Exclusive)
	if err != nil {
		obs := Observation{Step: "connect"}
		s.recordError(&obs, err)
		s.result.Observations = append(s.result.Observations, obs)
		return s.result, fmt.Errorf("opening verified connection: %w", err)
	}
	s.Conn = c
	defer func() {
		if v := recover(); v != nil {
			// Preserve observations and let Run restore the baseline. Never put a
			// panic payload (which could contain private data) in the diagnostic.
			s.result.Status, s.result.Detail = "error", "probe panicked"
			handleErr = fmt.Errorf("probe %s panicked", p.ID)
		}
		// A probe may close the last handle and reopen it. Close whichever
		// handle the session still owns, including after a panic or cancellation.
		if s.Conn != nil {
			if err := s.Conn.Close(closeWith); err != nil {
				obs := Observation{Step: "close"}
				s.recordError(&obs, err)
				s.result.Observations = append(s.result.Observations, obs)
				handleErr = errors.Join(handleErr, fmt.Errorf("closing connection: %w", err))
			}
		}
		result = s.result
	}()
	p.Run(s)
	if s.Conn == nil && s.broken != nil {
		return s.result, s.broken // lost the session handle on close/reopen
	}
	return s.result, nil
}

// terminal reports whether an ordinary same-build resume retains this result.
// Every recorded exchange must have ended at the card (or at a simulator
// command it does not model): a transport, guard or connection failure after
// a skip or refusal leaves the case open. A skip must rest on a card status.
func (p ProbeResult) terminal() bool {
	switch p.Status {
	case "ok", "unsupported", "unmodeled", "skipped":
	default:
		return false
	}
	measured := false
	for _, o := range p.Observations {
		if o.Failure != "" && o.Failure != "unmodeled" {
			return false
		}
		measured = measured || o.Failure == "" && o.SW != ""
	}
	return measured || p.Status != "skipped"
}

// CheckResumeTranscript checks the evidence mode of the results that Run will
// keep, including touch results outside a later unattended selection. It is
// a preflight, not a functional verdict on observations made by the card.
func CheckResumeTranscript(r *Report) error {
	for _, probe := range Probes() {
		p := r.Probes[probe.ID]
		if !p.terminal() {
			continue
		}
		err := retainedWireEvidence(p, r.Source == "fake")
		if err != nil {
			return fmt.Errorf("cannot resume with -transcript: terminal %s: %w; use -transcript=false to continue summary-only, or keep the checkpoint and collect a fresh transcript after cleanup", probe.ID, err)
		}
	}
	return nil
}

func retainedWireEvidence(p ProbeResult, simulated bool) error {
	hasWire := false
	for _, o := range p.Observations {
		// An unmodeled command has a C-APDU but no card reply. Likewise, a
		// control on an OS connection (e.g. close/reopen) is not a wire APDU.
		if o.CommandHex == "" && o.ResponseHex == "" && o.SW == "" && o.PCSCCode != "" {
			continue
		}
		if simulated && o.Failure == "unmodeled" && o.SW == "" && o.ResponseHex == "" && o.ResponseBytes == 0 {
			if cmd, err := hex.DecodeString(o.CommandHex); err == nil && len(cmd) >= 4 {
				hasWire = true
				continue
			}
		}
		if err := o.CheckTranscript(); err != nil {
			return err
		}
		hasWire = true
	}
	if !hasWire {
		return errors.New("no private transcript observations")
	}
	return nil
}

// Run uses the supplied private report as a checkpoint. Completed observations
// are preserved; an open or unmeasured result runs again. Cancellation is
// cooperative between APDUs; a blocking native call requires a process-level
// deadline (provided by the CLI).
func Run(ctx context.Context, b smartcard.Backend, r *Report, o Options) error {
	if r == nil || b == nil || r.Device.Reader == "" || r.Device.Serial == 0 || o.ConfirmReset != r.Device.Serial {
		return errors.New("explicit reset approval for this exact serial is required")
	}
	if err := r.validate(); err != nil {
		return err
	}
	if r.Redacted {
		return errors.New("public reports cannot authorize a reset")
	}
	if IsFragileCheckpoint(r) {
		return errors.New("isolated fragile checkpoint cannot be resumed with an ordinary run")
	}
	if o.Transcript {
		if err := CheckResumeTranscript(r); err != nil {
			return err
		}
	}
	probes, err := o.Selected()
	if err != nil {
		return err
	}
	if o.Notice == nil {
		o.Notice = func(string) {}
	}
	if o.Checkpoint == nil {
		o.Checkpoint = func(*Report) error { return nil }
	}
	b = guardForSource(r.Source, b, r.Device.Reader, r.Device.Serial)
	var pending []Probe
	for _, p := range probes {
		if !r.Probes[p.ID].terminal() {
			pending = append(pending, p)
		}
	}
	if len(pending) == 0 && r.Cleanup == "factory_reset" && r.ActiveProbe == "" {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previousProbe, previousState, previousError := r.ActiveProbe, r.Cleanup, r.CleanupError
	reset := func(resetCtx context.Context) error {
		if err := resetPIV(resetCtx, b, r.Device.Reader); err != nil {
			if errors.Is(err, errResetNotStarted) {
				r.ActiveProbe, r.Cleanup, r.CleanupError = previousProbe, previousState, previousError
				return errors.Join(err, o.Checkpoint(r))
			}
			r.Cleanup = "unknown"
			r.CleanupError = &Observation{Step: "reset"}
			classifyFailure(r.CleanupError, err)
			return errors.Join(fmt.Errorf("PIV reset failed; device state unknown: %w", err), o.Checkpoint(r))
		}
		r.Cleanup = "factory_reset"
		r.CleanupError = nil
		return nil
	}
	r.ActiveProbe = "baseline"
	r.Cleanup = "reset_pending"
	r.CleanupError = nil
	if err := o.Checkpoint(r); err != nil {
		return err
	}
	o.Notice("establishing factory PIV baseline")
	if err := reset(ctx); err != nil {
		return err
	}
	r.ActiveProbe = ""
	if err := o.Checkpoint(r); err != nil {
		return err
	}
	for _, p := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.ActiveProbe = p.ID
		if p.Mutates {
			r.Cleanup = "reset_pending"
		}
		if err := o.Checkpoint(r); err != nil {
			return err
		}
		o.Notice(p.ID)
		if err := ctx.Err(); err != nil {
			r.ActiveProbe, r.Cleanup = "", "factory_reset"
			return errors.Join(err, o.Checkpoint(r))
		}
		result, handleErr := exercise(ctx, b, r.Device.Reader, p, o)
		r.Probes[p.ID] = result
		if p.Mutates {
			// Do not let a failed write to the report prevent physical cleanup.
			saveErr := o.Checkpoint(r)
			resetErr := reset(context.Background())
			if err := errors.Join(handleErr, saveErr, resetErr); err != nil {
				return errors.Join(err, o.Checkpoint(r))
			}
		} else if handleErr != nil {
			return errors.Join(handleErr, o.Checkpoint(r))
		}
		r.ActiveProbe = ""
		if err := o.Checkpoint(r); err != nil {
			return err
		}
	}
	return ctx.Err()
}
