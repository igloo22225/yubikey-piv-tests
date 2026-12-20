package collect

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

const ReportSchemaVersion = 1

type Report struct {
	SchemaVersion int                    `json:"schema_version"`
	Source        string                 `json:"source"` // fake or hardware
	Device        DeviceInfo             `json:"device"`
	Redacted      bool                   `json:"redacted,omitzero"`
	RunID         string                 `json:"run_id,omitempty"`
	Runs          map[string]RunInfo     `json:"runs,omitempty"`
	ActiveProbe   string                 `json:"active_probe,omitempty"`
	Cleanup       string                 `json:"cleanup,omitempty"`
	CleanupError  *Observation           `json:"cleanup_error,omitempty"`
	Probes        map[string]ProbeResult `json:"probes"`
}

type DeviceInfo struct {
	Serial   uint32 `json:"serial,omitzero"`
	Firmware string `json:"firmware"`
	Reader   string `json:"reader,omitempty"`
	FIPS     bool   `json:"fips"`
}

// RunInfo describes where an observation was made. Optional transport fields
// are left absent when the backend cannot measure them.
type RunInfo struct {
	FragileSeedSHA256 string `json:"fragile_seed_sha256,omitempty"` // private evidence digest for the external seed in an isolated arm
	FragileOperation  string `json:"fragile_operation,omitempty"`   // nonempty only for an independently scheduled isolated arm
	StartedUTC        string `json:"started_utc,omitempty"`
	CollectorVersion  string `json:"collector_version,omitempty"`
	Revision          string `json:"revision,omitempty"`
	ExecutableSHA256  string `json:"executable_sha256,omitempty"`
	Modified          bool   `json:"modified,omitzero"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	GoVersion         string `json:"go_version"`
	Backend           string `json:"backend"`
	StackVersion      string `json:"stack_version,omitempty"`
	Reader            string `json:"reader,omitempty"`
	ATRHex            string `json:"atr_hex,omitempty"`
	Protocol          string `json:"protocol,omitempty"`
}

type ProbeResult struct {
	Status       string         `json:"status"`
	Facts        map[string]any `json:"facts,omitempty"`        // reproducible protocol facts
	Observations []Observation  `json:"observations,omitempty"` // in execution order
	Detail       string         `json:"detail,omitempty"`
	Volatile     map[string]any `json:"volatile,omitempty"` // e.g. timing, random challenges
	RunIDs       []string       `json:"run_ids,omitempty"`  // absent means Report.RunID
}

type Observation struct {
	Step          string `json:"step,omitempty"`
	Failure       string `json:"failure,omitempty"` // bounded class, separate from the PC/SC code or SW
	SW            string `json:"sw,omitempty"`
	PCSCCode      string `json:"pcsc_code,omitempty"`
	PCSCName      string `json:"pcsc_name,omitempty"`
	ResponseBytes int    `json:"response_bytes"`        // excludes the status word
	CommandHex    string `json:"command_hex,omitempty"` // optional, private transcript
	ResponseHex   string `json:"response_hex,omitempty"`
}

// On Linux /proc/self/exe refers to the running image even if the binary has
// been replaced on disk. Hash once per process; absence means unavailable.
var executableDigest = sync.OnceValue(func() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	if runtime.GOOS == "linux" {
		path = "/proc/self/exe"
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

func currentRun(source, reader string) RunInfo {
	run := RunInfo{StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		CollectorVersion: "(devel)", OS: runtime.GOOS, Arch: runtime.GOARCH,
		GoVersion: runtime.Version(), Reader: reader, ExecutableSHA256: executableDigest()}
	switch source {
	case "fake":
		run.Backend = "fakeyk"
	case "hardware":
		run.Backend = "pcsc"
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" {
			run.CollectorVersion = info.Main.Version
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				run.Revision = setting.Value
			case "vcs.modified":
				run.Modified = setting.Value == "true"
			}
		}
	}
	return run
}

func NewReport(source string, device DeviceInfo) *Report {
	id := rand.Text()
	return &Report{SchemaVersion: ReportSchemaVersion, Source: source, Device: device,
		RunID: id, Runs: map[string]RunInfo{id: currentRun(source, device.Reader)}, Probes: make(map[string]ProbeResult)}
}

func knownFailure(s string) bool {
	switch s {
	case "", "failed_transport", "guard_rejected", "unmodeled", "interrupted", "error":
		return true
	}
	return false
}

func (r *Report) validate() error {
	if r == nil || r.SchemaVersion != ReportSchemaVersion {
		return errors.New("collect: missing report or unsupported schema version")
	}
	if r.Source != "hardware" && r.Source != "fake" {
		return errors.New("collect: report source must be hardware or fake")
	}
	if r.Probes == nil {
		return errors.New("collect: missing probe map")
	}
	switch r.Cleanup {
	case "", "reset_pending", "unknown", "factory_reset":
	default:
		return fmt.Errorf("collect: unknown cleanup state %q", r.Cleanup)
	}
	if o := r.CleanupError; o != nil && (!knownFailure(o.Failure) || r.Cleanup == "factory_reset") {
		return errors.New("collect: invalid cleanup error class or stale error after reset")
	}
	if !r.Redacted {
		if _, ok := r.Runs[r.RunID]; r.RunID == "" || !ok {
			return errors.New("collect: missing run provenance")
		}
		for id, run := range r.Runs {
			if id == "" || (r.Source == "fake" && run.Backend != "fakeyk") || (r.Source == "hardware" && run.Backend != "pcsc") {
				return errors.New("collect: run provenance does not match report source")
			}
		}
	}
	for id, p := range r.Probes {
		if id == "" || p.Status == "" {
			return errors.New("collect: missing probe id or status")
		}
		for _, o := range p.Observations {
			if !knownFailure(o.Failure) {
				return fmt.Errorf("collect: unknown exchange failure class for probe %q", id)
			}
		}
		for _, run := range p.RunIDs {
			if _, ok := r.Runs[run]; !ok {
				return fmt.Errorf("collect: probe %q references missing run", id)
			}
		}
	}
	return nil
}

func (r *Report) checkIdentity(source string, device DeviceInfo) error {
	if err := r.validate(); err != nil {
		return err
	}
	if r.Redacted || r.Device.Serial == 0 || r.Device.Firmware == "" {
		return errors.New("collect: cannot identify device from a redacted or incomplete report")
	}
	if r.Source != source || r.Device.Serial != device.Serial || r.Device.Firmware != device.Firmware || r.Device.FIPS != device.FIPS {
		return errors.New("collect: source, serial, firmware, or FIPS identity mismatch")
	}
	return nil
}

// CheckDevice verifies device identity, reader, collector build and runtime
// before same-run resume. Use the loaded report (including its run ID and
// cleanup state) after this check. A reader change requires a separate run.
func (r *Report) CheckDevice(source string, device DeviceInfo) error {
	if err := r.checkIdentity(source, device); err != nil {
		return err
	}
	if len(r.Runs) != 1 {
		return errors.New("collect: resume requires a single-run checkpoint")
	}
	old, now := r.Runs[r.RunID], currentRun(source, device.Reader)
	if device.Reader == "" || device.Reader != r.Device.Reader || old.Reader != now.Reader {
		return errors.New("collect: checkpoint reader mismatch; use a new run")
	}
	if old.OS != now.OS || old.Arch != now.Arch || old.GoVersion != now.GoVersion || old.Backend != now.Backend ||
		old.CollectorVersion != now.CollectorVersion || old.Revision != now.Revision || old.Modified != now.Modified ||
		old.ExecutableSHA256 != now.ExecutableSHA256 {
		return errors.New("collect: checkpoint collector build or runtime mismatch; use a new run")
	}
	return nil
}

// Preserve integers in arbitrary facts across load -> save/merge, including
// integers larger than float64 can represent. The outer v2 decoder enforces
// unique keys, valid UTF-8, case-sensitive field names, and a single document.
var reportNumbers = jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(raw []byte, m *map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(m)
}))

var reportHex = jsonv2.WithMarshalers(jsonv2.MarshalFunc(func(b []byte) ([]byte, error) {
	return json.Marshal(hex.EncodeToString(b))
}))

func reportJSON(v any) ([]byte, error) {
	b, err := jsonv2.Marshal(v, reportHex)
	if err != nil {
		return nil, err
	}
	// Facts can be structs in a live run and maps after load. Sort both
	// representations identically without rounding numbers through float64.
	raw := jsontext.Value(b)
	if err := raw.Format(jsontext.ReorderRawObjects(true), jsontext.WithIndent("  ")); err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func decodeReport(b []byte) (*Report, error) {
	r := new(Report)
	if err := jsonv2.Unmarshal(b, r, reportNumbers, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.Redacted {
		// A label in an imported file does not prove it has been sanitized.
		r = RedactReport(r)
	}
	return r, nil
}

// SaveReport replaces path with a complete mode-0600 checkpoint. Sync the
// file before rename and the containing directory afterward. A directory sync
// error means the replacement is visible but its crash durability is unknown.
// Callers should serialize writes to the same checkpoint.
func SaveReport(path string, r *Report) error {
	if r != nil && r.Redacted && r.SchemaVersion == ReportSchemaVersion {
		r = RedactReport(r)
	}
	if err := r.validate(); err != nil {
		return err
	}
	b, err := reportJSON(r)
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".report-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func LoadReport(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeReport(b)
}

// MergeReports combines checkpoints for one device when neither report has
// an active probe or unresolved cleanup. A skipped placeholder yields to an
// actual observation. Other overlaps must be exactly equal, including private
// transcript evidence.
// The first report is the base run; every imported probe retains attribution.
func MergeReports(a, b *Report) (*Report, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	if err := a.checkIdentity(b.Source, b.Device); err != nil {
		return nil, err
	}
	for _, r := range []*Report{a, b} {
		if r.Redacted || r.ActiveProbe != "" || r.CleanupError != nil || r.Cleanup == "unknown" || r.Cleanup == "reset_pending" {
			return nil, errors.New("collect: cannot merge a redacted or unfinished checkpoint")
		}
		if len(r.Probes) != 0 && r.Cleanup != "factory_reset" {
			return nil, errors.New("collect: missing cleanup confirmation for a contributing run")
		}
	}
	// Start with detached JSON values; compare an in-memory probe the same
	// way as one loaded from disk, regardless of its original Go fact types.
	clone := func(r *Report) (*Report, error) {
		data, err := reportJSON(r)
		if err != nil {
			return nil, err
		}
		return decodeReport(data)
	}
	out, err := clone(a)
	if err != nil {
		return nil, err
	}
	other, err := clone(b)
	if err != nil {
		return nil, err
	}
	for id, run := range other.Runs {
		if old, ok := out.Runs[id]; ok && old != run {
			return nil, fmt.Errorf("collect: conflicting provenance for run %q", id)
		}
		out.Runs[id] = run
	}
	for id, p := range other.Probes {
		runs := p.RunIDs
		if len(runs) == 0 {
			runs = []string{other.RunID}
		}
		p.RunIDs = nil
		if old, ok := out.Probes[id]; ok {
			switch {
			case old.Status != "skipped" && skippedPlaceholder(p):
				continue
			case skippedPlaceholder(old) && p.Status != "skipped":
				// No observations to combine; use the run that executed it.
			default:
				ids := old.RunIDs
				if len(ids) == 0 {
					ids = []string{out.RunID}
				}
				old.RunIDs = nil
				if !reflect.DeepEqual(old, p) {
					return nil, fmt.Errorf("collect: conflicting results for probe %q", id)
				}
				runs = append(runs, ids...)
			}
		}
		slices.Sort(runs)
		runs = slices.Compact(runs)
		if len(runs) != 1 || runs[0] != out.RunID {
			p.RunIDs = runs
		}
		out.Probes[id] = p
	}
	return out, nil
}

func skippedPlaceholder(p ProbeResult) bool {
	return p.Status == "skipped" && len(p.Facts) == 0 && len(p.Volatile) == 0 && len(p.Observations) == 0
}
