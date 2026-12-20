package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// paritySerial is the serial number of every fake card in parity checks.
const paritySerial = 12345678

// parityScratch is the public data object that the collector's storage probes
// write first.
const parityScratch = 0x5fa1ff

// parityManagementKey holds management keys of up to 32 bytes that differ from
// the factory key and have distinct 3DES subkeys.
var parityManagementKey = []byte("piv parity management key 0-31!!")

// The credentials of the collector's P probes, whose values matter to the PIN
// complexity rules of FIPS firmware: eight distinct digits each, and a 24-byte
// management key with distinct 3DES subkeys.
const parityPIN, parityPUK, parityUnblockPIN = "57319486", "84629513", "64279518"

var parityPolicyKey = []byte("piv-test01234567example!")

// Raw commands of the collector's P probes.
var (
	parityGetVersion   = shortAPDU(pivtest.InsGetVersion, 0x00, 0x00, nil)
	parityPINStatusCmd = shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, nil)
	parityLogout       = shortAPDU(pivtest.InsVerify, 0xff, pivtest.KeyPIN, nil)
)

// parityNewer is the newer object B of the fragile object trials, written
// after the older object A, parityScratch.
const parityNewer = 0x5fc10d

// residentSlots are the slots in which the collector generates resident keys,
// in its order: the four standard key slots, then the twenty retired key
// management slots.
var residentSlots = []byte{
	0x9a, 0x9c, 0x9d, 0x9e,
	0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
	0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
}

// parityIdleLifecycle is why no parity check compares probe H.idle_lifecycle.
const parityIdleLifecycle = "measures the OS PC/SC stack, not the firmware: on Linux pcsc-lite, PIN verification " +
	"survived reconnecting 0s and 5s after closing, but not 2s, 8s, or 11s; fakeyk approximates the stack " +
	"with one idle window rather than hard-coding a non-monotonic 2s rule as firmware behavior"

// hardwareParitySpec pairs a fake firmware profile with the redacted hardware
// report of the same firmware.
type hardwareParitySpec struct {
	fw   *fakeyk.Firmware
	path string
	// explicitlyExcluded maps the probes that no parity check compares to
	// the reason why.
	explicitlyExcluded map[string]string
}

// parityRetired maps the probes that earlier collectors ran, and that
// reports may still hold, to why no parity check compares them.
var parityRetired = map[string]string{
	"A.select.oath":    parityNonPIVSelect,
	"A.select.fido":    parityNonPIVSelect,
	"A.select.hsmauth": parityNonPIVSelect,
}

const parityNonPIVSelect = "selects a non-PIV application, which fakeyk does not model; its response depends on " +
	"per-unit configuration such as an OATH access key"

// runHardwareReportParity replays the probes of a redacted hardware report
// (testdata/hardware, collected by cmd/piv-collect) on new fake cards of the
// matching firmware profile and PC/SC stack. It checks selected observations
// (status words and data lengths of response APDUs) and derived facts against
// the hardware, and that every probe of the report is compared or explicitly
// excluded. That accounts for probes, but does not replay every transcript
// exhaustively: G.single_object_boundary checks the boundary sizes rather
// than every intermediate step of the size search, and
// G.resident_rsa_capacity generates one RSA key instead of 24.
func runHardwareReportParity(t *testing.T, spec hardwareParitySpec) {
	t.Helper()
	report := loadHardwareReport(t, spec.path)
	if d := report.Device; d.Firmware != spec.fw.Version().String() || d.FIPS != spec.fw.FIPS() {
		t.Fatalf("%s reports firmware %s (FIPS %v), not %v", spec.path, d.Firmware, d.FIPS, spec.fw)
	}
	p := parity{hardwareParitySpec: spec, pcsc: parityPCSCProfile(t, report), report: report, covered: make(map[string]bool)}
	ran := 0
	for _, check := range parityChecks {
		t.Run(check.name, func(t *testing.T) {
			ran++
			check.run(t, p)
		})
	}
	t.Run("Coverage", func(t *testing.T) {
		if ran < len(parityChecks) {
			t.Skip("comparing every probe needs every parity check")
		}
		p.checkCoverage(t)
	})
}

// parityChecks compare a fake firmware profile with a hardware report, one
// group of probes at a time.
var parityChecks = []struct {
	name string
	run  func(t *testing.T, p parity)
}{
	// A, B, and I: identity, objects, metadata, and APDU framing.
	{"Transcripts", parityTranscripts},
	{"Discovery", parityDiscovery},
	{"Version", parityVersion},
	{"ReadConfig", parityReadConfig},
	{"AttestationCertificate", parityAttestationCertificate},
	{"Metadata", parityMetadata},
	{"PendingResponse", parityPendingResponse},
	// C and D: credentials and management keys.
	{"PINRecovery", parityPINRecovery},
	{"SetPINRetries", paritySetPINRetries},
	{"FIPSFactoryCredentials", parityFIPSFactoryCredentials},
	{"ManagementKeys", parityManagementKeys},
	{"OneWayAuthentication", parityOneWayAuthentication},
	// E: keys.
	{"DefaultSlotPolicies", parityDefaultSlotPolicies},
	{"Algorithms", parityAlgorithms},
	{"AttestGenerated", parityAttestGenerated},
	{"SlotCertificate", paritySlotCertificate},
	{"ImportKey", parityImportKey},
	{"MoveDeleteKey", parityMoveDeleteKey},
	{"ResidentSlots", parityResidentSlots},
	{"SlotObjects", paritySlotObjects},
	// F: PIN and touch policies.
	{"Policies", parityPolicies},
	// G: data object storage.
	{"ObjectLifecycle", parityObjectLifecycle},
	{"ObjectSizeLimit", parityObjectSizeLimit},
	{"StorageCapacity", parityStorageCapacity},
	{"ResidentRSACapacity", parityResidentRSACapacity},
	// H: PC/SC transactions and sharing.
	{"Transaction", parityTransaction},
	{"ShareModes", parityShareModes},
	// G: fragile data objects.
	{"FragileObjects", parityFragileObjects},
	// P: PIN sessions, credential rules, provisioning policies, and RESET.
	{"PINTransitions", parityPINTransitions},
	{"Reselect", parityReselect},
	{"FailedSelect", parityFailedSelect},
	{"PINAlwaysIntervening", parityPINAlwaysIntervening},
	{"CredentialRules", parityCredentialRules},
	{"ExplicitNever", parityExplicitNever},
	{"Provisioning", parityProvisioning},
	{"ProtectedObject", parityProtectedObject},
	{"Reset", parityReset},
}

// hwReport is the part of a redacted hardware report that parity checks read.
// It is decoded here, rather than with the collect package, to keep the
// conformance tests independent of the collector.
type hwReport struct {
	Device struct {
		Firmware string `json:"firmware"`
		FIPS     bool   `json:"fips"`
	} `json:"device"`
	Runs map[string]struct {
		OS string `json:"os"`
	} `json:"runs"`
	Probes map[string]hwProbe `json:"probes"`
}

// hwProbe is the result of one probe: its status (such as ok, unsupported,
// or skipped), facts derived from its responses, and the status word and data
// length of every response APDU, labeled with the step (operation) that sent
// the command.
type hwProbe struct {
	Status       string                     `json:"status"`
	Facts        map[string]json.RawMessage `json:"facts"`
	Observations []hwObservation            `json:"observations"`
}

// hwObservation is a response APDU of a probe, labeled with its step.
type hwObservation struct {
	Step          string `json:"step"`
	SW            string `json:"sw"`
	ResponseBytes int    `json:"response_bytes"`
}

// hwAPDU is a response APDU as hardware reports record it.
type hwAPDU struct {
	SW    string // status word, in hex
	Bytes int    // length of the response data
}

func (a hwAPDU) String() string { return fmt.Sprintf("%s/%d", a.SW, a.Bytes) }

// hwTLV is the shape of a BER-TLV in report facts.
type hwTLV struct {
	Tag          string `json:"tag"`
	LengthOctets int    `json:"length_octets"`
	ValueBytes   int    `json:"value_bytes"`
}

// hwExtension describes a certificate extension in report facts, with the
// value of the public Yubico extensions (see parityExtensions).
type hwExtension struct {
	OID        string `json:"oid"`
	Critical   bool   `json:"critical"`
	ValueBytes int    `json:"value_bytes"`
	ValueHex   string `json:"value_hex,omitempty"`
}

func loadHardwareReport(t *testing.T, path string) *hwReport {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := new(hwReport)
	if err := json.Unmarshal(b, r); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return r
}

// parityPCSCProfile returns the fake PC/SC profile of the OS that every run of
// report collected its probes on.
func parityPCSCProfile(t *testing.T, report *hwReport) fakeyk.PCSCProfile {
	t.Helper()
	var goos string
	for id, run := range report.Runs {
		if goos != "" && run.OS != goos {
			t.Fatalf("hardware report runs on both %s and %s (run %s)", goos, run.OS, id)
		}
		goos = run.OS
	}
	profile, ok := map[string]fakeyk.PCSCProfile{
		"darwin": fakeyk.PCSCProfileMacOS,
		"linux":  fakeyk.PCSCProfileLinuxPCSCLite,
	}[goos]
	if !ok {
		t.Fatalf("hardware report runs on %q, which has no fake PC/SC profile", goos)
	}
	return profile
}

// parity checks a fake firmware profile against a hardware report of the same
// firmware.
type parity struct {
	hardwareParitySpec
	pcsc   fakeyk.PCSCProfile
	report *hwReport
	// covered records the probes that checks compared the fake against.
	covered map[string]bool
}

// target returns a new fake card, in factory state like the freshly reset key
// each probe ran on, behind the PC/SC stack the report was collected on.
func (p parity) target(t *testing.T) target {
	t.Helper()
	return fakeTarget(t, p.fw, paritySerial, p.pcsc)
}

// parityConnect opens an exclusive connection outside a transaction and
// selects PIV, like the connection the collector runs each probe on.
func parityConnect(t *testing.T, tg target) *pivtest.Conn {
	t.Helper()
	return tg.openConn(t, smartcard.Exclusive, false)
}

// open connects to a new fake card like parityConnect.
func (p parity) open(t *testing.T) *pivtest.Conn {
	t.Helper()
	return parityConnect(t, p.target(t))
}

func (p parity) probe(t *testing.T, id string) hwProbe {
	t.Helper()
	pr, ok := p.report.Probes[id]
	if !ok {
		t.Fatalf("hardware report has no probe %s", id)
	}
	p.covered[id] = true
	return pr
}

// checkCoverage checks that the parity checks compared every probe of the
// report, except the explicitly excluded and the retired ones.
func (p parity) checkCoverage(t *testing.T) {
	excluded := p.explicitlyExcluded
	for _, id := range slices.Sorted(maps.Keys(p.report.Probes)) {
		reason, isExcluded := excluded[id]
		if retired, isRetired := parityRetired[id]; isRetired {
			reason, isExcluded = retired, true
		}
		switch {
		case isExcluded && p.covered[id]:
			t.Errorf("probe %s is compared, but explicitly excluded: %s", id, reason)
		case !isExcluded && !p.covered[id]:
			t.Errorf("no parity check compares probe %s", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(excluded)) {
		if _, ok := p.report.Probes[id]; !ok {
			t.Errorf("explicitly excluded probe %s is not in the report", id)
		}
	}
}

// fact decodes the fact key of probe into v.
func (p parity) fact(t *testing.T, probe, key string, v any) {
	t.Helper()
	raw, ok := p.probe(t, probe).Facts[key]
	if !ok {
		t.Fatalf("hardware report has no fact %s in %s", key, probe)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("hardware report fact %s in %s: %v", key, probe, err)
	}
}

// checkFact reports an error unless got, encoded as JSON, equals the fact key
// of probe.
func (p parity) checkFact(t *testing.T, probe, key string, got any) {
	t.Helper()
	var want, gotValue any
	p.fact(t, probe, key, &want)
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &gotValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotValue, want) {
		t.Errorf("%s %s = %s, hardware reported %s", probe, key, b, p.probe(t, probe).Facts[key])
	}
}

// checkFacts reports an error unless got holds exactly the facts of probe
// whose keys start with prefix, with the same values.
func (p parity) checkFacts(t *testing.T, probe, prefix string, got map[string]any) {
	t.Helper()
	facts := p.probe(t, probe).Facts
	for _, key := range slices.Sorted(maps.Keys(facts)) {
		if _, ok := got[key]; !ok && strings.HasPrefix(key, prefix) {
			t.Errorf("%s %s: hardware reported %s, the fake nothing", probe, key, facts[key])
		}
	}
	for _, key := range slices.Sorted(maps.Keys(got)) {
		if _, ok := facts[key]; !ok {
			t.Errorf("%s %s: the fake reported %v, hardware nothing", probe, key, got[key])
			continue
		}
		p.checkFact(t, probe, key, got[key])
	}
}

// steps returns the response APDUs recorded for step of probe: the APDU named
// step, the GET RESPONSE continuations of raw reads (step.more.N), every APDU
// of a higher-level operation (step.N), such as the management key
// authentication before a GENERATE, and the fragments of chained storage
// commands (step_part_N). A step that the probe repeats must name its
// occurrence, counting from 1, as step#N.
func (p parity) steps(t *testing.T, probe, step string) []hwAPDU {
	t.Helper()
	name, nth := step, 0
	if i := strings.LastIndexByte(step, '#'); i >= 0 {
		n, err := strconv.Atoi(step[i+1:])
		if err != nil || n < 1 {
			t.Fatalf("invalid step %q", step)
		}
		name, nth = step[:i], n
	}
	var occurrences [][]hwAPDU
	in := false
	for _, o := range p.probe(t, probe).Observations {
		member := o.Step == name || strings.HasPrefix(o.Step, name+".") || strings.HasPrefix(o.Step, name+"_part_")
		start := o.Step == name || o.Step == name+".1" || o.Step == name+"_part_1"
		if !member {
			in = false
			continue
		}
		if start || !in {
			occurrences = append(occurrences, nil)
			in = true
		}
		last := &occurrences[len(occurrences)-1]
		*last = append(*last, hwAPDU{o.SW, o.ResponseBytes})
	}
	switch {
	case len(occurrences) == 0:
		t.Fatalf("hardware report has no step %s in %s", name, probe)
	case nth == 0 && len(occurrences) > 1:
		t.Fatalf("step %s occurs %d times in %s; name one as %s#N", name, len(occurrences), probe, name)
	case nth > len(occurrences):
		t.Fatalf("step %s occurs %d times in %s, not %d", name, len(occurrences), probe, nth)
	case nth == 0:
		nth = 1
	}
	return occurrences[nth-1]
}

// sw returns the status word that ended step of probe.
func (p parity) sw(t *testing.T, probe, step string) uint16 {
	t.Helper()
	apdus := p.steps(t, probe, step)
	sw, err := strconv.ParseUint(apdus[len(apdus)-1].SW, 16, 16)
	if err != nil {
		t.Fatalf("hardware report step %s in %s: %v", step, probe, err)
	}
	return uint16(sw)
}

// checkReplay sends the raw command cmd for step of probe, reads any 61xx
// continuations, checks every response APDU against the hardware, and the
// fact named after step if the probe has one, and returns the response data
// and the final status word.
func (p parity) checkReplay(t *testing.T, yk *pivtest.Conn, probe, step string, cmd []byte) ([]byte, uint16) {
	t.Helper()
	return p.replayRaw(t, yk, probe, step, cmd, true)
}

// replayRaw is checkReplay, except that unless lengths it compares only the
// status words, for a response whose length depends on state that the fake
// does not model.
func (p parity) replayRaw(t *testing.T, yk *pivtest.Conn, probe, step string, cmd []byte, lengths bool) ([]byte, uint16) {
	t.Helper()
	data, got, sw := parityReplay(t, yk, cmd)
	want := p.steps(t, probe, step)
	if lengths && !slices.Equal(got, want) || !lengths && !sameStatusWords(got, want) {
		t.Errorf("%s %s: % x answered %v, hardware answered %v", probe, step, cmd, got, want)
	}
	if _, ok := p.probe(t, probe).Facts[step]; !ok {
		return data, sw
	}
	fact := parityReadFact(got)
	if lengths {
		p.checkFact(t, probe, step, fact)
		return data, sw
	}
	var hw map[string]any
	p.fact(t, probe, step, &hw)
	for _, key := range []string{"start_sw", "end_sw"} {
		if hw[key] != fact[key] {
			t.Errorf("%s %s %s = %v, hardware reported %v", probe, step, key, fact[key], hw[key])
		}
	}
	return data, sw
}

// parityReadFact returns the fact that the collector records for a read that
// it continues with GET RESPONSE while the card answers 61xx: the first and
// last status words, the data length of each response APDU, and, for a
// chained response that completes, the length that followed the first APDU.
func parityReadFact(apdus []hwAPDU) map[string]any {
	chunks, total := make([]int, len(apdus)), 0
	for i, a := range apdus {
		chunks[i] = a.Bytes
		total += a.Bytes
	}
	first, last := apdus[0].SW, apdus[len(apdus)-1].SW
	fact := map[string]any{"start_sw": first, "end_sw": last, "chunk_bytes": chunks}
	if strings.HasPrefix(first, "61") && last == "9000" {
		fact["bytes_remaining_after_start"] = total - chunks[0]
	}
	return fact
}

// parityReplay sends cmd and then, like the collector, GET RESPONSE for the
// remaining length while the card answers 61xx. It returns the response data,
// every response APDU, and the final status word.
func parityReplay(t *testing.T, yk *pivtest.Conn, cmd []byte) ([]byte, []hwAPDU, uint16) {
	t.Helper()
	var data []byte
	var apdus []hwAPDU
	for {
		resp, sw, err := yk.RawTransmit(cmd)
		if err != nil {
			t.Fatalf("% x: %v", cmd, err)
		}
		data = append(data, resp...)
		apdus = append(apdus, hwAPDU{fmt.Sprintf("%04x", sw), len(resp)})
		if sw>>8 != 0x61 {
			return data, apdus, sw
		}
		if len(resp) == 0 {
			t.Fatalf("% x: empty response with SW %04x", cmd, sw)
		}
		cmd = []byte{0x00, pivtest.InsGetResponse, 0x00, 0x00, byte(sw)}
	}
}

// parityRecorder is a card connection that records the response APDUs passing
// through it, like the collector records those of each pivtest operation.
type parityRecorder struct {
	smartcard.Conn
	apdus []hwAPDU
}

func (r *parityRecorder) Transmit(cmd []byte) ([]byte, error) {
	resp, err := r.Conn.Transmit(cmd)
	if n := len(resp) - 2; err == nil && n >= 0 {
		r.apdus = append(r.apdus, hwAPDU{fmt.Sprintf("%04x", binary.BigEndian.Uint16(resp[n:])), n})
	}
	return resp, err
}

// checkOp runs op, the pivtest operation behind step of probe, on a
// connection that records its response APDUs, checks them against the
// hardware, and returns the error of op. It stops the test if op fails where
// the hardware step succeeded.
func (p parity) checkOp(t *testing.T, yk *pivtest.Conn, probe, step string, op func(*pivtest.Conn) error) error {
	t.Helper()
	_, err := p.replayOp(t, yk, probe, step, op, slices.Equal[[]hwAPDU])
	return err
}

// checkRandomOp is like checkOp for operations whose responses vary in length
// from run to run, such as ECDSA signatures (see sameStatusWords).
func (p parity) checkRandomOp(t *testing.T, yk *pivtest.Conn, probe, step string, op func(*pivtest.Conn) error) error {
	t.Helper()
	_, err := p.replayOp(t, yk, probe, step, op, sameStatusWords)
	return err
}

// sameStatusWords compares only the number of response APDUs and their
// status words, with every 61xx alike.
func sameStatusWords(got, want []hwAPDU) bool {
	return slices.EqualFunc(got, want, func(a, b hwAPDU) bool {
		return a.SW == b.SW || strings.HasPrefix(a.SW, "61") && strings.HasPrefix(b.SW, "61")
	})
}

// replayOp is checkOp with the comparison same, and also returns the
// recorded response APDUs.
func (p parity) replayOp(t *testing.T, yk *pivtest.Conn, probe, step string, op func(*pivtest.Conn) error, same func(got, want []hwAPDU) bool) ([]hwAPDU, error) {
	t.Helper()
	rec := &parityRecorder{Conn: yk.Raw()}
	err := op(pivtest.New(rec))
	if want := p.steps(t, probe, step); !same(rec.apdus, want) {
		t.Errorf("%s %s answered %v, hardware answered %v", probe, step, rec.apdus, want)
	}
	if err != nil && p.sw(t, probe, step) == pivtest.SWOK {
		t.Fatalf("%s %s: %v, where the hardware succeeded", probe, step, err)
	}
	return rec.apdus, err
}

func verifyTestPIN(c *pivtest.Conn) error { return c.VerifyPIN(testPIN) }
func authTestKey(c *pivtest.Conn) error   { return c.AuthMgmt(testKey) }

// changePINPUK replaces the factory PIN and PUK with testPIN like the
// collector (steps set_pin and set_puk), in their occurrence n.
func (p parity) changePINPUK(t *testing.T, yk *pivtest.Conn, probe string, n int) error {
	t.Helper()
	if err := p.checkOp(t, yk, probe, fmt.Sprintf("set_pin#%d", n), func(c *pivtest.Conn) error {
		return c.ChangePIN(pivtest.DefaultPIN, testPIN)
	}); err != nil {
		return err
	}
	return p.checkOp(t, yk, probe, fmt.Sprintf("set_puk#%d", n), func(c *pivtest.Conn) error {
		return c.ChangePUK(pivtest.DefaultPUK, testPIN)
	})
}

// provision replaces the factory PIN, PUK, and management key with testPIN
// and testKey, like the collector before most key probes.
func (p parity) provision(t *testing.T, yk *pivtest.Conn, probe string) {
	t.Helper()
	if p.changePINPUK(t, yk, probe, 1) != nil {
		t.Fatal("changing the factory PIN and PUK failed")
	}
	p.checkOp(t, yk, probe, "set_management#1", func(c *pivtest.Conn) error {
		return c.SetMgmtKey(pivtest.DefaultMgmtKey, testKey)
	})
}

// generate checks the GENERATE of step of probe, which authenticates with
// mgmtKey first unless it is nil, and returns the generated key.
func (p parity) generate(t *testing.T, yk *pivtest.Conn, probe, step string, mgmtKey []byte, slot, alg, pinPolicy, touchPolicy byte) (crypto.PublicKey, error) {
	t.Helper()
	var pub crypto.PublicKey
	err := p.checkOp(t, yk, probe, step, func(c *pivtest.Conn) (err error) {
		pub, err = c.GenerateKey(mgmtKey, slot, alg, pinPolicy, touchPolicy)
		return err
	})
	return pub, err
}

// readDeviceCertificate reads the device attestation certificate (step
// read_attestation_certificate of probe).
func (p parity) readDeviceCertificate(t *testing.T, yk *pivtest.Conn, probe string) *x509.Certificate {
	t.Helper()
	var cert *x509.Certificate
	p.checkOp(t, yk, probe, "read_attestation_certificate", func(c *pivtest.Conn) error {
		cert, _ = readDeviceAttestCert(t, c)
		return nil
	})
	return cert
}

// checkSlotAttestation reports whether cert attests the key pub of slot like
// the hardware's: issued and signed by the device attestation certificate,
// named after the slot, and with Yubico extensions holding the reported
// firmware version and form factor and the key's policies. It reports an
// error for each mismatch.
func (p parity) checkSlotAttestation(t *testing.T, issuer, cert *x509.Certificate, slot byte, pub crypto.PublicKey, pinPolicy, touchPolicy byte) bool {
	t.Helper()
	ok := true
	fail := func(format string, args ...any) {
		t.Helper()
		t.Errorf("slot %02x attestation: %s", slot, fmt.Sprintf(format, args...))
		ok = false
	}
	if err := issuer.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		fail("not signed by the device attestation key: %v", err)
	}
	if !bytes.Equal(cert.RawIssuer, issuer.RawSubject) {
		fail("issuer %q, want %q", cert.Issuer, issuer.Subject)
	}
	if want := fmt.Sprintf("YubiKey PIV Attestation %02x", slot); cert.Subject.CommonName != want {
		fail("subject %q, want %q", cert.Subject.CommonName, want)
	}
	if key, isKey := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !isKey || !key.Equal(pub) {
		fail("attests a key other than the generated one")
	}
	// The extension holds READ CONFIG tag 04, whose FIPS bit (80) the report
	// records apart from the form factor.
	var formFactor byte
	var fips bool
	p.fact(t, "A.read_config", "page_0.form_factor", &formFactor)
	p.fact(t, "A.read_config", "page_0.fips", &fips)
	if fips {
		formFactor |= 0x80
	}
	v := p.fw.Version()
	want := map[string][]byte{
		oidYubicoFirmwareVersion.String(): {byte(v.Major), byte(v.Minor), byte(v.Patch)},
		oidYubicoKeyPolicy.String():       {pinPolicy, touchPolicy},
		oidYubicoFormFactor.String():      {formFactor},
	}
	for _, ext := range cert.Extensions {
		if w, isWanted := want[ext.Id.String()]; isWanted {
			if !bytes.Equal(ext.Value, w) {
				fail("extension %s = %x, want %x", ext.Id, ext.Value, w)
			}
			delete(want, ext.Id.String())
		}
	}
	for _, oid := range slices.Sorted(maps.Keys(want)) {
		fail("no extension %s", oid)
	}
	return ok
}

// probeGetData returns GET DATA of object id with the shortest tag, like the
// collector: one byte for the Discovery Object and two for the BIT GT.
func probeGetData(id uint32) []byte {
	tag := bytes.TrimLeft([]byte{byte(id >> 16), byte(id >> 8), byte(id)}, "\x00")
	return shortAPDU(pivtest.InsGetData, 0x3f, 0xff, pivtest.EncodeTLV(0x5c, tag))
}

// parityStatusWord returns 9000 if a pivtest operation succeeded, or the
// status word it failed with.
func parityStatusWord(t *testing.T, err error) uint16 {
	t.Helper()
	var sw pivtest.SWError
	switch {
	case err == nil:
		return pivtest.SWOK
	case errors.As(err, &sw):
		return uint16(sw)
	}
	t.Fatal(err)
	return 0
}

// parityTLV returns the value at the path of nested tags in b, failing the
// test if it is malformed or missing.
func parityTLV(t *testing.T, b []byte, tags ...uint) []byte {
	t.Helper()
	for _, tag := range tags {
		tlvs, err := pivtest.ParseTLVs(b)
		if err != nil {
			t.Fatalf("parsing %x: %v", b, err)
		}
		i := slices.IndexFunc(tlvs, func(tlv pivtest.TLV) bool { return tlv.Tag == tag })
		if i < 0 {
			t.Fatalf("no tag %02x in %x", tag, b)
		}
		b = tlvs[i].Value
	}
	return b
}

// parityTLVShapes walks the BER-TLVs in b and returns their shapes as
// hardware reports record them: the tag and the length octets as encoded,
// not as a minimal encoding of the value length would be.
func parityTLVShapes(t *testing.T, b []byte) []hwTLV {
	t.Helper()
	shapes := []hwTLV{}
	for rest := b; len(rest) > 0; {
		tagEnd := 1
		if rest[0]&0x1f == 0x1f { // later tag bytes continue while bit 8 is set
			for tagEnd < len(rest) && rest[tagEnd]&0x80 != 0 {
				tagEnd++
			}
			tagEnd++
		}
		if tagEnd >= len(rest) {
			t.Fatalf("truncated BER-TLV %x in %x", rest, b)
		}
		octets, n := 1, int(rest[tagEnd])
		if n&0x80 != 0 { // 81 to 83, then 1 to 3 length bytes
			octets += n & 0x7f
			if octets == 1 || octets > 4 || tagEnd+octets > len(rest) {
				t.Fatalf("unsupported BER length in %x in %x", rest, b)
			}
			n = 0
			for _, c := range rest[tagEnd+1 : tagEnd+octets] {
				n = n<<8 | int(c)
			}
		}
		value := tagEnd + octets
		if n > len(rest)-value {
			t.Fatalf("truncated BER-TLV %x in %x", rest, b)
		}
		shapes = append(shapes, hwTLV{hex.EncodeToString(rest[:tagEnd]), octets, n})
		rest = rest[value+n:]
	}
	return shapes
}

// parityTranscripts replays the read-only probes of groups A, B, and I, each
// on a new card, and compares every response APDU.
func parityTranscripts(t *testing.T, p parity) {
	type step struct {
		name string
		cmd  []byte
	}
	type script struct {
		probe string
		steps []step
	}
	restorePIV := step{"restore_piv", shortAPDU(pivtest.InsSelect, 0x04, 0x00, pivtest.AIDPIV)}
	getVersion := []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00}
	discovery := probeGetData(0x7e)
	printedInfo := []byte{0x5c, 0x03, 0x5f, 0xc1, 0x09}
	emptyCertificate := []byte{0x5c, 0x03, 0x5f, 0xc1, 0x05}
	shortSelector := []byte{0x5c, 0x03, 0x5f, 0xc1}

	scripts := []script{
		{"A.objects.bitgt", []step{{"get_data.7f61", probeGetData(0x7f61)}}},
		{"I.get_data_validation", []step{
			{"empty_certificate.normal", shortAPDU(pivtest.InsGetData, 0x3f, 0xff, emptyCertificate)},
			{"empty_certificate.invalid_params", shortAPDU(pivtest.InsGetData, 0x00, 0x00, emptyCertificate)},
			{"printed_info.normal", shortAPDU(pivtest.InsGetData, 0x3f, 0xff, printedInfo)},
			{"printed_info.invalid_params", shortAPDU(pivtest.InsGetData, 0x00, 0x00, printedInfo)},
			{"short_selector.normal", shortAPDU(pivtest.InsGetData, 0x3f, 0xff, shortSelector)},
			{"short_selector.invalid_params", shortAPDU(pivtest.InsGetData, 0x00, 0x00, shortSelector)},
		}},
	}

	for _, s := range []struct {
		name   string
		p1, p2 byte
		aid    []byte
	}{
		{"piv_5", 0x04, 0x00, pivtest.AIDPIV},
		{"piv_9", 0x04, 0x00, []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00}},
		{"piv_11", 0x04, 0x00, []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}},
		{"management", 0x04, 0x00, pivtest.AIDManagement},
		{"otp", 0x04, 0x00, pivtest.AIDOTP[:7]},
		{"openpgp", 0x04, 0x00, pivtest.AIDOpenPGP},
		{"absent", 0x04, 0x00, []byte{0xa0, 0x00, 0x00, 0x03, 0x09}},
		{"piv_fcp", 0x04, 0x04, pivtest.AIDPIV},
		{"piv_invalid_p1", 0x7f, 0x00, pivtest.AIDPIV},
		{"piv_invalid_p2", 0x04, 0xff, pivtest.AIDPIV},
	} {
		scripts = append(scripts, script{"A.select." + s.name, []step{
			{"select", shortAPDU(pivtest.InsSelect, s.p1, s.p2, s.aid)}, restorePIV,
		}})
	}

	// parityDiscovery checks the read of 7E, and parityAttestationCertificate
	// that of 5FFF01.
	objects := script{probe: "A.objects"}
	ids := []uint32{0x5f0000, 0x5fa100, 0x5fff00, 0x5fffff}
	for id := uint32(0x5fc101); id <= 0x5fc121; id++ {
		ids = append(ids, id)
	}
	for _, id := range ids {
		objects.steps = append(objects.steps, step{fmt.Sprintf("get_data.%x", id), probeGetData(id)})
	}
	scripts = append(scripts, objects)

	metadata := script{"A.metadata", []step{{"verify_empty", shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, nil)}}}
	refs := []byte{0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0xf9}
	for ref := byte(0x82); ref <= 0x95; ref++ {
		refs = append(refs, ref)
	}
	for _, ref := range refs {
		metadata.steps = append(metadata.steps, step{fmt.Sprintf("ref_%02x", ref), shortAPDU(pivtest.InsGetMetadata, 0x00, ref, nil)})
	}
	scripts = append(scripts, metadata)
	for _, ref := range []byte{0x00, 0x96, 0x99} {
		scripts = append(scripts, script{fmt.Sprintf("A.metadata.%02x", ref), []step{
			{fmt.Sprintf("ref_%02x", ref), shortAPDU(pivtest.InsGetMetadata, 0x00, ref, nil)},
		}})
	}

	framing := script{"B.framing", []step{{"version.case1", getVersion}, {"discovery.case3", discovery}}}
	for _, le := range []byte{0x00, 0x01, 0x03, 0x40} {
		framing.steps = append(framing.steps,
			step{fmt.Sprintf("version.case2.le_%02x", le), slices.Concat(getVersion, []byte{le})},
			step{fmt.Sprintf("discovery.case4.le_%02x", le), slices.Concat(discovery, []byte{le})})
	}
	scripts = append(scripts, framing)

	for _, s := range []step{
		{"version.case2_extended", []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x00, 0x01, 0x00}},
		{"discovery.case4_extended", []byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x00, 0x00, 0x03, 0x5c, 0x01, 0x7e, 0x01, 0x00}},
		{"discovery.ber_length_81", shortAPDU(pivtest.InsGetData, 0x3f, 0xff, []byte{0x5c, 0x81, 0x01, 0x7e})},
		{"discovery.ber_length_82", shortAPDU(pivtest.InsGetData, 0x3f, 0xff, []byte{0x5c, 0x82, 0x00, 0x01, 0x7e})},
		{"discovery.other_parameters", shortAPDU(pivtest.InsGetData, 0x00, 0x00, []byte{0x5c, 0x01, 0x7e})},
		{"version.nonzero_p1", shortAPDU(pivtest.InsGetVersion, 0x01, 0x00, nil)},
		{"version.nonzero_p2", shortAPDU(pivtest.InsGetVersion, 0x00, 0x01, nil)},
		{"serial.nonzero_p1", shortAPDU(pivtest.InsGetSerial, 0x01, 0x00, nil)},
		{"serial.nonzero_p2", shortAPDU(pivtest.InsGetSerial, 0x00, 0x01, nil)},
		{"metadata_pin.nonzero_p1", shortAPDU(pivtest.InsGetMetadata, 0x01, pivtest.KeyPIN, nil)},
		{"get_response.no_pending", shortAPDU(pivtest.InsGetResponse, 0x00, 0x00, nil)},
	} {
		scripts = append(scripts, script{"B." + s.name, []step{s}})
	}

	for _, s := range scripts {
		t.Run(s.probe, func(t *testing.T) {
			yk := p.open(t)
			for _, st := range s.steps {
				p.checkReplay(t, yk, s.probe, st.name, st.cmd)
			}
		})
	}
}

// parityDiscovery checks the read of the Discovery Object (7E) and its
// contents (A.objects), and that reading it with command chaining returns the
// same data (B.discovery.command_chaining).
func parityDiscovery(t *testing.T, p parity) {
	const objects, chaining = "A.objects", "B.discovery.command_chaining"
	read := probeGetData(0x7e)
	resp, _ := p.checkReplay(t, p.open(t), objects, "get_data.7e", read)
	p.checkFact(t, objects, "get_data.7e.tlvs", parityTLVShapes(t, resp))
	discovery := parityTLV(t, resp, 0x7e)
	p.checkFact(t, objects, "discovery.tlvs", parityTLVShapes(t, discovery))
	p.checkFact(t, objects, "discovery.aid", hex.EncodeToString(parityTLV(t, discovery, 0x4f)))
	p.checkFact(t, objects, "discovery.pin_usage_policy", hex.EncodeToString(parityTLV(t, discovery, 0x5f2f)))

	yk := p.open(t)
	unchained, _ := p.checkReplay(t, yk, chaining, "discovery.case3", read)
	start, sw := p.checkReplay(t, yk, chaining, "first_fragment", []byte{0x10, pivtest.InsGetData, 0x3f, 0xff, 0x02, 0x5c, 0x01})
	p.checkFact(t, chaining, "start_sw", fmt.Sprintf("%04x", sw))
	p.checkFact(t, chaining, "start_bytes", len(start))
	chained, _ := p.checkReplay(t, yk, chaining, "last_fragment", []byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x01, 0x7e})
	p.checkFact(t, chaining, "matches_unchained", bytes.Equal(chained, unchained))
}

// parityVersion checks the version and serial number that PIV reports, and
// the serial number of the OTP application where it is enabled
// (A.version_serial).
func parityVersion(t *testing.T, p parity) {
	const probe = "A.version_serial"
	yk := p.open(t)
	version, _ := p.checkReplay(t, yk, probe, "get_version", parityGetVersion)
	if len(version) != 3 {
		t.Fatalf("GET VERSION = %x, want 3 bytes", version)
	}
	p.checkFact(t, probe, "piv_version", parityVersionString(version))
	serial, _ := p.checkReplay(t, yk, probe, "piv_serial", shortAPDU(pivtest.InsGetSerial, 0x00, 0x00, nil))
	if _, sw := p.checkReplay(t, yk, probe, "select_otp", shortAPDU(pivtest.InsSelect, 0x04, 0x00, pivtest.AIDOTP)); sw == pivtest.SWOK {
		otp, _ := p.checkReplay(t, yk, probe, "otp_serial", []byte{0x00, 0x01, 0x10, 0x00, 0x00})
		p.checkFact(t, probe, "serials_match", bytes.Equal(serial, otp))
	}
	p.checkReplay(t, yk, probe, "restore_piv", shortAPDU(pivtest.InsSelect, 0x04, 0x00, pivtest.AIDPIV))
}

func parityVersionString(v []byte) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// parityReadConfig checks the management application's device information
// (A.read_config), whether firmware advertises more pages with tag 10
// (5.7.4: pages 0 and 1, then empty ones) or answers every page with the
// same one (5.2.4 and 5.4). The fake sends only the fields that matter to
// PIV (parityConfigTags), so a page with data is compared by status word, its
// fields with the hardware's fields of those tags, in order, and the facts
// the collector derives from them with the hardware's (parityConfigFactNames).
func parityReadConfig(t *testing.T, p parity) {
	const probe = "A.read_config"
	yk := p.open(t)
	p.checkReplay(t, yk, probe, "select_management", shortAPDU(pivtest.InsSelect, 0x04, 0x00, pivtest.AIDManagement))
	hwFacts := p.probe(t, probe).Facts
	advertised := byte(0)
	for page := byte(0); page < 4; page++ {
		step := fmt.Sprintf("page_%d", page)
		// An empty page is compared exactly, including its length.
		_, empty := hwFacts[step+".empty_unadvertised"]
		data, sw := p.replayRaw(t, yk, probe, step, shortAPDU(pivtest.InsReadConfig, page, 0x00, nil), empty)
		if sw != pivtest.SWOK {
			break
		}
		if len(data) == 0 && page > advertised {
			p.checkFact(t, probe, step+".empty_unadvertised", true)
			continue
		}
		if len(data) == 0 || int(data[0]) != len(data)-1 {
			t.Errorf("READ CONFIG page %d = %x, want a length-prefixed page", page, data)
			continue
		}
		tlvs, err := pivtest.ParseTLVs(data[1:])
		if err != nil {
			t.Fatalf("READ CONFIG page %d = %x: %v", page, data, err)
		}
		var hwTLVs []hwTLV
		p.fact(t, probe, step+".tlvs", &hwTLVs)
		want := slices.DeleteFunc(hwTLVs, func(s hwTLV) bool { return !slices.Contains(parityConfigTags, s.Tag) })
		if got := parityTLVShapes(t, data[1:]); !slices.Equal(got, want) {
			t.Errorf("%s %s: the fake sent fields %+v, hardware %+v", probe, step, got, want)
		}
		facts := make(map[string]any)
		for _, tlv := range tlvs {
			f := parityConfigFacts(step, tlv)
			if f == nil && tlv.Tag != 0x02 { // the serial number is no fact
				t.Errorf("%s %s: field %02x = %x gives no fact", probe, step, tlv.Tag, tlv.Value)
			}
			maps.Copy(facts, f)
			if tlv.Tag == 0x10 && len(tlv.Value) == 1 {
				advertised = max(advertised, page+tlv.Value[0])
			}
		}
		for _, name := range parityConfigFactNames {
			key := step + "." + name
			got, fake := facts[key]
			_, hw := hwFacts[key]
			switch {
			case hw && !fake:
				t.Errorf("%s %s: hardware reported %s, the fake nothing", probe, key, hwFacts[key])
			case fake && !hw:
				t.Errorf("%s %s: the fake reported %v, hardware nothing", probe, key, got)
			case fake:
				p.checkFact(t, probe, key, got)
			}
		}
	}
	p.checkReplay(t, yk, probe, "restore_piv", shortAPDU(pivtest.InsSelect, 0x04, 0x00, pivtest.AIDPIV))
}

// parityConfigTags are the device information fields that the fake sends:
// the serial number, form factor, version, more data, FIPS-approved
// applications, PIN complexity, and reset-blocked applications.
var parityConfigTags = []string{"02", "04", "05", "10", "15", "16", "18"}

// parityConfigFactNames are the facts that the collector derives from
// parityConfigTags (see parityConfigFacts).
var parityConfigFactNames = []string{"form_factor", "fips", "version", "more_data", "fips_approved", "pin_complexity", "reset_blocked"}

// parityConfigMasks name the device information fields that reports record
// in hex.
var parityConfigMasks = map[uint]string{0x10: "more_data", 0x15: "fips_approved", 0x18: "reset_blocked"}

// parityConfigFacts returns the facts that the collector derives from a
// field of device information page step, following yubikit's DeviceInfo.
func parityConfigFacts(step string, tlv pivtest.TLV) map[string]any {
	v := tlv.Value
	switch tag := tlv.Tag; {
	case tag == 0x04 && len(v) == 1:
		return map[string]any{step + ".form_factor": v[0] & 0x0f, step + ".fips": v[0]&0x80 != 0}
	case tag == 0x05 && len(v) == 3:
		return map[string]any{step + ".version": parityVersionString(v)}
	case tag == 0x16 && len(v) == 1 && v[0] <= 1:
		return map[string]any{step + ".pin_complexity": v[0] == 1}
	case parityConfigMasks[tag] != "":
		return map[string]any{step + "." + parityConfigMasks[tag]: hex.EncodeToString(v)}
	}
	return nil
}

// parityAttestationCertificate checks reads of the device attestation
// certificate (5FFF01), which the fake encodes with the hardware's exact
// length, and its structure (A.attestation_certificate): the certificate TLV
// (70), which 5.7.4 FIPS follows with its certificate info (71, reported as
// cert_info) and an empty error detection code (FE).
func parityAttestationCertificate(t *testing.T, p parity) {
	const probe = "A.attestation_certificate"
	yk := p.open(t)
	read := probeGetData(objAttestationCert)
	resp, _ := p.checkReplay(t, yk, probe, "get_data.5fff01", read)
	p.checkReplay(t, yk, "A.objects", "get_data.5fff01", read)
	p.checkReplay(t, yk, "B.response_chaining", "read_certificate", read)

	p.checkFact(t, "A.objects", "get_data.5fff01.tlvs", parityTLVShapes(t, resp))
	container := parityTLV(t, resp, 0x53)
	p.checkFact(t, probe, "container_tlvs", parityTLVShapes(t, container))
	if _, ok := p.probe(t, probe).Facts["cert_info"]; ok {
		p.checkFact(t, probe, "cert_info", hex.EncodeToString(parityTLV(t, container, 0x71)))
	}
	der := parityTLV(t, container, 0x70)
	p.checkFact(t, probe, "der_bytes", len(der))
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the 5FFF01 certificate: %v", err)
	}
	fips := slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidYubicoFIPSMode) })
	oids := func(names []pkix.AttributeTypeAndValue) []string {
		var s []string
		for _, n := range names {
			s = append(s, n.Type.String())
		}
		return s
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("5FFF01 certifies a %T key, want *rsa.PublicKey", cert.PublicKey)
	}
	p.checkFact(t, probe, "extensions", parityExtensions(cert))
	p.checkFact(t, probe, "fips_oid_present", fips)
	p.checkFact(t, probe, "version", cert.Version)
	p.checkFact(t, probe, "subject_attribute_oids", oids(cert.Subject.Names))
	p.checkFact(t, probe, "issuer_attribute_oids", oids(cert.Issuer.Names))
	p.checkFact(t, probe, "subject_key_id_bytes", len(cert.SubjectKeyId))
	p.checkFact(t, probe, "authority_key_id_bytes", len(cert.AuthorityKeyId))
	p.checkFact(t, probe, "basic_constraints_valid", cert.BasicConstraintsValid)
	p.checkFact(t, probe, "is_ca", cert.IsCA)
	if cert.BasicConstraintsValid {
		p.checkFact(t, probe, "max_path_length", cert.MaxPathLen)
	}
	p.checkFact(t, probe, "signature_algorithm", cert.SignatureAlgorithm.String())
	p.checkFact(t, probe, "public_key_algorithm", cert.PublicKeyAlgorithm.String())
	p.checkFact(t, probe, "modulus_bits", key.N.BitLen())
}

// parityPublicExtensions are the certificate extensions whose values reports
// record (as value_hex): the Yubico firmware version, PIN and touch policy,
// form factor, and FIPS mode, but not the serial number.
var parityPublicExtensions = map[string]bool{
	oidYubicoFirmwareVersion.String(): true, oidYubicoKeyPolicy.String(): true,
	oidYubicoFormFactor.String(): true, oidYubicoFIPSMode.String(): true,
}

// parityExtensions describes the extensions of cert like report facts.
func parityExtensions(cert *x509.Certificate) []hwExtension {
	var exts []hwExtension
	for _, ext := range cert.Extensions {
		e := hwExtension{OID: ext.Id.String(), Critical: ext.Critical, ValueBytes: len(ext.Value)}
		if parityPublicExtensions[e.OID] {
			e.ValueHex = hex.EncodeToString(ext.Value)
		}
		exts = append(exts, e)
	}
	return exts
}

// parityExtensionValue returns the value of extension oid of cert, or nil.
func parityExtensionValue(cert *x509.Certificate, oid asn1.ObjectIdentifier) []byte {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return ext.Value
		}
	}
	return nil
}

// paritySlotCertificateFacts returns the fact describing the attestation
// certificate cert of slot, read in step, like the collector: its subject,
// validity years, serial number size, and extensions.
func paritySlotCertificateFacts(slot byte, step string, cert *x509.Certificate) map[string]any {
	category, cns := "other", 0
	for _, name := range cert.Subject.Names {
		if name.Type.String() == "2.5.4.3" {
			cns++
		}
	}
	switch {
	case cns == 0 && cert.Subject.CommonName == "":
		category = "absent"
	case cns == 1 && cert.Subject.CommonName == fmt.Sprintf("YubiKey PIV Attestation %02x", slot):
		category = "slot_attestation"
	}
	facts := map[string]any{
		"source_step": step, "subject_cn_category": category, "extensions": parityExtensions(cert),
		"not_before_year": cert.NotBefore.Year(), "not_after_year": cert.NotAfter.Year(),
	}
	if serial := cert.SerialNumber.Bytes(); cert.SerialNumber.Sign() > 0 && len(serial) <= 20 {
		facts["serial_bytes"], facts["serial_prefix_01"] = len(serial), serial[0] == 1
	}
	return facts
}

// parityMetadata checks the GET METADATA responses of the factory PIN, PUK,
// management key, and attestation key (A.metadata), and that firmware without
// GET METADATA gives none of their facts.
func parityMetadata(t *testing.T, p parity) {
	const probe = "A.metadata"
	// The values of these tags are facts, in hex.
	names := map[uint]string{0x01: "algorithm", 0x02: "policies", 0x03: "origin", 0x05: "default", 0x06: "retries"}
	yk := p.open(t)
	_, sw, err := yk.Transmit(shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, nil))
	if err != nil {
		t.Fatal(err)
	}
	p.checkFact(t, probe, "pin_retries_reported", sw&0x0f)

	for _, ref := range []byte{pivtest.KeyPIN, pivtest.KeyPUK, pivtest.KeyManagement, 0xf9} {
		step := fmt.Sprintf("ref_%02x", ref)
		resp, sw, err := yk.Transmit(shortAPDU(pivtest.InsGetMetadata, 0x00, ref, nil))
		if err != nil {
			t.Fatal(err)
		}
		facts := make(map[string]any)
		if sw == pivtest.SWOK {
			tlvs, err := pivtest.ParseTLVs(resp)
			if err != nil {
				t.Fatalf("GET METADATA %02x = %x: %v", ref, resp, err)
			}
			facts[step+".tlvs"] = parityTLVShapes(t, resp)
			for _, tlv := range tlvs {
				if name, ok := names[tlv.Tag]; ok {
					facts[step+"."+name] = hex.EncodeToString(tlv.Value)
				}
				if tlv.Tag == 0x04 {
					facts[step+".public_key_tlvs"] = parityTLVShapes(t, tlv.Value)
				}
			}
		}
		p.checkFacts(t, probe, step+".", facts)
	}
}

// parityPendingResponse checks which commands continue or discard a response
// left pending with 61xx (B.pending).
func parityPendingResponse(t *testing.T, p parity) {
	for _, tc := range []struct {
		name string
		cmd  []byte
	}{
		{"nonzero_p1", []byte{0x00, pivtest.InsGetResponse, 0x01, 0x00}},
		{"nonzero_p2", []byte{0x00, pivtest.InsGetResponse, 0x00, 0x01}},
		{"interrupt_with_version", shortAPDU(pivtest.InsGetVersion, 0x00, 0x00, nil)},
	} {
		probe := "B.pending." + tc.name
		t.Run(tc.name, func(t *testing.T) {
			yk := p.open(t)
			// Leave the rest of the device attestation certificate pending.
			resp, sw, err := yk.RawTransmit(probeGetData(objAttestationCert))
			if err != nil {
				t.Fatal(err)
			}
			got := []hwAPDU{{fmt.Sprintf("%04x", sw), len(resp)}}
			if want := p.steps(t, probe, "start"); !slices.Equal(got, want) {
				t.Fatalf("GET DATA 5FFF01 answered %v, hardware answered %v", got, want)
			}
			p.checkFact(t, probe, "start_sw", got[0].SW)
			p.checkFact(t, probe, "start_bytes", got[0].Bytes)
			cmd := tc.cmd
			if cmd[1] == pivtest.InsGetResponse {
				// Only P1 or P2 differ from a regular GET RESPONSE.
				cmd = slices.Concat(cmd, []byte{byte(sw)})
			}
			p.checkReplay(t, yk, probe, tc.name, cmd)
			p.checkReplay(t, yk, probe, "subsequent_get_response", shortAPDU(pivtest.InsGetResponse, 0x00, 0x00, nil))
		})
	}
}

// parityPINRecovery checks blocking the PIN with wrong tries, a wrong PUK, and
// unblocking the PIN with the right PUK (C.pin_puk_recovery).
func parityPINRecovery(t *testing.T, p parity) {
	const probe, unblockedPIN = "C.pin_puk_recovery", "64279518"
	yk := p.open(t)
	var verified bool
	var retries int
	status := func(step string) {
		t.Helper()
		p.checkOp(t, yk, probe, step, func(c *pivtest.Conn) (err error) {
			verified, retries, err = c.PINStatus()
			return err
		})
	}
	verifyPIN := func(pin string) func(*pivtest.Conn) error {
		return func(c *pivtest.Conn) error { return c.VerifyPIN(pin) }
	}

	status("initial_status")
	p.checkFact(t, probe, "factory_pin_retries", retries)
	if p.changePINPUK(t, yk, probe, 1) != nil {
		return
	}
	// The factory PIN is now wrong: every try fails, then the PIN is blocked
	// and even the right one is refused.
	for i := 1; i <= retries; i++ {
		p.checkOp(t, yk, probe, fmt.Sprintf("old_pin_%d", i), verifyPIN(pivtest.DefaultPIN))
	}
	p.checkOp(t, yk, probe, "blocked_correct_pin", verifyTestPIN)
	status("blocked_status")
	err := p.checkOp(t, yk, probe, "old_puk", func(c *pivtest.Conn) error { return c.UnblockPIN(pivtest.DefaultPUK, unblockedPIN) })
	var refused pivtest.AuthError
	if !errors.As(err, &refused) {
		t.Fatalf("UnblockPIN with the factory PUK: %v, want an AuthError", err)
	}
	p.checkFact(t, probe, "puk_retries_after_wrong_puk", refused.Retries)
	if p.checkOp(t, yk, probe, "unblock", func(c *pivtest.Conn) error { return c.UnblockPIN(testPIN, unblockedPIN) }) != nil {
		return
	}
	status("unblocked_status")
	p.checkFact(t, probe, "verified_after_unblock", verified)
	p.checkOp(t, yk, probe, "verify_new_pin", verifyPIN(unblockedPIN))
	status("verified_status")
	p.checkFact(t, probe, "recovery_verified", verified)
}

// paritySetPINRetries checks SET PIN RETRIES of 4 PIN and 5 PUK tries with
// every credential changed, the management key authenticated, and the PIN
// verified (C.set_pin_retries): 5.7.4 resets the PIN and PUK to their factory
// values with 4 and 5 tries, and 5.7.4 FIPS refuses the command with SW 6985.
// Only these counts were measured; fakeyk generalizes them to any count from
// 1 to 15.
func paritySetPINRetries(t *testing.T, p parity) {
	const probe = "C.set_pin_retries"
	yk := p.open(t)
	p.provision(t, yk, probe)
	p.checkOp(t, yk, probe, "management_auth", authTestKey)
	p.checkOp(t, yk, probe, "verify_pin", verifyTestPIN)
	if _, sw := p.checkReplay(t, yk, probe, "set_retries_4_5", shortAPDU(pivtest.InsSetPINRetries, 4, 5, nil)); sw != pivtest.SWOK {
		return
	}
	var pin, puk pivtest.AuthError
	errors.As(p.checkOp(t, yk, probe, "former_pin", verifyTestPIN), &pin)
	errors.As(p.checkOp(t, yk, probe, "former_puk", func(c *pivtest.Conn) error { return c.ChangePUK(testPIN, testPIN) }), &puk)
	changed := p.changePINPUK(t, yk, probe, 2) == nil
	p.checkFact(t, probe, "factory_values_and_retry_limits_verified", pin.Retries == 3 && puk.Retries == 4 && changed)
}

// parityFIPSFactoryCredentials checks the factory-credential gate of FIPS
// firmware (C.fips_factory_credentials): GENERATE is refused while any of the
// PIN, PUK, and management key has its factory value, and succeeds once all
// three changed; afterwards, changing the PIN or the PUK back to its factory
// value is refused, and both keep working. The collector skips the probe on
// non-FIPS firmware, whose reports exclude it.
func parityFIPSFactoryCredentials(t *testing.T, p parity) {
	const probe, slot = "C.fips_factory_credentials", pivtest.SlotAuthentication
	if p.report.Probes[probe].Status == "skipped" {
		t.Skipf("the collector skipped %s", probe)
	}
	const puk, newPUK = "84629513", "64279518"
	yk := p.open(t)
	p.checkOp(t, yk, probe, "version", func(c *pivtest.Conn) error {
		_, err := c.Version()
		return err
	})
	p.readDeviceCertificate(t, yk, probe)

	// The collector authenticates with the factory management key, then sends
	// GENERATE itself.
	generate := shortAPDU(pivtest.InsGenerate, 0x00, slot, pivtest.EncodeTLV(0xac, []byte{
		0x80, 0x01, pivtest.AlgECCP256, 0xaa, 0x01, pivtest.PINPolicyOnce, 0xab, 0x01, pivtest.TouchPolicyNever,
	}))
	for _, stage := range []struct {
		name, step string // the stage, and the step that changes a credential to reach it
		change     func(*pivtest.Conn) error
	}{
		{"factory", "", nil},
		{"pin_changed", "change_pin", func(c *pivtest.Conn) error { return c.ChangePIN(pivtest.DefaultPIN, testPIN) }},
		{"pin_puk_changed", "change_puk", func(c *pivtest.Conn) error { return c.ChangePUK(pivtest.DefaultPUK, puk) }},
	} {
		if stage.change != nil {
			p.checkOp(t, yk, probe, stage.step, stage.change)
		}
		p.checkOp(t, yk, probe, stage.name+".mutual", func(c *pivtest.Conn) error { return c.AuthMgmt(pivtest.DefaultMgmtKey) })
		_, sw := p.checkReplay(t, yk, probe, stage.name+".generate", generate)
		p.checkFact(t, probe, stage.name+"_generation_refused", sw == pivtest.SWConditionsNotMet)
	}

	p.checkOp(t, yk, probe, "change_management", func(c *pivtest.Conn) error { return c.SetMgmtKey(pivtest.DefaultMgmtKey, testKey) })
	pub, _ := p.generate(t, yk, probe, "all_changed.generate", testKey, slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	p.checkOp(t, yk, probe, "all_changed.verify_pin", verifyTestPIN)
	digest := sha256.Sum256([]byte("PIV parity FIPS key"))
	err := p.checkRandomOp(t, yk, probe, "all_changed.sign", func(c *pivtest.Conn) error {
		_, err := c.Sign(slot, pivtest.AlgECCP256, pub, digest[:], "")
		return err
	})
	p.checkFact(t, probe, "all_changed_generation_and_signature_verified", err == nil)

	refused := pivtest.SWError(pivtest.SWConditionsNotMet)
	pinErr := p.checkOp(t, yk, probe, "restore_factory_pin", func(c *pivtest.Conn) error { return c.ChangePIN(testPIN, pivtest.DefaultPIN) })
	pukErr := p.checkOp(t, yk, probe, "restore_factory_puk", func(c *pivtest.Conn) error { return c.ChangePUK(puk, pivtest.DefaultPUK) })
	p.checkOp(t, yk, probe, "verify_retained_pin", verifyTestPIN)
	p.checkOp(t, yk, probe, "change_retained_puk", func(c *pivtest.Conn) error { return c.ChangePUK(puk, newPUK) })
	p.checkFact(t, probe, "factory_credential_restoration_refused", errors.Is(pinErr, refused) && errors.Is(pukErr, refused))
}

// parityManagementKeys checks changing the factory management key to each
// algorithm, and mutual authentication with the new key (D.rotate_*).
func parityManagementKeys(t *testing.T, p parity) {
	for _, tc := range []struct {
		probe string
		alg   byte
		size  int
	}{
		{"D.rotate_3des", pivtest.Alg3DES, 24},
		{"D.rotate_aes128", pivtest.AlgAES128, 16},
		{"D.rotate_aes192", pivtest.AlgAES192, 24},
		{"D.rotate_aes256", pivtest.AlgAES256, 32},
	} {
		t.Run(tc.probe, func(t *testing.T) {
			yk := p.open(t)
			p.checkOp(t, yk, tc.probe, "factory_mutual", func(c *pivtest.Conn) error { return c.AuthMgmt(pivtest.DefaultMgmtKey) })
			key := parityManagementKey[:tc.size]
			if _, sw := p.checkReplay(t, yk, tc.probe, "set_key", setMgmtKeyAPDU(tc.alg, key)); sw != pivtest.SWOK {
				return
			}
			var alg byte
			p.checkOp(t, yk, tc.probe, "active_algorithm", func(c *pivtest.Conn) (err error) {
				alg, err = c.MgmtKeyAlg()
				return err
			})
			if p.checkOp(t, yk, tc.probe, "new_mutual", func(c *pivtest.Conn) error { return c.AuthMgmt(key) }) == nil {
				p.checkFact(t, tc.probe, "mutual_verified_algorithm", fmt.Sprintf("%02x", alg))
			}
		})
	}
}

// parityOneWayAuthentication checks one-way authentication with the factory
// management key, which authorizes changing the key (D.one_way).
func parityOneWayAuthentication(t *testing.T, p parity) {
	const probe = "D.one_way"
	yk := p.open(t)
	var alg byte
	p.checkOp(t, yk, probe, "factory_algorithm", func(c *pivtest.Conn) (err error) {
		alg, err = c.MgmtKeyAlg()
		return err
	})
	resp, _ := p.checkReplay(t, yk, probe, "request_challenge", oneWayAPDU(alg, 0x81, nil))
	answer := oneWayAnswer(t, alg, pivtest.DefaultMgmtKey, parityTLV(t, resp, 0x7c, 0x81))
	p.checkReplay(t, yk, probe, "answer_challenge", oneWayAPDU(alg, 0x82, answer))
	key := parityManagementKey[:24]
	p.checkReplay(t, yk, probe, "set_key", setMgmtKeyAPDU(alg, key))
	err := p.checkOp(t, yk, probe, "confirm_rotated_key", func(c *pivtest.Conn) error { return c.AuthMgmt(key) })
	p.checkFact(t, probe, "one_way_authorized_rotation", err == nil)
}

// parityDefaultSlotPolicies checks the policies of keys generated without
// policy tags (E.default_slot_policies), from GET METADATA or, on firmware
// without it, from the slot attestation like the collector.
func parityDefaultSlotPolicies(t *testing.T, p parity) {
	const probe = "E.default_slot_policies"
	yk := p.open(t)
	p.provision(t, yk, probe)
	for _, slot := range []byte{0x9a, 0x9c, 0x9d, 0x9e, 0x82, 0x85} {
		prefix := fmt.Sprintf("slot_%02x", slot)
		if _, err := p.generate(t, yk, probe, prefix+".generate_defaults", testKey, slot, pivtest.AlgECCP256, 0, 0); err != nil {
			t.Fatalf("GenerateKey(%02x) without policies: %v", slot, err)
		}
		var meta pivtest.KeyMeta
		err := p.checkOp(t, yk, probe, prefix+".metadata", func(c *pivtest.Conn) (err error) {
			meta, err = c.KeyMetadata(slot)
			return err
		})
		if err == nil {
			p.checkFact(t, probe, prefix, map[string]any{
				"source": "metadata", "pin_policy": meta.PINPolicy, "touch_policy": meta.TouchPolicy,
			})
		}
		if !errors.Is(err, errors.ErrUnsupported) {
			continue
		}
		var cert *x509.Certificate
		if p.checkOp(t, yk, probe, prefix+".attest", func(c *pivtest.Conn) (err error) {
			cert, err = c.Attest(slot)
			return err
		}) != nil {
			continue
		}
		policy := parityExtensionValue(cert, oidYubicoKeyPolicy)
		if len(policy) != 2 {
			t.Errorf("slot %02x attestation key policy = %x, want 2 bytes", slot, policy)
			continue
		}
		p.checkFact(t, probe, prefix, map[string]any{
			"source": "attestation", "pin_policy": policy[0], "touch_policy": policy[1],
		})
		p.checkFact(t, probe, prefix+".attestation", paritySlotCertificateFacts(slot, prefix+".attest.1", cert))
	}
}

// parityKey is a key that a probe generated.
type parityKey struct {
	slot, alg, pinPolicy byte
	pub                  crypto.PublicKey
}

// parityAlgorithms checks which key algorithms GENERATE accepts, with the
// exact response framing of each generated public key, and uses each key like
// the probe did (E.sign_*, E.agree_*, and E.mlkem*).
func parityAlgorithms(t *testing.T, p parity) {
	const (
		sig, kem      = pivtest.SlotSignature, pivtest.SlotKeyManagement
		once, always  = pivtest.PINPolicyOnce, pivtest.PINPolicyAlways
		inGenerate    = false // GENERATE authenticates the management key first
		authenticated = true  // the probe authenticated it in step management_auth
	)
	for _, tc := range []struct {
		probe     string
		slot, alg byte
		pinPolicy byte
		authStep  bool
		use       func(t *testing.T, p parity, yk *pivtest.Conn, probe string, k parityKey)
	}{
		{"E.sign_p256", sig, pivtest.AlgECCP256, once, inGenerate, paritySign},
		{"E.sign_p384", sig, pivtest.AlgECCP384, once, inGenerate, paritySign},
		{"E.sign_ed25519", sig, pivtest.AlgEd25519, once, inGenerate, paritySign},
		{"E.sign_mldsa44", sig, pivtest.AlgMLDSA44, once, inGenerate, paritySign},
		{"E.sign_mldsa65", sig, pivtest.AlgMLDSA65, once, inGenerate, paritySign},
		{"E.sign_mldsa87", sig, pivtest.AlgMLDSA87, once, inGenerate, paritySign},
		{"E.agree_p256", kem, pivtest.AlgECCP256, once, inGenerate, parityAgree},
		{"E.agree_p384", kem, pivtest.AlgECCP384, once, inGenerate, parityAgree},
		{"E.agree_x25519", kem, pivtest.AlgX25519, once, inGenerate, parityAgree},
		{"E.sign_rsa1024", sig, pivtest.AlgRSA1024, always, authenticated, paritySignRSA},
		{"E.sign_rsa2048", sig, pivtest.AlgRSA2048, always, authenticated, paritySignRSA},
		{"E.sign_rsa3072", sig, pivtest.AlgRSA3072, always, authenticated, paritySignRSA},
		{"E.sign_rsa4096", sig, pivtest.AlgRSA4096, always, authenticated, paritySignRSA},
		{"E.mlkem768", kem, pivtest.AlgMLKEM768, once, authenticated, nil},
		{"E.mlkem1024", kem, pivtest.AlgMLKEM1024, once, authenticated, nil},
	} {
		t.Run(tc.probe, func(t *testing.T) {
			yk := p.open(t)
			p.provision(t, yk, tc.probe)
			mgmtKey := testKey
			if tc.authStep {
				p.checkOp(t, yk, tc.probe, "management_auth", authTestKey)
				mgmtKey = nil
			}
			pub, err := p.generate(t, yk, tc.probe, "generate", mgmtKey, tc.slot, tc.alg, tc.pinPolicy, pivtest.TouchPolicyNever)
			if err != nil || tc.use == nil {
				return
			}
			tc.use(t, p, yk, tc.probe, parityKey{tc.slot, tc.alg, tc.pinPolicy, pub})
		})
	}
}

// paritySign makes and verifies two signatures with k like the collector,
// verifying the PIN before the first one and before each one of a PIN-always
// key (verify_pin_N and sign_N).
func paritySign(t *testing.T, p parity, yk *pivtest.Conn, probe string, k parityKey) {
	// Only ECDSA signatures vary in length: DER encodes their integers
	// minimally.
	sign := p.checkOp
	if k.alg == pivtest.AlgECCP256 || k.alg == pivtest.AlgECCP384 {
		sign = p.checkRandomOp
	}
	verified := 0
	for i := 1; i <= 2; i++ {
		msg := fmt.Appendf(nil, "PIV parity signature %d", i)
		switch k.alg {
		case pivtest.AlgECCP256:
			digest := sha256.Sum256(msg)
			msg = digest[:]
		case pivtest.AlgECCP384:
			digest := sha512.Sum384(msg)
			msg = digest[:]
		}
		if i == 1 || k.pinPolicy == pivtest.PINPolicyAlways {
			p.checkOp(t, yk, probe, fmt.Sprintf("verify_pin_%d", i), verifyTestPIN)
		}
		if sign(t, yk, probe, fmt.Sprintf("sign_%d", i), func(c *pivtest.Conn) error {
			_, err := c.Sign(k.slot, k.alg, k.pub, msg, "")
			return err
		}) != nil {
			break
		}
		verified = i
	}
	p.checkFact(t, probe, "signatures_verified", verified)
}

// parityAgree performs key agreement with a host key and compares the shared
// secrets.
func parityAgree(t *testing.T, p parity, yk *pivtest.Conn, probe string, k parityKey) {
	cardPub := ecdhPublicKey(t, k.pub)
	p.checkOp(t, yk, probe, "verify_pin", verifyTestPIN)
	var secret []byte
	err := p.checkOp(t, yk, probe, "agree", func(c *pivtest.Conn) (err error) {
		secret, err = ecdhAgree(c, k.slot, k.alg, cardPub)
		return err
	})
	p.checkFact(t, probe, "agreement_verified", err == nil)
	p.checkFact(t, probe, "shared_secret_bytes", len(secret))
}

// paritySignRSA checks the generated RSA key, and makes and verifies a
// PKCS #1 v1.5 signature with the raw RSA private key operation.
func paritySignRSA(t *testing.T, p parity, yk *pivtest.Conn, probe string, k parityKey) {
	pub, ok := k.pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("GENERATE returned a %T key, want *rsa.PublicKey", k.pub)
	}
	p.checkFact(t, probe, "modulus_bits", pub.N.BitLen())
	p.checkFact(t, probe, "public_exponent", pub.E)
	p.checkOp(t, yk, probe, "verify_pin", verifyTestPIN)
	err := p.checkOp(t, yk, probe, "sign", func(c *pivtest.Conn) error {
		return rsaSign(c, k.slot, k.alg, pub, "PIV parity RSA signature")
	})
	p.checkFact(t, probe, "signature_verified", err == nil)
}

// parityAttestGenerated checks the attestation of a generated key, signed by
// the device attestation key, and the facts describing it (E.attest_generated).
func parityAttestGenerated(t *testing.T, p parity) {
	const probe, slot = "E.attest_generated", pivtest.SlotAuthentication
	yk := p.open(t)
	issuer := p.readDeviceCertificate(t, yk, probe)
	p.provision(t, yk, probe)
	pub, err := p.generate(t, yk, probe, "generate", testKey, slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return
	}
	var cert *x509.Certificate
	if p.checkOp(t, yk, probe, "attest", func(c *pivtest.Conn) (err error) {
		cert, err = c.Attest(slot)
		return err
	}) != nil {
		return
	}
	hwBytes := 0
	for _, a := range p.steps(t, probe, "attest") {
		hwBytes += a.Bytes
	}
	if len(cert.Raw) != hwBytes {
		t.Errorf("slot %02x attestation certificate has %d bytes of DER, hardware's %d", slot, len(cert.Raw), hwBytes)
	}
	verified := p.checkSlotAttestation(t, issuer, cert, slot, pub, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	p.checkFact(t, probe, "device_signature_and_slot_key_verified", verified)
	p.checkFact(t, probe, fmt.Sprintf("slot_%02x.attestation", slot), paritySlotCertificateFacts(slot, "attest.1", cert))
}

// paritySlotCertificate checks storing, reading, and deleting the certificate
// of a key, which keeps signing without it (E.slot_certificate).
func paritySlotCertificate(t *testing.T, p parity) {
	const probe, slot = "E.slot_certificate", 0x82
	yk := p.open(t)
	p.provision(t, yk, probe)
	pub, err := p.generate(t, yk, probe, "generate", testKey, slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return
	}
	cert := selfSignedCert(t, pub)
	p.checkOp(t, yk, probe, "authorize_certificate", authTestKey)
	if p.checkOp(t, yk, probe, "put_certificate", func(c *pivtest.Conn) error { return c.SetCertificate(nil, slot, cert) }) != nil {
		return
	}
	// The certificate differs from the collector's, so only the status words
	// of its read are compared.
	var got *x509.Certificate
	err = p.checkRandomOp(t, yk, probe, "read_certificate", func(c *pivtest.Conn) (err error) {
		got, err = c.Certificate(slot)
		return err
	})
	roundTrip := err == nil && bytes.Equal(got.Raw, cert.Raw)
	if !roundTrip {
		t.Errorf("Certificate(%02x) = %v, want the stored certificate", slot, err)
	}
	p.checkOp(t, yk, probe, "delete_certificate", func(c *pivtest.Conn) error {
		return c.DeleteObject(testKey, pivtest.SlotObjectID(slot))
	})
	err = p.checkOp(t, yk, probe, "read_deleted_certificate", func(c *pivtest.Conn) error {
		_, err := c.Certificate(slot)
		return err
	})
	deleted := errors.Is(err, pivtest.ErrNotFound)
	p.checkOp(t, yk, probe, "after_certificate_delete.verify_pin", verifyTestPIN)
	digest := sha256.Sum256([]byte("PIV parity key without a certificate"))
	err = p.checkRandomOp(t, yk, probe, "after_certificate_delete.sign", func(c *pivtest.Conn) error {
		_, err := c.Sign(slot, pivtest.AlgECCP256, pub, digest[:], "")
		return err
	})
	p.checkFact(t, probe, "certificate_roundtrip_and_independent_deletion_verified", roundTrip && deleted && err == nil)
}

// parityImportKey checks importing a P-256 key into a retired slot
// (E.import_p256).
func parityImportKey(t *testing.T, p parity) {
	const probe, slot = "E.import_p256", 0x82
	scalar := sha256.Sum256([]byte("PIV parity P-256 private key"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	yk := p.open(t)
	p.provision(t, yk, probe)
	p.checkOp(t, yk, probe, "management_auth", authTestKey)
	data := slices.Concat(pivtest.EncodeTLV(0x06, scalar[:]),
		pivtest.EncodeTLV(0xaa, []byte{pivtest.PINPolicyOnce}),
		pivtest.EncodeTLV(0xab, []byte{pivtest.TouchPolicyNever}))
	if _, sw := p.checkReplay(t, yk, probe, "import", shortAPDU(pivtest.InsImportKey, pivtest.AlgECCP256, slot, data)); sw != pivtest.SWOK {
		return
	}
	p.checkOp(t, yk, probe, "imported_key.verify_pin", verifyTestPIN)
	digest := sha256.Sum256([]byte("PIV parity imported key"))
	err = p.checkRandomOp(t, yk, probe, "imported_key.sign", func(c *pivtest.Conn) error {
		_, err := c.Sign(slot, pivtest.AlgECCP256, &key.PublicKey, digest[:], "")
		return err
	})
	p.checkFact(t, probe, "imported_key_signature_verified", err == nil)
	var meta pivtest.KeyMeta
	err = p.checkOp(t, yk, probe, "metadata", func(c *pivtest.Conn) (err error) {
		meta, err = c.KeyMetadata(slot)
		return err
	})
	if errors.Is(err, errors.ErrUnsupported) {
		p.checkFact(t, probe, "metadata_supported", false)
		return
	}
	p.checkFact(t, probe, "metadata_origin_and_public_key_verified",
		err == nil && meta.Origin == pivtest.OriginImported && key.PublicKey.Equal(meta.Pub))
}

// parityMoveDeleteKey checks moving a key to another slot and deleting it
// (E.move_delete).
func parityMoveDeleteKey(t *testing.T, p parity) {
	const probe = "E.move_delete"
	const src, dst = 0x82, 0x83
	yk := p.open(t)
	p.provision(t, yk, probe)
	pub, err := p.generate(t, yk, probe, "generate_source", testKey, src, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		return
	}
	p.checkOp(t, yk, probe, "management_auth_for_move", authTestKey)
	if _, sw := p.checkReplay(t, yk, probe, "move", shortAPDU(pivtest.InsMoveDelete, dst, src, nil)); sw != pivtest.SWOK {
		return
	}
	p.checkReplay(t, yk, probe, "source_after_move", shortAPDU(pivtest.InsGetMetadata, 0x00, src, nil))
	p.checkOp(t, yk, probe, "moved_key.verify_pin", verifyTestPIN)
	digest := sha256.Sum256([]byte("PIV parity moved key"))
	err = p.checkRandomOp(t, yk, probe, "moved_key.sign", func(c *pivtest.Conn) error {
		_, err := c.Sign(dst, pivtest.AlgECCP256, pub, digest[:], "")
		return err
	})
	p.checkFact(t, probe, "moved_key_verified", err == nil)
	p.checkOp(t, yk, probe, "management_auth_for_delete", authTestKey)
	p.checkReplay(t, yk, probe, "delete", shortAPDU(pivtest.InsMoveDelete, 0xff, dst, nil))
	_, sw := p.checkReplay(t, yk, probe, "destination_after_delete", shortAPDU(pivtest.InsGetMetadata, 0x00, dst, nil))
	p.checkFact(t, probe, "deleted_slot_empty", sw == pivtest.SWReferenceDataMissing)
}

// parityRSABits are the modulus sizes of the RSA key algorithms.
var parityRSABits = map[byte]int{pivtest.AlgRSA2048: 2048, pivtest.AlgRSA3072: 3072, pivtest.AlgRSA4096: 4096}

// parityResidentKeys generates a key of the first of algs, with PIN policy
// once and touch policy never, in each of slots like the collector, checks
// that the keys differ, and checks the facts that describe them. Like the
// collector, it falls back to the next of algs (smaller RSA keys) while the
// first slot refuses GENERATE, checking the refusal fact. It returns the keys
// and their algorithm.
func parityResidentKeys(t *testing.T, p parity, yk *pivtest.Conn, probe string, algs, slots []byte) ([]crypto.PublicKey, byte) {
	var keys []crypto.PublicKey
	for auths := 1; len(keys) < len(slots); {
		slot, alg := slots[len(keys)], algs[0]
		mgmtKey := testKey
		if alg != pivtest.AlgECCP256 { // the collector authenticates in a step of its own
			p.checkOp(t, yk, probe, fmt.Sprintf("management_auth#%d", auths), authTestKey)
			auths++
			mgmtKey = nil
		}
		step := fmt.Sprintf("slot_%02x.generate_%02x", slot, alg)
		pub, err := p.generate(t, yk, probe, step, mgmtKey, slot, alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err != nil && len(keys) == 0 && len(algs) > 1 {
			fact := fmt.Sprintf("rsa_%d_generate_refusal_sw", parityRSABits[alg])
			p.checkFact(t, probe, fact, fmt.Sprintf("%04x", parityStatusWord(t, err)))
			algs = algs[1:]
			continue
		}
		if err != nil {
			t.Fatalf("generating a key in slot %02x: %v", slot, err)
		}
		for j, prior := range keys {
			if pub.(interface{ Equal(crypto.PublicKey) bool }).Equal(prior) {
				t.Fatalf("slots %02x and %02x generated the same key", slots[j], slot)
			}
		}
		keys = append(keys, pub)
	}
	if len(keys) == len(residentSlots) {
		p.checkFact(t, probe, "distinct_generated_keys", len(keys))
	}
	switch pub := keys[0].(type) {
	case *ecdsa.PublicKey:
		p.checkFact(t, probe, "public_key_algorithm", "ECDSA")
		p.checkFact(t, probe, "curve", pub.Curve.Params().Name)
	case *rsa.PublicKey:
		p.checkFact(t, probe, "public_key_algorithm", "RSA")
		p.checkFact(t, probe, "modulus_bits", pub.N.BitLen())
		p.checkFact(t, probe, "public_exponent", pub.E)
	}
	return keys, algs[0]
}

// parityResidentSign verifies the PIN (step verify) and signs with every
// resident key, in step slot_XX.<phase>.sign, like the collector, and returns
// the number of verified signatures.
func parityResidentSign(t *testing.T, p parity, yk *pivtest.Conn, probe, verify, phase string, alg byte, keys []crypto.PublicKey) int {
	if p.checkOp(t, yk, probe, verify, verifyTestPIN) != nil {
		return 0
	}
	verified := 0
	for i, pub := range keys {
		slot := residentSlots[i]
		step := fmt.Sprintf("slot_%02x.%s.sign", slot, phase)
		msg := fmt.Sprintf("PIV parity resident signature: slot %02x %s", slot, phase)
		var err error
		switch pub := pub.(type) {
		case *ecdsa.PublicKey:
			digest := sha256.Sum256([]byte(msg))
			err = p.checkRandomOp(t, yk, probe, step, func(c *pivtest.Conn) error {
				_, err := c.Sign(slot, alg, pub, digest[:], "")
				return err
			})
		case *rsa.PublicKey:
			err = p.checkOp(t, yk, probe, step, func(c *pivtest.Conn) error { return rsaSign(c, slot, alg, pub, msg) })
		}
		if err == nil {
			verified++
		}
	}
	return verified
}

// parityResidentSlots checks P-256 keys in all 24 resident slots
// (E.resident_slots): each signs before and after the data object storage
// fills, exactly as large as without keys (G.capacity), and each has metadata
// and an attestation certificate signed by the device attestation key.
func parityResidentSlots(t *testing.T, p parity) {
	const probe, alg = "E.resident_slots", pivtest.AlgECCP256
	yk := p.open(t)
	p.provision(t, yk, probe)
	keys, _ := parityResidentKeys(t, p, yk, probe, []byte{alg}, residentSlots)
	p.checkFact(t, probe, "signatures_verified_before_storage", parityResidentSign(t, p, yk, probe, "verify_pin#1", "before_storage", alg, keys))
	p.checkFact(t, probe, "distinct_resident_keys", len(keys))
	parityCapacity(t, p, yk, probe, testKey)
	p.checkFact(t, probe, "signatures_verified_after_storage", parityResidentSign(t, p, yk, probe, "verify_pin#2", "after_storage", alg, keys))

	issuer := p.readDeviceCertificate(t, yk, probe)
	attested, described := 0, 0
	for i, slot := range residentSlots {
		prefix := fmt.Sprintf("slot_%02x", slot)
		var cert *x509.Certificate
		if p.checkOp(t, yk, probe, prefix+".attest", func(c *pivtest.Conn) (err error) {
			cert, err = c.Attest(slot)
			return err
		}) == nil && p.checkSlotAttestation(t, issuer, cert, slot, keys[i], pivtest.PINPolicyOnce, pivtest.TouchPolicyNever) {
			attested++
		}
		if cert != nil {
			p.checkFact(t, probe, prefix+".attestation", paritySlotCertificateFacts(slot, prefix+".attest.1", cert))
		}
	}
	metadata := true
	for i, slot := range residentSlots {
		var meta pivtest.KeyMeta
		apdus, err := p.replayOp(t, yk, probe, fmt.Sprintf("slot_%02x.metadata", slot), func(c *pivtest.Conn) (err error) {
			meta, err = c.KeyMetadata(slot)
			return err
		}, slices.Equal[[]hwAPDU])
		if i == 0 {
			p.checkFact(t, probe, "metadata_supported", err == nil)
		}
		if i == 0 && errors.Is(err, errors.ErrUnsupported) && len(apdus) > 0 {
			// The collector stops at the first refusal of GET METADATA.
			p.checkFact(t, probe, "metadata_refusal_sw", apdus[len(apdus)-1].SW)
			metadata = false
			break
		}
		switch {
		case err != nil:
		case meta.Alg != alg || meta.PINPolicy != pivtest.PINPolicyOnce || meta.TouchPolicy != pivtest.TouchPolicyNever || !keys[i].(*ecdsa.PublicKey).Equal(meta.Pub):
			t.Errorf("KeyMetadata(%02x) = %+v, want the generated key with PIN policy once and touch policy never", slot, meta)
		default:
			described++
		}
	}
	p.checkFact(t, probe, "slot_attestations_verified", attested)
	if metadata {
		p.checkFact(t, probe, "slot_metadata_verified", described)
	}
}

// paritySlotObjects checks that a distinct certificate object of each of the
// 24 resident slots reads back intact, and that the keys sign alongside them
// (E.slot_objects).
func paritySlotObjects(t *testing.T, p parity) {
	const probe, alg = "E.slot_objects", pivtest.AlgECCP256
	yk := p.open(t)
	p.provision(t, yk, probe)
	keys, _ := parityResidentKeys(t, p, yk, probe, []byte{alg}, residentSlots)
	p.checkOp(t, yk, probe, "management_auth", authTestKey)
	// Distinct content and length per slot, 9 to 32 bytes, exposes overwrites
	// and truncation.
	marker := func(i int, slot byte) []byte {
		return append(fmt.Appendf(nil, "slot %02x:", slot), bytes.Repeat([]byte{slot}, i+1)...)
	}
	for i, slot := range residentSlots {
		id, prefix := pivtest.SlotObjectID(slot), fmt.Sprintf("slot_%02x", slot)
		p.checkOp(t, yk, probe, prefix+".object_empty", func(c *pivtest.Conn) error {
			_, err := c.GetObject(id)
			return err
		})
		p.checkOp(t, yk, probe, prefix+".put_object", func(c *pivtest.Conn) error { return c.PutObject(nil, id, marker(i, slot)) })
	}
	verified := 0
	for i, slot := range residentSlots {
		id, prefix := pivtest.SlotObjectID(slot), fmt.Sprintf("slot_%02x", slot)
		var got []byte
		if p.checkOp(t, yk, probe, prefix+".read_object", func(c *pivtest.Conn) (err error) {
			got, err = c.GetObject(id)
			return err
		}) == nil && bytes.Equal(got, marker(i, slot)) {
			verified++
		} else {
			t.Errorf("object %06x = %x, want %x", id, got, marker(i, slot))
		}
		p.checkFact(t, probe, prefix+".object_payload_bytes", len(got))
	}
	p.checkFact(t, probe, "simultaneously_verified_objects", verified)
	p.checkFact(t, probe, "signatures_verified_after_storage", parityResidentSign(t, p, yk, probe, "verify_pin", "after_storage", alg, keys))
	p.checkFact(t, probe, "distinct_resident_keys", len(keys))
}

// parityPolicies checks signatures of PIN-always and touch-always keys
// (F.pin_always and F.touch_always), counting their touches, and the touch
// cache (F.touch_cached). The collector records the touch policy it requested,
// but PC/SC cannot count physical touches, so the fake's touch counts follow
// the policies rather than the reports.
func parityPolicies(t *testing.T, p parity) {
	const slot, alg = pivtest.SlotSignature, pivtest.AlgECCP256
	for _, tc := range []struct {
		probe                  string
		pinPolicy, touchPolicy byte
		touches                int
		requestedTouch         string // requested_touch_policy, or "" if the report has none
	}{
		{"F.pin_always", pivtest.PINPolicyAlways, pivtest.TouchPolicyNever, 0, ""},
		{"F.touch_always", pivtest.PINPolicyAlways, pivtest.TouchPolicyAlways, 2, "always"},
	} {
		t.Run(tc.probe, func(t *testing.T) {
			if tc.requestedTouch != "" {
				p.checkFact(t, tc.probe, "requested_touch_policy", tc.requestedTouch)
			}
			tg := p.target(t)
			yk := parityConnect(t, tg)
			p.provision(t, yk, tc.probe)
			pub, err := p.generate(t, yk, tc.probe, "generate", testKey, slot, alg, tc.pinPolicy, tc.touchPolicy)
			if err != nil {
				return
			}
			paritySign(t, p, yk, tc.probe, parityKey{slot, alg, tc.pinPolicy, pub})
			if got := tg.touches(); got != tc.touches {
				t.Errorf("%d touches, want %d", got, tc.touches)
			}
		})
	}

	t.Run("F.touch_cached", func(t *testing.T) {
		const probe = "F.touch_cached"
		p.checkFact(t, probe, "requested_touch_policy", "cached")
		var wait int
		p.fact(t, probe, "cache_wait_seconds", &wait)
		tg := p.target(t)
		yk := parityConnect(t, tg)
		p.provision(t, yk, probe)
		pub, err := p.generate(t, yk, probe, "generate", testKey, slot, alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyCached)
		if err != nil {
			return
		}
		p.checkOp(t, yk, probe, "verify_pin", verifyTestPIN)
		verified := 0
		sign := func(step string, touches int) {
			t.Helper()
			digest := sha256.Sum256([]byte(step))
			if p.checkRandomOp(t, yk, probe, step, func(c *pivtest.Conn) error {
				_, err := c.Sign(slot, alg, pub, digest[:], "")
				return err
			}) == nil {
				verified++
			}
			if got := tg.touches(); got != touches {
				t.Errorf("after %s, %d touches, want %d", step, got, touches)
			}
		}
		sign("sign_1", 1)
		sign("sign_2", 1) // within the cache period
		// After the probe's wait the cached touch expired, so signing without
		// a new touch fails.
		tg.sleep(time.Duration(wait) * time.Second)
		tg.setTouch(false)
		digest := sha256.Sum256([]byte("untouched"))
		if _, err := yk.Sign(slot, alg, pub, digest[:], ""); !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
			t.Errorf("signing %ds after the touch without a new one: %v, want SW 6982", wait, err)
		}
		tg.setTouch(true)
		sign("sign_3", 2)
		p.checkFact(t, probe, "signatures_verified", verified)
	})
}

// parityObjectLifecycle checks the BER length encodings of data objects
// around the 1- and 2-byte length boundaries, deleting an object and an
// absent one with an empty 53 TLV, and recreating it (G.object_lifecycle).
func parityObjectLifecycle(t *testing.T, p parity) {
	const probe = "G.object_lifecycle"
	read := probeGetData(parityScratch)
	deleteScratch := shortAPDU(pivtest.InsPutData, 0x3f, 0xff, []byte{0x5c, 0x03, 0x5f, 0xa1, 0xff, 0x53, 0x00})
	yk := p.open(t)
	p.checkReplay(t, yk, probe, fmt.Sprintf("initial_read_%06x", parityScratch), read)
	if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, tc := range []struct {
		size   int
		header []byte
	}{
		{127, []byte{0x53, 0x7f}},
		{128, []byte{0x53, 0x81, 0x80}},
		{256, []byte{0x53, 0x82, 0x01, 0x00}},
		{255, []byte{0x53, 0x81, 0xff}},
	} {
		step, value := fmt.Sprintf("size_%d", tc.size), patternedValue(byte(tc.size), tc.size)
		if p.checkOp(t, yk, probe, step+"_put", func(c *pivtest.Conn) error { return c.PutObject(nil, parityScratch, value) }) != nil {
			return
		}
		if got, _ := p.checkReplay(t, yk, probe, step+"_get", read); bytes.Equal(got, slices.Concat(tc.header, value)) {
			sizes = append(sizes, tc.size)
		} else {
			t.Errorf("GET DATA %06x after writing %d bytes = %x, want % x and the value", parityScratch, tc.size, got, tc.header)
		}
	}
	p.checkFact(t, probe, "verified_value_sizes", sizes)
	p.checkReplay(t, yk, probe, "delete", deleteScratch)
	p.checkReplay(t, yk, probe, "after_delete", read)
	_, sw := p.checkReplay(t, yk, probe, "delete_absent", deleteScratch)
	p.checkFact(t, probe, "delete_absent_sw", fmt.Sprintf("%04x", sw))
	p.checkOp(t, yk, probe, "recreate_put", func(c *pivtest.Conn) error { return c.PutObject(nil, parityScratch, []byte{0x82}) })
	got, _ := p.checkReplay(t, yk, probe, "recreate_get", read)
	p.checkFact(t, probe, "recreated_after_delete", bytes.Equal(got, []byte{0x53, 0x01, 0x82}))
}

// parityObjectSizeLimit checks the largest data object a chained PUT DATA can
// write, and that a refused larger one keeps the previous value
// (G.single_object_boundary).
func parityObjectSizeLimit(t *testing.T, p parity) {
	const probe = "G.single_object_boundary"
	var fits, rejected int
	p.fact(t, probe, "largest_verified_bytes", &fits)
	p.fact(t, probe, "smallest_rejected_bytes", &rejected)
	if rejected != fits+1 {
		t.Fatalf("hardware report: %d bytes fit and %d were refused, not a boundary", fits, rejected)
	}
	yk := p.open(t)
	if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}
	value := patternedValue(0x01, fits)
	step := fmt.Sprintf("size_%d", fits)
	if p.checkOp(t, yk, probe, step+"_put", func(c *pivtest.Conn) error { return c.PutObject(nil, parityScratch, value) }) != nil {
		return
	}
	p.checkReplay(t, yk, probe, step+"_get", probeGetData(parityScratch))
	err := p.checkOp(t, yk, probe, fmt.Sprintf("size_%d_put", rejected), func(c *pivtest.Conn) error {
		return c.PutObject(nil, parityScratch, patternedValue(0x02, rejected))
	})
	p.checkFact(t, probe, "smallest_rejected_sw", fmt.Sprintf("%04x", parityStatusWord(t, err)))
	wantStoredObject(t, yk, "after the refused PUT DATA", parityScratch, value)
}

// parityStorageCapacity fills the data object storage of a card without keys
// (G.capacity).
func parityStorageCapacity(t *testing.T, p parity) {
	parityCapacity(t, p, p.open(t), "G.capacity", pivtest.DefaultMgmtKey)
}

// parityResidentRSACapacity checks that resident RSA keys use no data object
// storage (G.resident_rsa_capacity): with an RSA key resident, the storage
// fills exactly as without keys, and the key signs before and after.
// The probe generated RSA keys, of the largest size that the first slot
// accepts (RSA-4096, else RSA-3072, else RSA-2048), in all 24 resident slots;
// this check generates one, in the first slot, since each takes seconds to
// generate and E.resident_slots covers all 24 slots. The facts that count the
// probe's 24 keys and signatures are not compared.
func parityResidentRSACapacity(t *testing.T, p parity) {
	const probe = "G.resident_rsa_capacity"
	yk := p.open(t)
	p.provision(t, yk, probe)
	algs := []byte{pivtest.AlgRSA4096, pivtest.AlgRSA3072, pivtest.AlgRSA2048}
	keys, alg := parityResidentKeys(t, p, yk, probe, algs, residentSlots[:1])
	if n := parityResidentSign(t, p, yk, probe, "verify_pin#1", "before_storage", alg, keys); n != len(keys) {
		t.Errorf("%d of %d RSA keys signed before the storage filled", n, len(keys))
	}
	parityCapacity(t, p, yk, probe, testKey)
	if n := parityResidentSign(t, p, yk, probe, "verify_pin#2", "after_storage", alg, keys); n != len(keys) {
		t.Errorf("%d of %d RSA keys signed after the storage filled", n, len(keys))
	}
}

// parityCapacity fills the data object storage like the collector,
// authenticating with mgmtKey, and compares every step and fact of probe: the
// scratch object and the retired key certificate objects, all of the largest
// single-object size, until one does not fit; then the largest last object
// that fits, exactly, beside the device attestation certificate; and that a
// refused overwrite deletes the object it would have replaced.
func parityCapacity(t *testing.T, p parity, yk *pivtest.Conn, probe string, mgmtKey []byte) {
	var perObject, fit, rejected int
	p.fact(t, probe, "per_object_control_bytes", &perObject)
	p.fact(t, probe, "last_object_fit_bytes", &fit)
	p.fact(t, probe, "last_object_rejected_bytes", &rejected)
	if rejected != fit+1 {
		t.Fatalf("hardware report: a %d-byte last object fit and %d bytes were refused, not a boundary", fit, rejected)
	}
	type object struct {
		id    uint32
		value []byte
	}
	put := func(step string, o object) error {
		t.Helper()
		return p.checkOp(t, yk, probe, step, func(c *pivtest.Conn) error { return c.PutObject(nil, o.id, o.value) })
	}
	get := func(step string, id uint32) []byte {
		t.Helper()
		data, _ := p.checkReplay(t, yk, probe, step, probeGetData(id))
		return data
	}

	get(fmt.Sprintf("initial_read_%06x", parityScratch), parityScratch)
	if err := yk.AuthMgmt(mgmtKey); err != nil {
		t.Fatal(err)
	}
	put("control_put", object{parityScratch, patternedValue(0xc0, 1)})
	get("control_get", parityScratch)
	objects := []object{{parityScratch, patternedValue(0x00, perObject)}}
	put(fmt.Sprintf("size_%d_put", perObject), objects[0])
	get(fmt.Sprintf("size_%d_get", perObject), parityScratch)

	var refused uint32
	var refusal error
	for id := uint32(0x5fc10d); id <= 0x5fc120; id++ {
		get(fmt.Sprintf("initial_read_%06x", id), id)
		o := object{id, patternedValue(byte(id), perObject)}
		if refusal = put(fmt.Sprintf("put_%06x", id), o); refusal != nil {
			refused = id
			break
		}
		objects = append(objects, o)
	}
	if refused == 0 {
		t.Fatalf("every retired key certificate object fit %d bytes", perObject)
	}
	p.checkFact(t, probe, "first_full_refusal_object", fmt.Sprintf("%06x", refused))
	p.checkFact(t, probe, "first_full_refusal_sw", fmt.Sprintf("%04x", parityStatusWord(t, refusal)))
	p.checkFact(t, probe, "full_retired_writes_before_refusal", len(objects)-1)
	get(fmt.Sprintf("after_first_refusal_%06x", refused), refused)

	last := object{refused, patternedValue(0xe0, fit)}
	step := fmt.Sprintf("last_%06x_%d", refused, fit)
	if put(step, last) != nil {
		return
	}
	get(step+"_get", refused)
	step = fmt.Sprintf("last_%06x_%d", refused, rejected)
	put(step, object{refused, patternedValue(0xe1, rejected)})
	_, sw := p.checkReplay(t, yk, probe, step+"_get", probeGetData(refused))
	p.checkFact(t, probe, "last_object_post_refusal_sw", fmt.Sprintf("%04x", sw))
	step = fmt.Sprintf("restore_%06x_%d", refused, fit)
	put(step+"_put", last)
	get(step+"_get", refused)

	objects = append(objects, last)
	payload := 0
	for _, o := range objects {
		if got := get(fmt.Sprintf("final_get_%06x", o.id), o.id); !bytes.Equal(got, pivtest.EncodeTLV(0x53, o.value)) {
			t.Errorf("object %06x does not read back its %d-byte value", o.id, len(o.value))
		}
		payload += len(o.value)
	}
	p.checkFact(t, probe, "simultaneously_verified_objects", len(objects))
	p.checkFact(t, probe, "payload_lower_bound_bytes", payload)
}

// parityTransaction checks a PC/SC transaction around GET VERSION and VERIFY,
// and that the PIN stays verified after it ends (H.transaction).
func parityTransaction(t *testing.T, p parity) {
	const probe = "H.transaction"
	getVersion := shortAPDU(pivtest.InsGetVersion, 0x00, 0x00, nil)
	yk := p.open(t)
	err := yk.Begin()
	p.checkFact(t, probe, "begin_succeeded", err == nil)
	if err != nil {
		return
	}
	inside, _ := p.checkReplay(t, yk, probe, "version_in_transaction", getVersion)
	p.checkReplay(t, yk, probe, "verify_in_transaction",
		shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, append([]byte(pivtest.DefaultPIN), 0xff, 0xff)))
	p.checkFact(t, probe, "end_succeeded", yk.End() == nil)
	_, sw := p.checkReplay(t, yk, probe, "pin_status_after_end", shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, nil))
	p.checkFact(t, probe, "pin_status_after_end_sw", fmt.Sprintf("%04x", sw))
	p.checkFact(t, probe, "pin_verified_after_end", sw == pivtest.SWOK)
	after, _ := p.checkReplay(t, yk, probe, "version_after_end", getVersion)
	p.checkFact(t, probe, "version_preserved", bytes.Equal(inside, after))
}

// parityShareModes checks that a second exclusive connection fails while one
// is open, and that the first stays usable (H.share_modes).
func parityShareModes(t *testing.T, p parity) {
	const probe = "H.share_modes"
	tg := p.target(t)
	yk := parityConnect(t, tg)
	peer, err := tg.backend.Connect(tg.reader, smartcard.Exclusive)
	var pe smartcard.PCSCErr
	switch {
	case err == nil:
		_ = peer.Close(smartcard.LeaveCard)
		p.checkFact(t, probe, "exclusive_with_exclusive_outcome", "connected")
	case errors.As(err, &pe):
		names := map[uint32]string{smartcard.SCardESharingViolation: "SCARD_E_SHARING_VIOLATION"}
		p.checkFact(t, probe, "exclusive_with_exclusive_outcome", "pcsc_error")
		p.checkFact(t, probe, "exclusive_with_exclusive_pcsc_code", pe.PCSCCode())
		p.checkFact(t, probe, "exclusive_with_exclusive_pcsc_name", names[pe.PCSCCode()])
	default:
		t.Errorf("second exclusive connection: %v, want a PC/SC error", err)
	}
	_, sw := p.checkReplay(t, yk, probe, "version_after_peer_attempts", shortAPDU(pivtest.InsGetVersion, 0x00, 0x00, nil))
	p.checkFact(t, probe, "primary_still_usable", sw == pivtest.SWOK)
}

// parityFragileObjects replays the fragile data object trials
// (G.fragile_<operation>.<N>): with an older 134-byte object A
// (parityScratch) and a newer N-byte object B (parityNewer) stored, it
// overwrites A with 200 bytes or deletes it, and checks the outcome, which on
// firmware before 5.4.3 (5.2.4 and 5.4.2 FIPS) is a crash once B exceeds 2805
// bytes, while 5.4.3 FIPS completes the 3000-byte trials cleanly, and the
// objects that a new connection reads afterwards. Reports without trials pass
// vacuously.
func parityFragileObjects(t *testing.T, p parity) {
	for _, id := range slices.Sorted(maps.Keys(p.report.Probes)) {
		trial, ok := strings.CutPrefix(id, "G.fragile_")
		if !ok {
			continue
		}
		op, n, _ := strings.Cut(trial, ".")
		size, err := strconv.Atoi(n)
		if err != nil || op != "overwrite" && op != "delete" {
			t.Fatalf("unrecognized fragile object trial %s", id)
		}
		t.Run(id, func(t *testing.T) { parityFragileTrial(t, p, id, op, size) })
	}
}

func parityFragileTrial(t *testing.T, p parity, id, op string, size int) {
	p.checkFact(t, id, "operation", op)
	p.checkFact(t, id, "newer_bytes", size)
	// Not fakeyk.NewTest, which fails the test on the crash under test.
	card := fakeyk.New(p.fw, paritySerial, fakeyk.WithPCSCProfile(p.pcsc))
	backend := fakeyk.NewBackend(card)
	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	tg := target{backend: backend, reader: readers[0], version: p.fw.Version(), serial: paritySerial, fips: p.fw.FIPS(), pcscProfile: p.pcsc}
	yk := parityConnect(t, tg)
	if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
		t.Fatal(err)
	}
	older, newer, replacement := patternedValue(0xa0, 134), patternedValue(0xb0, size), patternedValue(0xa1, 200)
	// The crash needs B written after A.
	for _, o := range []struct {
		id    uint32
		value []byte
	}{{parityScratch, older}, {parityNewer, newer}} {
		if err := yk.PutObject(nil, o.id, o.value); err != nil {
			t.Fatalf("PutObject(%06x, %d bytes): %v", o.id, len(o.value), err)
		}
		wantStoredObject(t, yk, "before the trigger", o.id, o.value)
	}
	var trigger error
	if op == "delete" {
		trigger = yk.DeleteObject(nil, parityScratch)
	} else {
		trigger = yk.PutObject(nil, parityScratch, replacement)
	}
	// state names what c reads from object id, one of values or absent.
	state := func(c *pivtest.Conn, id uint32, values map[string][]byte) string {
		got, err := c.GetObject(id)
		if errors.Is(err, pivtest.ErrNotFound) {
			return "absent"
		}
		if err != nil {
			t.Fatalf("GetObject(%06x): %v", id, err)
		}
		for name, value := range values {
			if bytes.Equal(got, value) {
				return name
			}
		}
		return "changed"
	}
	var outcome string
	p.fact(t, id, "outcome", &outcome)
	prefix := "after_"
	switch status := p.probe(t, id).Status; {
	case outcome == "clean" && status == "ok":
		p.checkFact(t, id, "trigger_sw", fmt.Sprintf("%04x", parityStatusWord(t, trigger)))
	case outcome == "crash" && status == "crash_recovered", outcome == "response_lost" && status == "response_lost":
		if !errors.Is(trigger, fakeyk.ErrCrashed) {
			t.Fatalf("%s of object A: %v, want fakeyk.ErrCrashed", op, trigger)
		}
		if _, _, err := yk.RawTransmit(parityGetVersion); !errors.Is(err, fakeyk.ErrCrashed) {
			t.Errorf("GET VERSION on the crashed connection: %v, want fakeyk.ErrCrashed", err)
		}
		_ = yk.Close(smartcard.LeaveCard)
		yk = parityConnect(t, tg)
		// Where the collector read the objects only when resuming its own
		// trials (5.2.4), the report records them as resume_a and resume_b.
		if _, ok := p.probe(t, id).Facts["after_a"]; !ok {
			prefix = "resume_"
		}
	default:
		t.Fatalf("%s: unrecognized outcome %q with status %q", id, outcome, status)
	}
	p.checkFact(t, id, prefix+"a", state(yk, parityScratch, map[string][]byte{"original": older, "replacement": replacement}))
	p.checkFact(t, id, prefix+"b", state(yk, parityNewer, map[string][]byte{"intact": newer}))
}

// paritySequence replays a P probe in order on a new fake card, like the
// collector's per-step transcript: each step must answer exactly the response
// APDUs that hardware answered next, and must leave no hardware step
// unreplayed.
type paritySequence struct {
	p     parity
	yk    *pivtest.Conn
	probe string
	rest  []hwObservation
}

func (p parity) session(t *testing.T, probe string) *paritySequence {
	t.Helper()
	s := &paritySequence{p: p, yk: p.open(t), probe: probe, rest: p.probe(t, probe).Observations}
	t.Cleanup(func() {
		if !t.Failed() && len(s.rest) > 0 {
			t.Errorf("%s: hardware continued with step %s", probe, s.rest[0].Step)
		}
	})
	return s
}

// next removes the response APDUs of the next hardware step, which must be
// step: the observations named step or step.N.
func (s *paritySequence) next(t *testing.T, step string) []hwAPDU {
	t.Helper()
	var apdus []hwAPDU
	for ; len(s.rest) > 0; s.rest = s.rest[1:] {
		name := s.rest[0].Step
		n, numbered := strings.CutPrefix(name, step+".")
		if _, err := strconv.Atoi(n); name != step && (!numbered || err != nil) {
			break
		}
		if len(apdus) > 0 && (name == step || n == "1") {
			break // the step repeats
		}
		apdus = append(apdus, hwAPDU{s.rest[0].SW, s.rest[0].ResponseBytes})
	}
	if len(apdus) == 0 {
		next := "nothing"
		if len(s.rest) > 0 {
			next = s.rest[0].Step
		}
		t.Fatalf("%s: the fake sent step %s, where hardware sent %s", s.probe, step, next)
	}
	return apdus
}

// replay runs op, the pivtest operation of step, and compares its response
// APDUs with the hardware's using same.
func (s *paritySequence) replay(t *testing.T, step string, op func(*pivtest.Conn) error, same func(got, want []hwAPDU) bool) error {
	t.Helper()
	rec := &parityRecorder{Conn: s.yk.Raw()}
	err := op(pivtest.New(rec))
	if want := s.next(t, step); !same(rec.apdus, want) {
		t.Fatalf("%s %s answered %v (%v), hardware answered %v", s.probe, step, rec.apdus, err, want)
	}
	return err
}

// must runs op exactly like hardware, which succeeded.
func (s *paritySequence) must(t *testing.T, step string, op func(*pivtest.Conn) error) {
	t.Helper()
	if err := s.replay(t, step, op, slices.Equal[[]hwAPDU]); err != nil {
		t.Fatalf("%s %s: %v", s.probe, step, err)
	}
}

// send transmits cmd in step, continuing 61xx responses, and returns the
// response data and status word.
func (s *paritySequence) send(t *testing.T, step string, cmd []byte, same func(got, want []hwAPDU) bool) ([]byte, uint16) {
	t.Helper()
	var data []byte
	var sw uint16
	if err := s.replay(t, step, func(c *pivtest.Conn) (err error) {
		data, sw, err = c.Transmit(cmd)
		return err
	}, same); err != nil {
		t.Fatalf("%s %s: %v", s.probe, step, err)
	}
	return data, sw
}

func (s *paritySequence) transmit(t *testing.T, step string, cmd []byte) ([]byte, uint16) {
	t.Helper()
	return s.send(t, step, cmd, slices.Equal[[]hwAPDU])
}

// mustOK transmits cmd in step, which must succeed like on hardware.
func (s *paritySequence) mustOK(t *testing.T, step string, cmd []byte) {
	t.Helper()
	if _, sw := s.transmit(t, step, cmd); sw != pivtest.SWOK {
		t.Fatalf("%s %s: SW %04x", s.probe, step, sw)
	}
}

func (s *paritySequence) fact(t *testing.T, key string, got any) {
	t.Helper()
	s.p.checkFact(t, s.probe, key, got)
}

// pinStatus reads the PIN status in step with an empty VERIFY.
func (s *paritySequence) pinStatus(t *testing.T, step string) (state string, retries int) {
	t.Helper()
	_, sw := s.transmit(t, step, parityPINStatusCmd)
	return parityPINStatus(sw)
}

// parityPINStatus returns the PIN state that the collector derives from the
// status word of an empty VERIFY or a wrong PIN, and the retries left, or -1.
func parityPINStatus(sw uint16) (string, int) {
	switch {
	case sw == pivtest.SWOK:
		return "verified", -1
	case sw == pivtest.SWAuthMethodBlocked || sw == 0x63c0:
		return "blocked", 0
	case sw&0xfff0 == 0x63c0:
		return "not_verified", int(sw & 0x0f)
	}
	return "unknown", -1
}

// parityVerify returns VERIFY of the PIN, padded to eight bytes.
func parityVerify(pin string) []byte {
	padded := bytes.Repeat([]byte{0xff}, 8)
	copy(padded, pin)
	return shortAPDU(pivtest.InsVerify, 0x00, pivtest.KeyPIN, padded)
}

func parityAuth(key []byte) func(*pivtest.Conn) error {
	return func(c *pivtest.Conn) error { return c.AuthMgmt(key) }
}

func paritySelectManagement(c *pivtest.Conn) error {
	_, err := c.SelectManagement()
	return err
}

func (s *paritySequence) changePIN(t *testing.T) {
	s.must(t, "change_pin", func(c *pivtest.Conn) error { return c.ChangePIN(pivtest.DefaultPIN, parityPIN) })
}

func (s *paritySequence) changePUK(t *testing.T) {
	s.must(t, "change_puk", func(c *pivtest.Conn) error { return c.ChangePUK(pivtest.DefaultPUK, parityPUK) })
}

// changeManagement replaces the factory management key with
// parityPolicyKey, of the same algorithm.
func (s *paritySequence) changeManagement(t *testing.T) {
	t.Helper()
	var alg byte
	s.must(t, "rotation.algorithm", func(c *pivtest.Conn) (err error) {
		alg, err = c.MgmtKeyAlg()
		return err
	})
	s.must(t, "rotation.mutual", parityAuth(pivtest.DefaultMgmtKey))
	body := append([]byte{alg, pivtest.KeyManagement, byte(len(parityPolicyKey))}, parityPolicyKey...)
	s.mustOK(t, "rotation.set_key", shortAPDU(pivtest.InsSetManagement, 0xff, 0xff, body))
}

// parityStages are the credential stages of the provisioning probes, each
// changing one more factory credential.
var parityStages = []string{"factory", "pin_changed", "pin_puk_changed", "all_changed"}

// enterStage changes the credential that stage changes, and returns the PIN
// and management key of stage.
func (s *paritySequence) enterStage(t *testing.T, stage string) (string, []byte) {
	t.Helper()
	switch stage {
	case "factory":
		return pivtest.DefaultPIN, pivtest.DefaultMgmtKey
	case "pin_changed":
		s.changePIN(t)
	case "pin_puk_changed":
		s.changePUK(t)
	case "all_changed":
		s.changeManagement(t)
		return parityPIN, parityPolicyKey
	}
	return parityPIN, pivtest.DefaultMgmtKey
}

// generate authenticates with mgmtKey and generates a P-256 key in slot 9A
// with pinPolicy and touch policy never (steps stage.mutual and
// stage.generate), checks stage.generate_sw, and returns the public key, or
// nil if GENERATE was refused.
func (s *paritySequence) generate(t *testing.T, stage string, mgmtKey []byte, pinPolicy byte) (*ecdsa.PublicKey, uint16) {
	t.Helper()
	s.must(t, stage+".mutual", parityAuth(mgmtKey))
	body := []byte{0xac, 0x09, 0x80, 0x01, pivtest.AlgECCP256, 0xaa, 0x01, pinPolicy, 0xab, 0x01, pivtest.TouchPolicyNever}
	data, sw := s.transmit(t, stage+".generate", shortAPDU(pivtest.InsGenerate, 0x00, pivtest.SlotAuthentication, body))
	s.fact(t, stage+".generate_sw", fmt.Sprintf("%04x", sw))
	if sw != pivtest.SWOK {
		return nil, sw
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), parityTLV(t, data, 0x7f49, 0x86))
	if err != nil {
		t.Fatalf("%s %s: %v", s.probe, stage, err)
	}
	return pub, sw
}

// effectivePolicy checks the policies of the stage key pub, from GET
// METADATA or, on firmware without it, from its attestation.
func (s *paritySequence) effectivePolicy(t *testing.T, stage string, pub *ecdsa.PublicKey) {
	t.Helper()
	var meta pivtest.KeyMeta
	err := s.replay(t, stage+".metadata", func(c *pivtest.Conn) (err error) {
		meta, err = c.KeyMetadata(pivtest.SlotAuthentication)
		return err
	}, slices.Equal[[]hwAPDU])
	switch {
	case err == nil && meta.PINPolicy != 0 && meta.TouchPolicy != 0:
		if !pub.Equal(meta.Pub) {
			t.Errorf("%s %s metadata describes another key", s.probe, stage)
		}
		s.fact(t, stage+".policy_source", "metadata")
		s.fact(t, stage+".effective_policy", fmt.Sprintf("%02x%02x", meta.PINPolicy, meta.TouchPolicy))
		return
	case err != nil && !errors.Is(err, errors.ErrUnsupported):
		t.Fatalf("%s %s metadata: %v", s.probe, stage, err)
	}
	var cert *x509.Certificate
	s.must(t, stage+".attest", func(c *pivtest.Conn) (err error) {
		cert, err = c.Attest(pivtest.SlotAuthentication)
		return err
	})
	if !pub.Equal(cert.PublicKey) {
		t.Errorf("%s %s attestation certifies another key", s.probe, stage)
	}
	s.fact(t, stage+".policy_source", "attestation")
	s.fact(t, stage+".effective_policy", hex.EncodeToString(parityExtensionValue(cert, oidYubicoKeyPolicy)))
}

// parityTransition summarizes the status words of an operation across
// parityStages like the collector, with 0 for a successful empty read.
func parityTransition(sw [4]uint16) string {
	switch sw {
	case [4]uint16{pivtest.SWOK, pivtest.SWOK, pivtest.SWOK, pivtest.SWOK}:
		return "accepted_at_all_stages"
	case [4]uint16{pivtest.SWConditionsNotMet, pivtest.SWConditionsNotMet, pivtest.SWConditionsNotMet, pivtest.SWOK}:
		return "conditions_not_met_until_all_changed"
	}
	if slices.Contains(sw[:3], pivtest.SWOK) {
		return "accepted_before_all_changed"
	}
	return "not_established"
}

// parityPINTransitions checks the PIN state after LOGOUT (VERIFY with P1 FF,
// P.logout) and after a wrong PIN (P.wrong_pin), with the retry counts.
func parityPINTransitions(t *testing.T, p parity) {
	for _, tc := range []struct {
		probe, step string
		cmd         []byte
	}{
		{"P.logout", "logout", parityLogout},
		{"P.wrong_pin", "wrong_pin", parityVerify(parityUnblockPIN)},
	} {
		t.Run(tc.probe, func(t *testing.T) {
			s := p.session(t, tc.probe)
			s.transmit(t, "version_control", parityGetVersion)
			_, before := s.pinStatus(t, "initial_retries")
			s.fact(t, "pin_retries_before", before)
			s.changePIN(t)
			s.mustOK(t, "verify_control", parityVerify(parityPIN))
			state, _ := s.pinStatus(t, "pin_before")
			s.fact(t, "pin_state_before", state)
			_, sw := s.transmit(t, tc.step, tc.cmd)
			s.fact(t, tc.step+"_sw", fmt.Sprintf("%04x", sw))
			state, after := s.pinStatus(t, "pin_after")
			s.fact(t, "pin_state_after", state)
			switch {
			case tc.step == "wrong_pin":
				_, after = parityPINStatus(sw)
			case after < 0:
				// The PIN stayed verified: the collector reads the retries
				// after switching applets.
				s.must(t, "leave_for_retry_count", paritySelectManagement)
				s.must(t, "restore_for_retry_count", (*pivtest.Conn).SelectPIV)
				_, after = s.pinStatus(t, "retry_count_after_switch")
			}
			s.fact(t, "pin_retries_after", after)
		})
	}
}

// parityReselect checks that re-selecting the already selected PIV
// application keeps the PIN verified and the management key authenticated,
// as on every measured 5.x key (P.reselect).
func parityReselect(t *testing.T, p parity) {
	s := p.session(t, "P.reselect")
	put := func(marker byte) []byte {
		return shortAPDU(pivtest.InsPutData, 0x3f, 0xff, []byte{0x5c, 0x03, 0x5f, 0xa1, 0xff, 0x53, 0x01, marker})
	}
	s.transmit(t, "version_control", parityGetVersion)
	s.changePIN(t)
	s.transmit(t, "scratch_absent", probeGetData(parityScratch))
	s.transmit(t, "unauthorized_put", put(1))
	stored := byte(0)
	for i, arm := range []string{"before", "after"} {
		marker := byte(i + 1)
		s.must(t, "management_"+arm, parityAuth(pivtest.DefaultMgmtKey))
		s.mustOK(t, "verify_"+arm, parityVerify(parityPIN))
		if arm == "after" {
			s.must(t, "reselect_piv", (*pivtest.Conn).SelectPIV)
		}
		state, _ := s.pinStatus(t, "pin_"+arm)
		s.fact(t, "pin_state_"+arm, state)
		if _, sw := s.transmit(t, "put_"+arm, put(marker)); sw == pivtest.SWOK {
			stored = marker
		}
		if got, _ := s.transmit(t, "read_"+arm, probeGetData(parityScratch)); !bytes.Equal(got, []byte{0x53, 0x01, stored}) {
			t.Errorf("read_%s = %x, want marker %d", arm, got, stored)
		}
		fact := map[string]string{"before": "management_put_control", "after": "management_put_after_reselect"}[arm]
		s.fact(t, fact, stored == marker)
	}
}

// parityFailedSelect checks that a failed SELECT of an absent application
// keeps PIV selected (P.failed_select).
func parityFailedSelect(t *testing.T, p parity) {
	s := p.session(t, "P.failed_select")
	version, _ := s.transmit(t, "version_control", parityGetVersion)
	s.transmit(t, "select_absent", shortAPDU(pivtest.InsSelect, 0x04, 0x00, []byte{0xa0, 0x00, 0x00, 0x03, 0x09}))
	got, sw := s.transmit(t, "version_after_absent", parityGetVersion)
	s.fact(t, "version_available_after_failed_select", sw == pivtest.SWOK && bytes.Equal(got, version))
	s.must(t, "restore_piv", (*pivtest.Conn).SelectPIV)
	if got, _ := s.transmit(t, "restored_version", parityGetVersion); !bytes.Equal(got, version) {
		t.Errorf("GET VERSION after restoring PIV = %x, want %x", got, version)
	}
}

// parityPINAlwaysIntervening checks that a PIN-always key signs right after
// VERIFY, and whether it still does after an intervening GET VERSION
// (P.pin_always_intervening).
func parityPINAlwaysIntervening(t *testing.T, p parity) {
	s := p.session(t, "P.pin_always_intervening")
	s.changePIN(t)
	s.changePUK(t)
	s.changeManagement(t)
	pub, _ := s.generate(t, "always_key", parityPolicyKey, pivtest.PINPolicyAlways)
	if pub == nil {
		t.Fatal("GENERATE of the PIN-always key was refused")
	}
	s.effectivePolicy(t, "always_key", pub)
	version, _ := s.transmit(t, "version_control", parityGetVersion)
	digest := sha256.Sum256([]byte("PIV synthetic PIN Always GET VERSION control"))
	body := slices.Concat(pivtest.EncodeTLV(0x82, nil), pivtest.EncodeTLV(0x81, digest[:]))
	sign := shortAPDU(pivtest.InsAuthenticate, pivtest.AlgECCP256, pivtest.SlotAuthentication, pivtest.EncodeTLV(0x7c, body))
	facts := map[string]string{"immediate": "immediate_signature_verified", "intervening": "signature_verified_after_get_version"}
	for _, arm := range []string{"immediate", "intervening"} {
		s.mustOK(t, "verify_"+arm, parityVerify(parityPIN))
		if arm == "intervening" {
			if got, _ := s.transmit(t, "intervening_get_version", parityGetVersion); !bytes.Equal(got, version) {
				t.Errorf("intervening GET VERSION = %x, want %x", got, version)
			}
		}
		resp, sw := s.send(t, "sign_"+arm, sign, sameStatusWords)
		s.fact(t, facts[arm], sw == pivtest.SWOK && ecdsa.VerifyASN1(pub, digest[:], parityTLV(t, resp, 0x7c, 0x82)))
		state, _ := s.pinStatus(t, "pin_after_"+arm+"_sign")
		s.fact(t, "pin_state_after_"+arm+"_sign", state)
	}
}

// parityExplicitNever checks GENERATE with an explicit PIN policy never
// beside a PIN-once control key (P.explicit_never).
func parityExplicitNever(t *testing.T, p parity) {
	s := p.session(t, "P.explicit_never")
	s.changePIN(t)
	s.changePUK(t)
	s.changeManagement(t)
	control, _ := s.generate(t, "control", parityPolicyKey, pivtest.PINPolicyOnce)
	if control == nil {
		t.Fatal("GENERATE of the PIN-once control key was refused")
	}
	s.effectivePolicy(t, "control", control)
	if pub, _ := s.generate(t, "explicit_never", parityPolicyKey, pivtest.PINPolicyNever); pub != nil {
		s.effectivePolicy(t, "explicit_never", pub)
	}
}

// parityProvisioning checks at which credential stage reading the
// PIN-protected printed information object and GENERATE are allowed
// (P.provisioning).
func parityProvisioning(t *testing.T, p parity) {
	s := p.session(t, "P.provisioning")
	var readSW, generateSW [4]uint16
	for i, stage := range parityStages {
		pin, key := s.enterStage(t, stage)
		s.must(t, stage+".read_mutual", parityAuth(key))
		data, _ := s.transmit(t, stage+".public_read", probeGetData(0x7e))
		parityTLV(t, data, 0x7e, 0x4f)
		s.must(t, stage+".verify", func(c *pivtest.Conn) error { return c.VerifyPIN(pin) })
		data, readSW[i] = s.transmit(t, stage+".protected_read", probeGetData(pivtest.ObjPrintedInfo))
		s.fact(t, stage+".protected_read_sw", fmt.Sprintf("%04x", readSW[i]))
		if readSW[i] == pivtest.SWOK && len(parityTLV(t, data, 0x53)) == 0 {
			readSW[i] = 0
		}
		_, generateSW[i] = s.generate(t, stage, key, pivtest.PINPolicyOnce)
	}
	s.fact(t, "generation_transition", parityTransition(generateSW))
	s.fact(t, "protected_read_transition", parityTransition(readSW))
}

// parityProtectedObject checks the PIN gate of a printed information object
// written at the earliest stage that allows it (P.protected_object).
func parityProtectedObject(t *testing.T, p parity) {
	s := p.session(t, "P.protected_object")
	marker := pivtest.EncodeTLV(0x53, []byte("\x01\x0aPIV sample"))
	write := shortAPDU(pivtest.InsPutData, 0x3f, 0xff, slices.Concat([]byte{0x5c, 0x03, 0x5f, 0xc1, 0x09}, marker))
	read := func(step string) string {
		data, sw := s.transmit(t, step, probeGetData(pivtest.ObjPrintedInfo))
		s.fact(t, step+"_sw", fmt.Sprintf("%04x", sw))
		outcome := map[uint16]string{pivtest.SWSecurityStatus: "security_status", pivtest.SWConditionsNotMet: "conditions_not_met"}[sw]
		if sw == pivtest.SWOK && bytes.Equal(data, marker) {
			outcome = "marker_match"
		}
		s.fact(t, step, outcome)
		return outcome
	}
	s.transmit(t, "version_control", parityGetVersion)
	seeded, afterRead := "", ""
	for _, stage := range parityStages {
		pin, key := s.enterStage(t, stage)
		if seeded == "" {
			s.must(t, stage+".write_mutual", parityAuth(key))
			_, sw := s.transmit(t, stage+".write", write)
			s.fact(t, stage+".write_sw", fmt.Sprintf("%04x", sw))
			if sw != pivtest.SWOK {
				continue
			}
			seeded = stage
			s.fact(t, "seeded_at", stage)
		}
		// The collector clears the PIN with LOGOUT, or by switching applets
		// where LOGOUT fails or keeps the PIN verified.
		if _, sw := s.transmit(t, stage+".logout", parityLogout); sw != pivtest.SWOK || parityFirst(s.pinStatus(t, stage+".pin_after_logout")) != "not_verified" {
			s.must(t, stage+".leave_piv", paritySelectManagement)
			s.must(t, stage+".restore_piv", (*pivtest.Conn).SelectPIV)
		}
		s.must(t, stage+".read_mutual", parityAuth(key))
		s.transmit(t, stage+".public_read", probeGetData(0x7e))
		state, _ := s.pinStatus(t, stage+".pin_before")
		s.fact(t, stage+".pin_state_before", state)
		read(stage + ".before_read")
		s.mustOK(t, stage+".verify", parityVerify(pin))
		state, _ = s.pinStatus(t, stage+".pin_after")
		s.fact(t, stage+".pin_state_after", state)
		afterRead = read(stage + ".after_read")
	}
	gate := "not_established"
	if seeded == "factory" && afterRead == "marker_match" {
		gate = "complete"
	}
	s.fact(t, "protected_object_gate", gate)
}

func parityFirst(state string, _ int) string { return state }

// parityCredential is a credential that the P probes change: its factory
// value, the marker value they install, a six-digit value, and an alternate
// value distinct from both.
type parityCredential struct {
	name                            string
	ref                             byte
	factory, marker, six, alternate string
}

var parityCredentials = []parityCredential{
	{"pin", pivtest.KeyPIN, pivtest.DefaultPIN, parityPIN, "246813", parityPUK},
	{"puk", pivtest.KeyPUK, pivtest.DefaultPUK, parityPUK, "582741", parityPIN},
}

// change returns CHANGE REFERENCE from old to next, each padded to eight
// bytes.
func (c parityCredential) change(old, next string) []byte {
	body := bytes.Repeat([]byte{0xff}, 16)
	copy(body, old)
	copy(body[8:], next)
	return shortAPDU(pivtest.InsChangeReference, 0x00, c.ref, body)
}

// parityCredentialRules checks which new PIN and PUK values firmware accepts
// (P.credential_rules), proving each outcome with a further change.
func parityCredentialRules(t *testing.T, p parity) {
	s := p.session(t, "P.credential_rules")
	for _, c := range parityCredentials {
		prefix := "cred." + c.name + "."
		s.mustOK(t, prefix+"setup", c.change(c.factory, c.marker))
		for _, tc := range []struct{ label, value string }{
			{"ordinary_eight", parityUnblockPIN},
			{"ordinary_six", c.six},
			{"repeated_eight", "11111111"},
			{"default_puk_eight", pivtest.DefaultPUK},
			{"default_pin_six", pivtest.DefaultPIN},
		} {
			step := prefix + tc.label
			_, sw := s.transmit(t, step, c.change(c.marker, tc.value))
			if sw == pivtest.SWOK {
				s.mustOK(t, step+".prove", c.change(tc.value, c.marker))
			} else {
				s.mustOK(t, step+".prove", c.change(c.marker, c.alternate))
				s.mustOK(t, step+".restore", c.change(c.alternate, c.marker))
			}
			s.fact(t, step+".accepted", sw == pivtest.SWOK)
		}
	}
}

// parityReset checks RESET with neither, either, or both of the PIN and PUK
// blocked (P.reset_*), and which values they hold afterwards.
func parityReset(t *testing.T, p parity) {
	for _, tc := range []struct {
		probe   string
		blocked [2]bool // PIN, PUK
	}{
		{"P.reset_neither", [2]bool{false, false}},
		{"P.reset_pin", [2]bool{true, false}},
		{"P.reset_puk", [2]bool{false, true}},
		{"P.reset_both", [2]bool{true, true}},
	} {
		t.Run(tc.probe, func(t *testing.T) {
			s := p.session(t, tc.probe)
			for i, c := range parityCredentials {
				s.mustOK(t, "reset."+c.name+".setup", c.change(c.factory, c.alternate))
				s.mustOK(t, "reset."+c.name+".ready", c.change(c.alternate, c.marker))
				if tc.blocked[i] {
					s.block(t, c)
				}
			}
			s.fact(t, "reset.puk.blocked_before", tc.blocked[1])
			s.fact(t, "reset.pin.blocked_before", parityFirst(s.pinStatus(t, "reset.pin.before_status")) == "blocked")
			_, sw := s.transmit(t, "reset.measured", shortAPDU(pivtest.InsReset, 0x00, 0x00, nil))
			s.fact(t, "reset.accepted", sw == pivtest.SWOK)
			for _, c := range parityCredentials {
				s.fact(t, "reset."+c.name+".after", s.afterReset(t, c, sw == pivtest.SWOK))
			}
		})
	}
}

// block blocks credential c with wrong values, VERIFY for the PIN and CHANGE
// REFERENCE for the PUK.
func (s *paritySequence) block(t *testing.T, c parityCredential) {
	t.Helper()
	cmd := c.change("01020304", c.alternate)
	if c.ref == pivtest.KeyPIN {
		cmd = parityVerify("01020304")
	}
	for n := 1; n <= 16; n++ {
		_, sw := s.transmit(t, fmt.Sprintf("reset.%s.block.%d", c.name, n), cmd)
		if state, _ := parityPINStatus(sw); state == "blocked" {
			return
		}
	}
	t.Fatalf("%s: the %s is not blocked after 16 wrong values", s.probe, c.name)
}

// afterReset returns which value credential c holds after RESET: retained,
// factory, or blocked_response.
func (s *paritySequence) afterReset(t *testing.T, c parityCredential, accepted bool) string {
	t.Helper()
	if c.ref == pivtest.KeyPIN && parityFirst(s.pinStatus(t, "reset.pin.after_status")) == "blocked" {
		return "blocked_response"
	}
	states := []string{"retained", "factory"}
	if accepted {
		slices.Reverse(states)
	}
	for _, state := range states {
		value := map[string]string{"retained": c.marker, "factory": c.factory}[state]
		_, sw := s.transmit(t, "reset."+c.name+".check_"+state, c.change(value, c.alternate))
		switch got, _ := parityPINStatus(sw); got {
		case "verified":
			return state
		case "blocked":
			return "blocked_response"
		case "unknown":
			t.Fatalf("%s: checking the %s value of the %s: SW %04x", s.probe, state, c.name, sw)
		}
	}
	t.Fatalf("%s: the %s holds neither its marker nor its factory value", s.probe, c.name)
	return ""
}
