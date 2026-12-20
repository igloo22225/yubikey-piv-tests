package collect

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func TestRegistryAndUnattendedSelection(t *testing.T) {
	ids := map[string]bool{}
	for _, p := range Probes() {
		if ids[p.ID] || p.ID == "" || p.Group == "" || p.Run == nil {
			t.Fatalf("invalid or duplicate probe %q", p.ID)
		}
		ids[p.ID] = true
	}
	p, err := (Options{Quick: true}).Selected()
	if err != nil {
		t.Fatal(err)
	}
	for _, probe := range p {
		if probe.Interactive || probe.Slow {
			t.Fatalf("quick unattended included %q", probe.ID)
		}
	}
	if _, err := (Options{Only: []string{"typo"}}).Selected(); err == nil {
		t.Fatal("accepted unknown selection")
	}
}

func TestRunCheckpointsAndResume(t *testing.T) {
	const serial = 19831
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware571, serial))
	readers, _ := b.Readers()
	r, err := Inspect("fake", b, readers[0], serial)
	if err != nil {
		t.Fatal(err)
	}
	var resets int
	o := Options{Only: []string{"C.pin_puk_recovery"}, ConfirmReset: serial, Checkpoint: func(r *Report) error {
		if r.Cleanup == "reset_pending" {
			resets++
		}
		return nil
	}}
	if err := Run(context.Background(), b, r, o); err != nil {
		t.Fatal(err)
	}
	if r.Cleanup != "factory_reset" || r.ActiveProbe != "" || r.Probes[o.Only[0]].Status != "ok" || resets < 2 {
		t.Fatalf("incomplete run: status=%s cleanup=%s active=%q reset checkpoints=%d", r.Probes[o.Only[0]].Status, r.Cleanup, r.ActiveProbe, resets)
	}
	o.Checkpoint = func(*Report) error { return errors.New("completed probe reran") }
	if err := Run(context.Background(), b, r, o); err != nil {
		t.Fatal(err)
	}
	// A skip with no card status, or one whose session then failed off the
	// wire, is not a measurement; resume must run it again.
	measured := r.Probes[o.Only[0]].Observations
	o.Checkpoint = nil
	for _, open := range []ProbeResult{
		{Status: "skipped"},
		{Status: "skipped", Observations: append(slices.Clone(measured), Observation{Step: "close", Failure: "failed_transport", PCSCCode: "0x80100069"})},
	} {
		r.Probes[o.Only[0]] = open
		if err := Run(context.Background(), b, r, o); err != nil || r.Probes[o.Only[0]].Status != "ok" {
			t.Fatalf("resume froze an open result (%d observations): %v", len(open.Observations), err)
		}
	}
}

type noCard struct{ t *testing.T }

func (b noCard) Readers() ([]string, error) { b.t.Fatal("unexpected discovery"); return nil, nil }
func (b noCard) Connect(string, smartcard.ShareMode) (smartcard.Conn, error) {
	b.t.Fatal("unexpected connection")
	return nil, nil
}

func TestNoMutationBeforeConsentOrCheckpoint(t *testing.T) {
	r := NewReport("fake", DeviceInfo{Serial: 10, Reader: "fixture", Firmware: "5.7.1"})
	for _, approval := range []uint32{0, 11} {
		if err := Run(context.Background(), noCard{t}, r, Options{ConfirmReset: approval}); err == nil {
			t.Fatal("unapproved reset")
		}
	}
	failure := errors.New("no disk space")
	err := Run(context.Background(), noCard{t}, r, Options{ConfirmReset: 10, Checkpoint: func(*Report) error { return failure }})
	if !errors.Is(err, failure) {
		t.Fatalf("want checkpoint failure, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r = NewReport("fake", DeviceInfo{Serial: 10, Reader: "fixture", Firmware: "5.7.1"})
	err = Run(ctx, noCard{t}, r, Options{ConfirmReset: 10, Checkpoint: func(*Report) error { cancel(); return nil }})
	if !errors.Is(err, context.Canceled) || r.Cleanup != "" || r.ActiveProbe != "" {
		t.Fatalf("cancellation before baseline: %v state=%q", err, r.Cleanup)
	}
}

type resetFault struct {
	smartcard.Backend
	resets int
}

type resetFaultConn struct {
	smartcard.Conn
	owner *resetFault
}

func (b *resetFault) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return &resetFaultConn{c, b}, nil
}

func (c *resetFaultConn) Transmit(cmd []byte) ([]byte, error) {
	if len(cmd) >= 4 && cmd[1] == 0xfb {
		c.owner.resets++
		if c.owner.resets == 2 {
			return nil, &smartcard.Error{Code: smartcard.SCardEReaderUnavailable}
		}
	}
	return c.Conn.Transmit(cmd)
}

func TestRunFailedCleanupStopsAndResumes(t *testing.T) {
	const serial = 52341
	// An opaque wrapper takes the physical isolation preflight path. The 4.x
	// fixture is positively recognized without emulating Management READ CONFIG.
	b := &resetFault{Backend: fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial))}
	readers, _ := b.Readers()
	r, err := Inspect("fake", b, readers[0], serial)
	if err != nil {
		t.Fatal(err)
	}
	const first = "C.pin_puk_recovery"
	const next = "I.get_data_validation"
	var checkpoint string
	o := Options{Only: []string{first, next}, ConfirmReset: serial, Checkpoint: func(r *Report) error { checkpoint = r.Cleanup; return nil }}
	if err := Run(context.Background(), b, r, o); err == nil {
		t.Fatal("cleanup failure lost")
	}
	if r.CleanupError == nil || r.CleanupError.PCSCCode != "0x80100017" {
		t.Fatal("cleanup lost the transport status")
	}
	if checkpoint != "unknown" || r.ActiveProbe != first || r.Probes[next].Status != "" {
		t.Fatalf("continued after failed reset: %s %q %+v", checkpoint, r.ActiveProbe, r.Probes[next])
	}
	if err := Run(context.Background(), b, r, o); err != nil {
		t.Fatal(err)
	}
	if checkpoint != "factory_reset" || r.ActiveProbe != "" || r.Probes[next].Status == "" {
		t.Fatal("did not restore baseline and complete outstanding probe")
	}
}

func TestCancelDuringPhysicalIdentification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &deviceWire{serial: 187}
	w.reply = func(cmd []byte) ([]byte, error) {
		switch cmd[1] {
		case 0xfd:
			return []byte{5, 2, 4, 0x90, 0}, nil
		case 0x1d:
			cancel()
			return []byte{3, 4, 1, 2, 0x90, 0}, nil
		}
		return nil, nil
	}
	r := NewReport("hardware", DeviceInfo{Reader: "test", Firmware: "5.2.4", Serial: w.serial})
	err := Run(ctx, w, r, Options{Only: []string{"A.version_serial"}, ConfirmReset: w.serial})
	if !errors.Is(err, context.Canceled) || w.closes != 1 || r.ActiveProbe != "" || r.Cleanup != "" {
		t.Fatalf("cancel: %v, closes %d cleanup %q", err, w.closes, r.Cleanup)
	}
	for _, c := range w.seen {
		if c[1] == 0x20 || c[1] == 0x24 || c[1] == 0xfb {
			t.Fatalf("issued destructive command %x after cancellation", c[:4])
		}
	}
}
