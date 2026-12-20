package collect

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Run through the production guard: rejecting an oversized intermediate
// fragment retires the handle, unlike a final-fragment size refusal. A bare
// fake connection would not catch that regression in the size search.
func TestStorageProbesThroughGuard(t *testing.T) {
	const serial = 100
	// These two profiles have the modeled 3063-byte value limit below.
	// Don't impose that limit on future firmware added to fakeyk.Firmwares.
	for _, fw := range []*fakeyk.Firmware{fakeyk.Firmware437, fakeyk.Firmware574FIPS} {
		for _, stack := range []fakeyk.PCSCProfile{fakeyk.PCSCProfileLinuxPCSCLite, fakeyk.PCSCProfileMacOS} {
			t.Run(fmt.Sprintf("%s/pcsc_%d", fw, stack), func(t *testing.T) {
				b := fakeyk.NewBackend(fakeyk.NewTest(t, fw, serial, fakeyk.WithPCSCProfile(stack)))
				readers, err := b.Readers()
				if err != nil || len(readers) != 1 {
					t.Fatalf("readers = %v, %v", readers, err)
				}
				r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: fw.String()})
				var only []string
				for _, p := range storageProbes() {
					only = append(only, p.ID)
				}
				if err := Run(context.Background(), b, r, Options{Only: only, ConfirmReset: serial}); err != nil {
					t.Fatal(err)
				}
				for _, p := range storageProbes() {
					if got := r.Probes[p.ID]; got.Status != "ok" {
						t.Fatalf("%s: %s: %s", p.ID, got.Status, got.Detail)
					}
				}
				check := func(id, field string, want any) {
					t.Helper()
					if got := r.Probes[id].Facts[field]; got != want {
						t.Errorf("%s %s = %v, want %v", id, field, got, want)
					}
				}
				check("G.object_lifecycle", "recreated_after_delete", true)
				check("G.single_object_boundary", "largest_verified_bytes", 3063)
				check("G.single_object_boundary", "smallest_rejected_bytes", 3064)
				check("G.single_object_boundary", "smallest_rejected_sw", "6700")
				check("G.capacity", "per_object_control_bytes", 3000)
				check("G.capacity", "first_full_refusal_sw", "6a84")
				check("G.capacity", "first_full_refusal_object", "5fc11c")
				check("G.capacity", "simultaneously_verified_objects", 17)
				last, ok := r.Probes["G.capacity"].Facts["last_object_fit_bytes"].(int)
				if !ok || last < 1 || last >= 3000 {
					t.Fatalf("missing partial last allocation: %v", last)
				}
				check("G.capacity", "last_object_rejected_bytes", last+1)
				check("G.capacity", "payload_lower_bound_bytes", 16*3000+last)
				check("H.transaction", "pin_verified_after_end", true)
				check("H.share_modes", "exclusive_with_exclusive_pcsc_code", smartcard.SCardESharingViolation)
				check("H.share_modes", "shared_with_exclusive_outcome", "guard_rejected")
				check("H.share_modes", "shared_with_exclusive_note", "not measured: local guard")
				check("H.share_modes", "primary_still_usable", true)
			})
		}
	}
}

// Give the second retired tag a six-byte limit, so that the final trial is
// always a rejected seven-byte PUT after an exact six-byte readback. The
// production guard sees every operation; fakeyk handles authentication and
// stores the earlier objects.
func TestStorageCapacityAfterRefusal(t *testing.T) {
	const serial = 100
	const target = storageFirstRetired + 1
	for _, tc := range []struct {
		name, wantStatus, wantSW string
		wantPrior, wantTail      int
	}{
		{"retained", "ok", "9000", 6, 6},
		{"absent", "ok", "6a82", 6, 6},
		{"changed", "error", "9000", 5, 0},
		{"restore_refused", "error", "6a82", 5, 0},
		{"older_corrupt", "error", "6a82", 6, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial))
			readers, err := b.Readers()
			if err != nil || len(readers) != 1 {
				t.Fatalf("readers = %v, %v", readers, err)
			}
			raw, err := b.Connect(readers[0], smartcard.Exclusive)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close(smartcard.LeaveCard)
			var chain, value []byte
			var started, lostPrior bool
			sixByteWrites := 0
			w := &deviceWire{reply: func(cmd []byte) ([]byte, error) {
				p, _ := decodeDeviceCommand(cmd)
				switch {
				case p.ins == pivtest.InsPutData && (chain != nil || bytes.HasPrefix(p.data, storageSelector(target))):
					started = true
					chain = append(chain, p.data...)
					if p.cla == 0x10 {
						return []byte{0x90, 0}, nil
					}
					fields, err := pivtest.ParseTLVs(chain[5:])
					chain = nil
					if err != nil || len(fields) != 1 || fields[0].Tag != 0x53 || len(fields[0].Value) == 0 {
						t.Fatalf("unexpected PUT on newest tag: %v", fields)
					}
					next := fields[0].Value
					if len(next) > 6 {
						if value != nil {
							switch tc.name {
							case "retained":
							case "changed":
								value[0] ^= 1
							default:
								value = nil
								lostPrior = true
							}
						}
						return []byte{0x6a, 0x84}, nil
					}
					if lostPrior && tc.name == "restore_refused" {
						return []byte{0x6a, 0x84}, nil
					}
					value = bytes.Clone(next)
					if len(value) == 6 {
						sixByteWrites++
					}
					return []byte{0x90, 0}, nil
				case p.ins == pivtest.InsGetData && bytes.Equal(p.data, storageSelector(target)):
					if value == nil {
						return []byte{0x6a, 0x82}, nil
					}
					return append(pivtest.EncodeTLV(0x53, value), 0x90, 0), nil
				case started && p.ins == pivtest.InsPutData:
					t.Fatal("PUT outside newest tag after refusal")
				}
				r, err := raw.Transmit(cmd)
				if started && tc.name == "older_corrupt" && p.ins == pivtest.InsGetData && bytes.Equal(p.data, storageSelector(storageFirstRetired)) && len(r) > 6 {
					r[4] ^= 1 // flip payload, keeping framing, length and SW intact
				}
				return r, err
			}}
			probe := Probe{Run: func(s *Session) {
				key := []byte(lifeMgmt[:24])
				if err := pivtest.New(s.Conn).SetMgmtKey(pivtest.DefaultMgmtKey, key); err != nil {
					t.Fatal(err)
				}
				storageCapacityWithKey(s, key)
			}}
			p, err := exercise(t.Context(), GuardBackend(w, "test", serial), "test", probe, Options{})
			if err != nil || p.Status != tc.wantStatus {
				t.Fatalf("status=%s (%s), err=%v", p.Status, p.Detail, err)
			}
			if p.Facts["last_object_post_refusal_sw"] != tc.wantSW || p.Facts["last_object_prior_bytes"] != tc.wantPrior {
				t.Fatalf("post-refusal facts: %v", p.Facts)
			}
			if tc.wantTail == 6 {
				wantWrites := 2 // original and restore after the final refusal
				if tc.name == "retained" {
					wantWrites = 1
				}
				if sixByteWrites != wantWrites || !bytes.Equal(value, storageValue(target, 6)) {
					t.Fatalf("six-byte writes=%d, final value=%x", sixByteWrites, value)
				}
			}
			if tc.name == "older_corrupt" {
				if p.Facts["payload_lower_bound_bytes"] != nil || p.Facts["simultaneously_verified_objects"] != nil {
					t.Fatalf("published a bound after failed final verification: %v", p.Facts)
				}
				return
			}
			wantObjects := 2
			if tc.wantTail > 0 {
				wantObjects++
			}
			if p.Facts["payload_lower_bound_bytes"] != 6000+tc.wantTail || p.Facts["simultaneously_verified_objects"] != wantObjects {
				t.Fatalf("coexisting payload facts: %v", p.Facts)
			}
		})
	}
}
