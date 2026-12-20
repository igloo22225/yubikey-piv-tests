package collect

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	storageScratch      = 0x5fa1ff // Public scratch object used in the conformance suite.
	storageLimit        = 4096     // Value bytes, excluding selector and 53 wrapper.
	storageFirstRetired = 0x5fc10d
	storageLastRetired  = 0x5fc120
)

func storageProbes() []Probe {
	return []Probe{
		{ID: "G.object_lifecycle", Group: "G", Mutates: true, Run: storageLifecycle},
		{ID: "G.single_object_boundary", Group: "G", Mutates: true, Slow: true, Run: storageBoundary},
		{ID: "G.capacity", Group: "G", Mutates: true, Slow: true, Run: storageCapacity},
		{ID: "H.transaction", Group: "H", Mutates: true, Run: storageTransaction},
		{ID: "H.share_modes", Group: "H", Run: storageShareModes},
	}
}

// Record numeric codes even for operations which don't pass through Exchange
// (e.g. SCardConnect). Not all backends implement PCSCErr.
func storageRecordError(s *Session, step string, err error) {
	var pcsc smartcard.PCSCErr
	if errors.As(err, &pcsc) {
		s.Fact(step+"_pcsc_code", pcsc.PCSCCode())
		if name, ok := pcscNames[pcsc.PCSCCode()]; ok {
			s.Fact(step+"_pcsc_name", name)
		}
	}
	var sw pivtest.SWError
	if errors.As(err, &sw) {
		s.Fact(step+"_sw", fmt.Sprintf("%04x", uint16(sw)))
	}
}

func storageFailed(s *Session, step string, err error) bool {
	if err == nil {
		return false
	}
	storageRecordError(s, step, err)
	s.Fail(step + ": " + err.Error())
	return true
}

func storageRequireSW(s *Session, step string, sw uint16, err error, want uint16) bool {
	if storageFailed(s, step, err) {
		return false
	}
	if sw != want {
		s.Fail(fmt.Sprintf("%s: got %04x, expected %04x", step, sw, want))
		return false
	}
	return true
}

// Use the normal management authentication, with a hard limit on
// exchanges (including any GET RESPONSE from the card). Route these commands
// through Exchange too, so a failed authentication is attributable to a step.
type storageAuthConn struct {
	smartcard.Conn
	s     *Session
	calls int
}

func (c *storageAuthConn) Transmit(cmd []byte) ([]byte, error) {
	if c.calls >= 12 {
		return nil, errors.New("management authentication exceeded exchange limit")
	}
	c.calls++
	data, sw, err := c.s.Exchange(fmt.Sprintf("management_auth_%d", c.calls), cmd)
	if err != nil {
		return nil, err
	}
	return append(bytes.Clone(data), byte(sw>>8), byte(sw)), nil
}

func storageAuthenticate(s *Session) bool {
	return storageAuthenticateWithKey(s, pivtest.DefaultMgmtKey)
}

func storageAuthenticateWithKey(s *Session, key []byte) bool {
	c := pivtest.New(&storageAuthConn{Conn: s.Conn, s: s})
	return !storageFailed(s, "management_auth", c.AuthMgmt(key))
}

func storageSelector(id uint32) []byte {
	return []byte{0x5c, 3, byte(id >> 16), byte(id >> 8), byte(id)}
}

func storagePut(s *Session, step string, id uint32, value []byte) (uint16, error) {
	// Only scratch and the 20 retired-key certificate objects. Never write
	// keys, factory certificates, or a tag derived from a card response.
	if id != storageScratch && (id < storageFirstRetired || id > storageLastRetired) {
		return 0, fmt.Errorf("object %06x is not a storage probe target", id)
	}
	if len(value) > storageLimit {
		return 0, fmt.Errorf("value exceeds the %d-byte probe limit", storageLimit)
	}
	body := append(storageSelector(id), pivtest.EncodeTLV(0x53, value)...)
	for part := 1; ; part++ {
		n := min(len(body), 255)
		cmd := []byte{0, pivtest.InsPutData, 0x3f, 0xff, byte(n)}
		if n < len(body) {
			cmd[0] = 0x10
		}
		_, sw, err := s.Exchange(fmt.Sprintf("%s_part_%d", step, part), append(cmd, body[:n]...))
		if err != nil || n == len(body) {
			return sw, err
		}
		if sw != pivtest.SWOK {
			// The guard may have retired this handle: an incomplete chain
			// is not a safe starting point for another put or readback.
			return sw, fmt.Errorf("PUT DATA stopped before final fragment: %w", pivtest.SWError(sw))
		}
		body = body[n:]
	}
}

func storageGet(s *Session, step string, id uint32) ([]byte, uint16, error) {
	cmd := append([]byte{0, pivtest.InsGetData, 0x3f, 0xff, 5}, storageSelector(id)...)
	var body []byte
	for part := 1; part <= 32; part++ {
		data, sw, err := s.Exchange(fmt.Sprintf("%s_part_%d", step, part), cmd)
		if err != nil || (sw != pivtest.SWOK && sw>>8 != 0x61) {
			return nil, sw, err
		}
		if len(body)+len(data) > storageLimit+4 { // 53 82 hi lo, followed by the value
			return nil, sw, errors.New("GET DATA exceeded storage probe response limit")
		}
		body = append(body, data...)
		if sw == pivtest.SWOK {
			tlvs, err := pivtest.ParseTLVs(body)
			if err != nil || len(tlvs) != 1 || tlvs[0].Tag != 0x53 {
				return nil, sw, errors.New("GET DATA did not return a single 53 TLV")
			}
			return tlvs[0].Value, sw, nil
		}
		cmd = []byte{0, pivtest.InsGetResponse, 0, 0, byte(sw)}
	}
	return nil, 0, errors.New("GET DATA exceeded continuation limit")
}

func storageRequireEmpty(s *Session, id uint32) bool {
	step := fmt.Sprintf("initial_read_%06x", id)
	_, sw, err := storageGet(s, step, id)
	if err == nil && sw == pivtest.SWOK {
		s.Skip(fmt.Sprintf("storage fixture %06x is already present", id))
		return false
	}
	return storageRequireSW(s, step, sw, err, pivtest.SWFileNotFound)
}

// Make each size and object distinguishable, including across chunk boundaries.
func storageValue(id uint32, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		// A continuation can never start with an object selector (5c).
		b[i] = 0x80 | byte((i+i/256+n+int(id&0xff))%127)
	}
	return b
}

func storageReadback(s *Session, step string, id uint32, want []byte) bool {
	got, sw, err := storageGet(s, step, id)
	if !storageRequireSW(s, step, sw, err, pivtest.SWOK) {
		return false
	}
	if !bytes.Equal(got, want) {
		s.Fail(fmt.Sprintf("%s: value mismatch (got %d bytes, expected %d)", step, len(got), len(want)))
		return false
	}
	return true
}

func storageRoundTrip(s *Session, step string, id uint32, n int) bool {
	b := storageValue(id, n)
	sw, err := storagePut(s, step+"_put", id, b)
	return storageRequireSW(s, step+"_put", sw, err, pivtest.SWOK) && storageReadback(s, step+"_get", id, b)
}

func storageLifecycle(s *Session) {
	if !storageRequireEmpty(s, storageScratch) || !storageAuthenticate(s) {
		return
	}
	// Exercise growing and shrinking the newest (only) fixture across BER
	// length boundaries. Never modify an older object with a newer one present.
	sizes := []int{127, 128, 256, 255}
	for _, n := range sizes {
		if !storageRoundTrip(s, fmt.Sprintf("size_%d", n), storageScratch, n) {
			return
		}
	}
	s.Fact("verified_value_sizes", sizes)
	sw, err := storagePut(s, "delete", storageScratch, nil)
	if !storageRequireSW(s, "delete", sw, err, pivtest.SWOK) {
		return
	}
	_, sw, err = storageGet(s, "after_delete", storageScratch)
	if !storageRequireSW(s, "after_delete", sw, err, pivtest.SWFileNotFound) {
		return
	}
	sw, err = storagePut(s, "delete_absent", storageScratch, nil)
	if storageFailed(s, "delete_absent", err) {
		return
	}
	s.Fact("delete_absent_sw", fmt.Sprintf("%04x", sw))
	if storageRoundTrip(s, "recreate", storageScratch, 1) {
		s.Fact("recreated_after_delete", true)
	}
}

func storageBoundary(s *Session) {
	s.Fact("test_ceiling_bytes", storageLimit)
	if !storageRequireEmpty(s, storageScratch) || !storageAuthenticate(s) {
		return
	}
	storageFitScratch(s, storageLimit)
}

// At successful return the newest object, scratch, contains exactly the
// returned number of verified payload bytes. Capacity uses it as its control.
func storageFitScratch(s *Session, ceiling int) (int, bool) {
	if !storageRoundTrip(s, "control", storageScratch, 1) {
		return 0, false
	}
	// Only vary the newest object's value length, using identical short APDU
	// framing throughout. An unrelated refusal must not become a size limit.
	low, high := 1, ceiling+1
	s.Fact("largest_verified_bytes", low)
	for high-low > 1 {
		n := low + (high-low)/2
		if high == ceiling+1 {
			// Grow one short APDU at a time until the first rejection.
			// Each intermediate prefix then fits in a previously accepted
			// command. A refusal should be on the *last* APDU, allowing
			// the guard to keep using this handle for the binary search.
			// At 247 bytes, 5c 03 ... + 53 81 len + value fills 255.
			// Past 255, the 53 length occupies one additional byte.
			switch low {
			case 1:
				n = 247
			case 247:
				n = 501 // 2*255 - 9 bytes of selector and 53 framing
			default:
				n = low + 255
			}
			n = min(n, ceiling)
		}
		step := fmt.Sprintf("size_%d", n)
		b := storageValue(storageScratch, n)
		sw, err := storagePut(s, step+"_put", storageScratch, b)
		if storageFailed(s, step+"_put", err) {
			return 0, false
		}
		switch sw {
		case pivtest.SWOK:
			if !storageReadback(s, step+"_get", storageScratch, b) {
				return 0, false
			}
			low = n
			s.Fact("largest_verified_bytes", low)
		case 0x6700, 0x6a84, pivtest.SWIncorrectData: // length, no space, or incorrect data
			high = n
			s.Fact("smallest_rejected_bytes", high)
			s.Fact("smallest_rejected_sw", fmt.Sprintf("%04x", sw))
			if !storageReadback(s, step+"_prior_value", storageScratch, storageValue(storageScratch, low)) {
				return 0, false
			}
		default:
			s.Fail(fmt.Sprintf("%s: PUT DATA returned %04x; size boundary inconclusive", step, sw))
			return 0, false
		}
	}
	return low, true
}

func storageCapacity(s *Session) {
	storageCapacityWithKey(s, pivtest.DefaultMgmtKey)
}

func storageCapacityWithKey(s *Session, key []byte) {
	const ceiling = 3000
	const maxObjects = 1 + storageLastRetired - storageFirstRetired + 1
	s.Fact("test_ceiling_bytes", maxObjects*ceiling)
	if !storageRequireEmpty(s, storageScratch) || !storageAuthenticateWithKey(s, key) {
		return
	}
	perObject, ok := storageFitScratch(s, ceiling)
	if !ok {
		return
	}
	s.Fact("per_object_control_bytes", perObject)
	// Append only, except when refining the very last allocation. Retain
	// expected lengths so the final readback proves *coexisting* payload.
	type fixture struct {
		id uint32
		n  int
	}
	objects := []fixture{{storageScratch, perObject}}
	for id := uint32(storageFirstRetired); id <= storageLastRetired; id++ {
		if !storageRequireEmpty(s, id) {
			break
		}
		step := fmt.Sprintf("put_%06x", id)
		sw, err := storagePut(s, step, id, storageValue(id, perObject))
		if storageFailed(s, step, err) {
			return
		}
		if sw == pivtest.SWOK {
			objects = append(objects, fixture{id, perObject})
			continue
		}
		s.Fact("first_full_refusal_object", fmt.Sprintf("%06x", id))
		s.Fact("first_full_refusal_sw", fmt.Sprintf("%04x", sw))
		if sw != 0x6a84 {
			s.Fail(fmt.Sprintf("%s returned %04x; shared capacity inconclusive", step, sw))
			break
		}
		// 6a84 is a size/space refusal *on this tag*. Test the available
		// payload for this exact layout; never infer total NVM size from it.
		s.Fact("full_retired_writes_before_refusal", len(objects)-1)
		partial := storageFitLast(s, id, perObject)
		if partial > 0 {
			objects = append(objects, fixture{id, partial})
		}
		break
	}
	payload := 0
	for _, object := range objects {
		if !storageReadback(s, fmt.Sprintf("final_get_%06x", object.id), object.id, storageValue(object.id, object.n)) {
			return
		}
		payload += object.n
	}
	s.Fact("simultaneously_verified_objects", len(objects))
	s.Fact("payload_lower_bound_bytes", payload)
}

// The full-size write just returned 6a84 on a previously absent, newest tag.
// Keep earlier allocations untouched, never issue an empty PUT (delete), and
// regard only another 6a84 as a usable rejection bound for this layout.
func storageFitLast(s *Session, id uint32, high int) int {
	step := fmt.Sprintf("after_first_refusal_%06x", id)
	if !storageCheckLastRefusal(s, step, id, 0) {
		return 0
	}
	low := 0
	for high-low > 1 {
		n := low + (high-low)/2
		step := fmt.Sprintf("last_%06x_%d", id, n)
		value := storageValue(id, n)
		sw, err := storagePut(s, step, id, value)
		if storageFailed(s, step, err) {
			return 0
		}
		switch sw {
		case pivtest.SWOK:
			if !storageReadback(s, step+"_get", id, value) {
				return 0
			}
			low = n
		case 0x6a84:
			high = n
			if !storageCheckLastRefusal(s, step+"_get", id, low) {
				return 0
			}
		default:
			s.Fail(fmt.Sprintf("%s returned %04x; remaining capacity inconclusive", step, sw))
			return 0
		}
	}
	s.Fact("last_object_fit_bytes", low)
	s.Fact("last_object_rejected_bytes", high)
	return low
}

// A refused replacement can remove its predecessor. Observe the newest tag
// before any further PUT; restore only a known, now-absent value. On any
// other change, stop writing and let capacity verify the older fixtures.
func storageCheckLastRefusal(s *Session, step string, id uint32, prior int) bool {
	got, sw, err := storageGet(s, step, id)
	if storageFailed(s, step, err) {
		return false
	}
	s.Fact("last_object_post_refusal_sw", fmt.Sprintf("%04x", sw))
	s.Fact("last_object_prior_bytes", prior)
	if prior == 0 {
		return storageRequireSW(s, step, sw, nil, pivtest.SWFileNotFound)
	}
	if sw == pivtest.SWFileNotFound {
		return storageRoundTrip(s, fmt.Sprintf("restore_%06x_%d", id, prior), id, prior)
	}
	if !storageRequireSW(s, step, sw, nil, pivtest.SWOK) {
		return false
	}
	if !bytes.Equal(got, storageValue(id, prior)) {
		s.Fail(step + ": prior value changed after refused PUT")
		return false
	}
	return true
}
