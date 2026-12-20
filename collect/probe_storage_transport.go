package collect

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func storageVersion(s *Session, step string) ([]byte, bool) {
	b, sw, err := s.Exchange(step, []byte{0, pivtest.InsGetVersion, 0, 0, 0})
	if !storageRequireSW(s, step, sw, err, pivtest.SWOK) {
		return nil, false
	}
	if len(b) != 3 {
		s.Fail(fmt.Sprintf("%s: GET VERSION returned %d bytes", step, len(b)))
		return nil, false
	}
	return bytes.Clone(b), true
}

func storageTransaction(s *Session) {
	readers, err := s.Backend.Readers()
	if storageFailed(s, "list_readers", err) {
		return
	}
	if !slices.Contains(readers, s.Reader) {
		s.Fail("session reader missing from guarded reader list")
		return
	}
	// The runner supplies an exclusive connection outside a transaction. No
	// peer can hold a transaction; never Begin/Transmit on a waiting sibling.
	if storageFailed(s, "begin_transaction", s.Conn.Begin()) {
		return
	}
	s.Fact("begin_succeeded", true)
	inside, ok := storageVersion(s, "version_in_transaction")
	if ok {
		// This probe receives a factory baseline. Set a known volatile state
		// before End, then observe it without another SELECT or PIN attempt.
		cmd := append([]byte{0, pivtest.InsVerify, 0, pivtest.KeyPIN, 8}, pivtest.DefaultPIN...)
		_, sw, err := s.Exchange("verify_in_transaction", append(cmd, 0xff, 0xff))
		ok = storageRequireSW(s, "verify_in_transaction", sw, err, pivtest.SWOK)
	}
	if storageFailed(s, "end_transaction", s.Conn.End()) {
		return
	}
	s.Fact("end_succeeded", true)
	if !ok {
		return
	}
	_, sw, err := s.Exchange("pin_status_after_end", []byte{0, pivtest.InsVerify, 0, pivtest.KeyPIN, 0})
	if storageFailed(s, "pin_status_after_end", err) {
		return
	}
	s.Fact("pin_status_after_end_sw", fmt.Sprintf("%04x", sw))
	switch {
	case sw == pivtest.SWOK:
		s.Fact("pin_verified_after_end", true)
	case sw&0xfff0 == 0x63c0 || sw == pivtest.SWAuthMethodBlocked:
		s.Fact("pin_verified_after_end", false)
	}
	after, ok := storageVersion(s, "version_after_end")
	if !ok {
		return
	}
	preserved := bytes.Equal(inside, after)
	s.Fact("version_preserved", preserved)
	if !preserved {
		s.Fail("GET VERSION changed across End on the same connection")
	}
}

func storageShareModes(s *Session) {
	// No transaction is active during Connect. Close only the extra handle
	// if permitted; never reset the card or close the runner-owned connection.
	for _, tc := range []struct {
		step string
		mode smartcard.ShareMode
	}{{"exclusive_with_exclusive", smartcard.Exclusive}, {"shared_with_exclusive", smartcard.Shared}} {
		peer, err := s.Backend.Connect(s.Reader, tc.mode)
		if err != nil {
			storageRecordError(s, tc.step, err)
			var pcsc smartcard.PCSCErr
			switch {
			case errors.Is(err, ErrGuardRejected):
				s.Fact(tc.step+"_outcome", "guard_rejected")
				s.Fact(tc.step+"_note", "not measured: local guard")
			case errors.As(err, &pcsc):
				s.Fact(tc.step+"_outcome", "pcsc_error")
			default:
				s.Fact(tc.step+"_outcome", "refused_without_pcsc_code")
				s.Fail(tc.step + ": " + err.Error())
			}
			continue
		}
		s.Fact(tc.step+"_outcome", "connected")
		if storageFailed(s, tc.step+"_close", peer.Close(smartcard.LeaveCard)) {
			return
		}
		s.Fail(tc.step + ": second connection accepted while holding exclusive access")
	}
	if _, ok := storageVersion(s, "version_after_peer_attempts"); ok {
		s.Fact("primary_still_usable", true)
	}
}
