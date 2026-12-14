package cipher

import "pqc-vpn/domain"

// ReplayWindowSize is the number of recent packet counters tracked in the
// 64-bit sliding window bitmap.
const ReplayWindowSize = 64

// ReplayWindow tracks authenticated packet counters with a 64-bit sliding
// window bitmap to detect duplicates and stale packets while tolerating
// out-of-order UDP delivery.
//
// Bit 0 of bitmap represents maxCounter, and bit i represents (maxCounter - i)
// for 0 <= i < ReplayWindowSize. Counters with (maxCounter - counter) >= 64
// fall behind the window and are rejected as replays.
//
// The initialized flag distinguishes an empty window from a window whose
// highest received counter is 0, so the very first packet (counter 0) is
// accepted once and rejected if replayed.
//
// Validation is split into read-only Check and mutating Update so callers can
// run Check before AEAD decryption and call Update only after authentication
// succeeds, preventing forged packets from shifting the window.
type ReplayWindow struct {
	initialized bool
	maxCounter  uint64
	bitmap      uint64
}

// Check reports whether counter is eligible for acceptance without mutating
// window state. It returns domain.ErrReplayAttack if counter is a duplicate or
// older than ReplayWindowSize positions behind maxCounter.
func (w *ReplayWindow) Check(counter uint64) error {
	if !w.initialized || counter > w.maxCounter {
		return nil
	}

	diff := w.maxCounter - counter
	if diff >= ReplayWindowSize || (w.bitmap&(uint64(1)<<diff)) != 0 {
		return domain.ErrReplayAttack
	}

	return nil
}

// Update records an authenticated counter in the sliding window. Callers must
// only invoke Update after AEAD authentication succeeds.
func (w *ReplayWindow) Update(counter uint64) {
	if !w.initialized {
		w.initialized = true
		w.maxCounter = counter
		w.bitmap = 1
		return
	}

	if counter > w.maxCounter {
		shift := counter - w.maxCounter
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxCounter = counter
		return
	}

	diff := w.maxCounter - counter
	if diff < ReplayWindowSize {
		w.bitmap |= uint64(1) << diff
	}
}
