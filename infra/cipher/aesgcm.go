package cipher

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math"
	"sync"
	"sync/atomic"

	"pqc-vpn/domain"
)

const (
	// PacketTypeData identifies an encrypted VPN data packet on the wire.
	PacketTypeData byte = 0x01
	// HeaderSize is the fixed 13-byte packet header: Type (1) | SessionID (4) | Counter (8).
	HeaderSize = 13
	// NonceSize is the standard 96-bit (12-byte) AES-GCM nonce length.
	NonceSize = 12
	// TagSize is the 128-bit (16-byte) AES-GCM authentication tag length.
	TagSize = 16
	// Overhead is the total per-packet framing and authentication overhead (HeaderSize + TagSize).
	Overhead = HeaderSize + TagSize
)

var _ domain.PacketCipher = (*AESGCMCipher)(nil)

// AESGCMCipher implements domain.PacketCipher using AES-256-GCM with a
// 64-packet sliding-window anti-replay filter.
//
// Wire format (all multi-byte integers in big-endian / network byte order):
//
//	[0]       PacketType (1 byte, 0x01)
//	[1..4]    SessionID  (4 bytes)
//	[5..12]   Counter    (8 bytes, monotonic per-direction packet counter)
//	[13..N-17] Ciphertext (same length as plaintext)
//	[N-16..N-1] GCM Auth Tag (16 bytes)
//
// The 12-byte GCM nonce is derived as 4 zero bytes followed by the 8-byte
// big-endian counter, guaranteeing uniqueness per send key as long as the
// counter never wraps. The entire 13-byte header is passed as GCM AAD so
// receivers can parse type, session ID, and counter before decryption while
// still authenticating them against tampering.
type AESGCMCipher struct {
	sessionID   uint32
	sendAEAD    cipher.AEAD
	recvAEAD    cipher.AEAD
	sendCounter atomic.Uint64
	replayMu    sync.Mutex
	replay      ReplayWindow
}

// NewAESGCMCipher initializes separate send and receive AES-256-GCM AEAD
// instances bound to the provided session keys and session ID.
func NewAESGCMCipher(keys domain.SessionKeys) (*AESGCMCipher, error) {
	sendBlock, err := aes.NewCipher(keys.SendKey[:])
	if err != nil {
		return nil, err
	}
	sendAEAD, err := cipher.NewGCM(sendBlock)
	if err != nil {
		return nil, err
	}

	recvBlock, err := aes.NewCipher(keys.RecvKey[:])
	if err != nil {
		return nil, err
	}
	recvAEAD, err := cipher.NewGCM(recvBlock)
	if err != nil {
		return nil, err
	}

	return &AESGCMCipher{
		sessionID: keys.SessionID,
		sendAEAD:  sendAEAD,
		recvAEAD:  recvAEAD,
	}, nil
}

// Seal encrypts and authenticates plaintext, returning a framed wire packet.
// It is safe for concurrent use by multiple goroutines.
func (c *AESGCMCipher) Seal(plaintext []byte) ([]byte, error) {
	// Allocate a unique counter with a CAS loop instead of Add(1) so the counter
	// stops at math.MaxUint64 and returns ErrCounterExhausted before wrapping to 0,
	// preventing catastrophic AES-GCM nonce reuse under the same session key.
	var counter uint64
	for {
		current := c.sendCounter.Load()
		if current == math.MaxUint64 {
			return nil, domain.ErrCounterExhausted
		}
		if c.sendCounter.CompareAndSwap(current, current+1) {
			counter = current
			break
		}
	}

	header := make([]byte, HeaderSize)
	header[0] = PacketTypeData
	binary.BigEndian.PutUint32(header[1:5], c.sessionID)
	binary.BigEndian.PutUint64(header[5:13], counter)

	// Derive the 12-byte GCM nonce as [0, 0, 0, 0 || bigEndian(counter)].
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:12], counter)

	// Pass the 13-byte cleartext header as AAD so any modification to type,
	// session ID, or counter invalidates the GCM tag.
	out := make([]byte, HeaderSize, HeaderSize+len(plaintext)+TagSize)
	copy(out, header)
	out = c.sendAEAD.Seal(out, nonce, plaintext, header)
	return out, nil
}

// Open validates framing and session ID, checks the anti-replay window,
// authenticates and decrypts the packet, and advances replay state only after
// AEAD verification succeeds. It is safe for concurrent use.
func (c *AESGCMCipher) Open(packet []byte) ([]byte, error) {
	if len(packet) < Overhead {
		return nil, domain.ErrInvalidPacket
	}
	if packet[0] != PacketTypeData {
		return nil, domain.ErrInvalidPacket
	}

	sessionID := binary.BigEndian.Uint32(packet[1:5])
	if sessionID != c.sessionID {
		return nil, domain.ErrSessionMismatch
	}

	counter := binary.BigEndian.Uint64(packet[5:13])
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:12], counter)

	// Pre-check replay state without mutating it to drop obvious replays cheaply
	// while ensuring unauthenticated packets cannot advance the window.
	c.replayMu.Lock()
	err := c.replay.Check(counter)
	c.replayMu.Unlock()
	if err != nil {
		return nil, err
	}

	// Authenticate the header (AAD) and ciphertext before mutating replay state
	// so forged packets with large counters cannot DoS legitimate traffic.
	plaintext, err := c.recvAEAD.Open(nil, nonce, packet[HeaderSize:], packet[:HeaderSize])
	if err != nil {
		return nil, domain.ErrAuthFailed
	}

	// Re-check and update atomically under the mutex to reject concurrent
	// duplicates that passed the pre-check simultaneously.
	c.replayMu.Lock()
	replayErr := c.replay.Check(counter)
	if replayErr == nil {
		c.replay.Update(counter)
	}
	c.replayMu.Unlock()
	if replayErr != nil {
		return nil, replayErr
	}

	return plaintext, nil
}
