package tests

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"pqc-vpn/domain"
	"pqc-vpn/infra/cipher"
)

func newTestCipherPair(t *testing.T) (domain.PacketCipher, domain.PacketCipher) {
	t.Helper()

	clientKeys, serverKeys, err := cipher.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair() error = %v", err)
	}

	var clientProvider domain.KeyProvider = &cipher.StaticKeyProvider{Keys: clientKeys}
	var serverProvider domain.KeyProvider = &cipher.StaticKeyProvider{Keys: serverKeys}

	clientConfigured, err := clientProvider.GetSessionKeys(context.Background())
	if err != nil {
		t.Fatalf("client GetSessionKeys() error = %v", err)
	}
	serverConfigured, err := serverProvider.GetSessionKeys(context.Background())
	if err != nil {
		t.Fatalf("server GetSessionKeys() error = %v", err)
	}

	client, err := cipher.NewAESGCMCipher(clientConfigured)
	if err != nil {
		t.Fatalf("NewAESGCMCipher(client) error = %v", err)
	}
	server, err := cipher.NewAESGCMCipher(serverConfigured)
	if err != nil {
		t.Fatalf("NewAESGCMCipher(server) error = %v", err)
	}

	return client, server
}

func flipBit(packet []byte, index int) []byte {
	mutated := append([]byte(nil), packet...)
	mutated[index] ^= 0x01
	return mutated
}

func TestBidirectionalRoundTrip(t *testing.T) {
	client, server := newTestCipherPair(t)

	mtuPayload := make([]byte, 1420)
	for i := range mtuPayload {
		mtuPayload[i] = byte(i % 251)
	}

	payloads := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "mtu_1420", data: mtuPayload},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			packet, err := client.Seal(tc.data)
			if err != nil {
				t.Fatalf("client Seal() error = %v", err)
			}
			if got, want := len(packet), len(tc.data)+cipher.Overhead; got != want {
				t.Fatalf("client packet length = %d, want %d", got, want)
			}
			plain, err := server.Open(packet)
			if err != nil {
				t.Fatalf("server Open() error = %v", err)
			}
			if !bytes.Equal(plain, tc.data) {
				t.Fatalf("client to server payload mismatch")
			}

			packet, err = server.Seal(tc.data)
			if err != nil {
				t.Fatalf("server Seal() error = %v", err)
			}
			if got, want := len(packet), len(tc.data)+cipher.Overhead; got != want {
				t.Fatalf("server packet length = %d, want %d", got, want)
			}
			plain, err = client.Open(packet)
			if err != nil {
				t.Fatalf("client Open() error = %v", err)
			}
			if !bytes.Equal(plain, tc.data) {
				t.Fatalf("server to client payload mismatch")
			}
		})
	}
}

func TestMalformedPackets(t *testing.T) {
	client, server := newTestCipherPair(t)

	truncated := make([]byte, cipher.Overhead-1)
	if _, err := server.Open(truncated); !errors.Is(err, domain.ErrInvalidPacket) {
		t.Fatalf("truncated Open() error = %v, want %v", err, domain.ErrInvalidPacket)
	}

	packet, err := client.Seal([]byte("packet"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}

	wrongType := flipBit(packet, 0)
	if _, err := server.Open(wrongType); !errors.Is(err, domain.ErrInvalidPacket) {
		t.Fatalf("wrong type Open() error = %v, want %v", err, domain.ErrInvalidPacket)
	}

	wrongSession := flipBit(packet, 1)
	if _, err := server.Open(wrongSession); !errors.Is(err, domain.ErrSessionMismatch) {
		t.Fatalf("wrong session Open() error = %v, want %v", err, domain.ErrSessionMismatch)
	}
}

func TestTamperingDoesNotAdvanceReplay(t *testing.T) {
	tamperCases := []struct {
		name    string
		index   func(packetLen int) int
		wantErr error
	}{
		{
			name:    "type",
			index:   func(int) int { return 0 },
			wantErr: domain.ErrInvalidPacket,
		},
		{
			name:    "session_id",
			index:   func(int) int { return 1 },
			wantErr: domain.ErrSessionMismatch,
		},
		{
			name:    "counter",
			index:   func(int) int { return 5 },
			wantErr: domain.ErrAuthFailed,
		},
		{
			name:    "ciphertext",
			index:   func(int) int { return cipher.HeaderSize },
			wantErr: domain.ErrAuthFailed,
		},
		{
			name:    "tag",
			index:   func(n int) int { return n - 1 },
			wantErr: domain.ErrAuthFailed,
		},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newTestCipherPair(t)

			originalPayload := []byte("legitimate")
			packet, err := client.Seal(originalPayload)
			if err != nil {
				t.Fatalf("Seal() error = %v", err)
			}

			tampered := flipBit(packet, tc.index(len(packet)))
			if _, err := server.Open(tampered); !errors.Is(err, tc.wantErr) {
				t.Fatalf("tampered Open() error = %v, want %v", err, tc.wantErr)
			}

			// Original packet must still be accepted if replay state was not mutated.
			got, err := server.Open(packet)
			if err != nil {
				t.Fatalf("legitimate packet after tampering error = %v", err)
			}
			if !bytes.Equal(got, originalPayload) {
				t.Fatalf("legitimate packet payload = %q, want %q", got, originalPayload)
			}

			nextPayload := []byte("next")
			nextPacket, err := client.Seal(nextPayload)
			if err != nil {
				t.Fatalf("next Seal() error = %v", err)
			}
			gotNext, err := server.Open(nextPacket)
			if err != nil {
				t.Fatalf("next legitimate packet error = %v", err)
			}
			if !bytes.Equal(gotNext, nextPayload) {
				t.Fatalf("next packet payload = %q, want %q", gotNext, nextPayload)
			}
		})
	}
}

func TestReplayProtection(t *testing.T) {
	t.Run("exact_duplicate_including_counter_zero", func(t *testing.T) {
		client, server := newTestCipherPair(t)

		packet0, err := client.Seal([]byte("counter zero"))
		if err != nil {
			t.Fatalf("Seal(0) error = %v", err)
		}
		if _, err := server.Open(packet0); err != nil {
			t.Fatalf("Open(0) error = %v", err)
		}
		if _, err := server.Open(packet0); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("duplicate Open(0) error = %v, want %v", err, domain.ErrReplayAttack)
		}
	})

	t.Run("out_of_order_within_window_and_duplicate", func(t *testing.T) {
		client, server := newTestCipherPair(t)

		packets := make([][]byte, cipher.ReplayWindowSize)
		for i := range packets {
			pkt, err := client.Seal([]byte(fmt.Sprintf("pkt-%d", i)))
			if err != nil {
				t.Fatalf("Seal(%d) error = %v", i, err)
			}
			packets[i] = pkt
		}

		// Deliver the newest packet first, then the oldest still inside the 64-packet window,
		// followed by the remaining packets in reverse order.
		deliveryOrder := make([]int, 0, len(packets))
		deliveryOrder = append(deliveryOrder, len(packets)-1, 0)
		for i := len(packets) - 2; i >= 1; i-- {
			deliveryOrder = append(deliveryOrder, i)
		}

		for _, idx := range deliveryOrder {
			got, err := server.Open(packets[idx])
			if err != nil {
				t.Fatalf("out-of-order Open(%d) error = %v", idx, err)
			}
			want := fmt.Sprintf("pkt-%d", idx)
			if string(got) != want {
				t.Fatalf("Open(%d) payload = %q, want %q", idx, got, want)
			}
		}

		if _, err := server.Open(packets[0]); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("duplicate out-of-order Open(0) error = %v, want %v", err, domain.ErrReplayAttack)
		}
		if _, err := server.Open(packets[32]); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("duplicate out-of-order Open(32) error = %v, want %v", err, domain.ErrReplayAttack)
		}
	})

	t.Run("packet_older_than_64_behind_latest", func(t *testing.T) {
		client, server := newTestCipherPair(t)

		const total = cipher.ReplayWindowSize + 1
		packets := make([][]byte, total)
		for i := range packets {
			pkt, err := client.Seal([]byte(fmt.Sprintf("pkt-%d", i)))
			if err != nil {
				t.Fatalf("Seal(%d) error = %v", i, err)
			}
			packets[i] = pkt
		}

		// Receive counter 64 first, placing counter 0 outside the 64-packet window.
		if _, err := server.Open(packets[cipher.ReplayWindowSize]); err != nil {
			t.Fatalf("Open(%d) error = %v", cipher.ReplayWindowSize, err)
		}

		if _, err := server.Open(packets[0]); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("stale Open(0) error = %v, want %v", err, domain.ErrReplayAttack)
		}

		// Counter 1 is exactly 63 behind counter 64 and must still be accepted.
		if _, err := server.Open(packets[1]); err != nil {
			t.Fatalf("boundary Open(1) error = %v", err)
		}
	})

	t.Run("forward_jump_at_least_64_packets", func(t *testing.T) {
		client, server := newTestCipherPair(t)

		const total = cipher.ReplayWindowSize + 6
		packets := make([][]byte, total)
		for i := range packets {
			pkt, err := client.Seal([]byte(fmt.Sprintf("pkt-%d", i)))
			if err != nil {
				t.Fatalf("Seal(%d) error = %v", i, err)
			}
			packets[i] = pkt
		}

		// Initialize the window at counter 0, then jump forward by 65 packets.
		if _, err := server.Open(packets[0]); err != nil {
			t.Fatalf("Open(0) error = %v", err)
		}

		jumpIdx := cipher.ReplayWindowSize + 1
		if _, err := server.Open(packets[jumpIdx]); err != nil {
			t.Fatalf("Open(%d) after forward jump error = %v", jumpIdx, err)
		}
		if _, err := server.Open(packets[jumpIdx]); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("duplicate Open(%d) error = %v, want %v", jumpIdx, err, domain.ErrReplayAttack)
		}

		// Counter 1 is now 64 behind counter 65 (outside the window), while counter 2 is inside.
		if _, err := server.Open(packets[1]); !errors.Is(err, domain.ErrReplayAttack) {
			t.Fatalf("stale Open(1) after jump error = %v, want %v", err, domain.ErrReplayAttack)
		}
		if _, err := server.Open(packets[2]); err != nil {
			t.Fatalf("in-window Open(2) after jump error = %v", err)
		}
	})
}

func TestConcurrentSealAndOpen(t *testing.T) {
	client, server := newTestCipherPair(t)

	// Keep the batch size within ReplayWindowSize so any concurrent delivery order is valid.
	const count = cipher.ReplayWindowSize

	clientPackets := make([][]byte, count)
	serverPackets := make([][]byte, count)

	var sealWG sync.WaitGroup
	sealErrs := make(chan error, count*2)

	for i := 0; i < count; i++ {
		sealWG.Add(2)
		go func(idx int) {
			defer sealWG.Done()
			pkt, err := client.Seal([]byte(fmt.Sprintf("c2s-%d", idx)))
			if err == nil {
				clientPackets[idx] = pkt
			}
			sealErrs <- err
		}(i)
		go func(idx int) {
			defer sealWG.Done()
			pkt, err := server.Seal([]byte(fmt.Sprintf("s2c-%d", idx)))
			if err == nil {
				serverPackets[idx] = pkt
			}
			sealErrs <- err
		}(i)
	}

	sealWG.Wait()
	close(sealErrs)
	for err := range sealErrs {
		if err != nil {
			t.Fatalf("concurrent Seal() error = %v", err)
		}
	}

	var openWG sync.WaitGroup
	openErrs := make(chan error, count*2)

	for i := 0; i < count; i++ {
		openWG.Add(2)
		go func(idx int) {
			defer openWG.Done()
			plain, err := server.Open(clientPackets[idx])
			if err != nil {
				openErrs <- fmt.Errorf("server Open(%d): %w", idx, err)
				return
			}
			want := fmt.Sprintf("c2s-%d", idx)
			if string(plain) != want {
				openErrs <- fmt.Errorf("server Open(%d) = %q, want %q", idx, plain, want)
				return
			}
			openErrs <- nil
		}(i)
		go func(idx int) {
			defer openWG.Done()
			plain, err := client.Open(serverPackets[idx])
			if err != nil {
				openErrs <- fmt.Errorf("client Open(%d): %w", idx, err)
				return
			}
			want := fmt.Sprintf("s2c-%d", idx)
			if string(plain) != want {
				openErrs <- fmt.Errorf("client Open(%d) = %q, want %q", idx, plain, want)
				return
			}
			openErrs <- nil
		}(i)
	}

	openWG.Wait()
	close(openErrs)
	for err := range openErrs {
		if err != nil {
			t.Fatalf("concurrent Open() error = %v", err)
		}
	}
}
