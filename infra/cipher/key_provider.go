package cipher

import (
	"context"
	"crypto/rand"
	"encoding/binary"

	"pqc-vpn/domain"
)

// StaticKeyProvider implements domain.KeyProvider by returning a preconfigured
// set of session keys for tests and static deployments.
type StaticKeyProvider struct {
	Keys domain.SessionKeys
}

// GetSessionKeys returns the configured session keys unless ctx is already
// canceled or expired.
func (p *StaticKeyProvider) GetSessionKeys(ctx context.Context) (domain.SessionKeys, error) {
	if err := ctx.Err(); err != nil {
		return domain.SessionKeys{}, err
	}
	return p.Keys, nil
}

// GenerateTestKeyPair generates random matching client and server SessionKeys
// sharing the same SessionID with swapped send and receive keys.
func GenerateTestKeyPair() (clientKeys domain.SessionKeys, serverKeys domain.SessionKeys, err error) {
	var sessionIDBytes [4]byte
	if _, err := rand.Read(sessionIDBytes[:]); err != nil {
		return clientKeys, serverKeys, err
	}

	var clientSendKey [32]byte
	var clientRecvKey [32]byte
	if _, err := rand.Read(clientSendKey[:]); err != nil {
		return clientKeys, serverKeys, err
	}
	if _, err := rand.Read(clientRecvKey[:]); err != nil {
		return clientKeys, serverKeys, err
	}

	sessionID := binary.BigEndian.Uint32(sessionIDBytes[:])
	clientKeys = domain.SessionKeys{
		SessionID: sessionID,
		SendKey:   clientSendKey,
		RecvKey:   clientRecvKey,
	}
	serverKeys = domain.SessionKeys{
		SessionID: sessionID,
		SendKey:   clientRecvKey,
		RecvKey:   clientSendKey,
	}

	return clientKeys, serverKeys, nil
}
