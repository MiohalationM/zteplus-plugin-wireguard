package applet

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

const wgKeyLen = 32

// generateKeyPair creates a clamped Curve25519 WireGuard private/public keypair in base64.
func generateKeyPair() (privB64, pubB64 string, err error) {
	var priv [wgKeyLen]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	// RFC 7748 clamping required by WireGuard.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// derivePublicKey computes the WireGuard base64 public key from a base64 private key.
func derivePublicKey(privB64 string) (string, error) {
	raw, err := decodeKeyBase64(privB64)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// generatePresharedKey creates a 32-byte random base64 WireGuard preshared key.
func generatePresharedKey() (string, error) {
	var psk [wgKeyLen]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

// generatePeerID returns a short random lowercase hex identifier.
func generatePeerID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func decodeKeyBase64(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if len(raw) != wgKeyLen {
		return nil, fmt.Errorf("expected %d bytes, got %d", wgKeyLen, len(raw))
	}
	return raw, nil
}

// base64KeyToHex validates a 32-byte base64 WireGuard key and encodes it as lowercase hex for UAPI.
func base64KeyToHex(b64 string) (string, error) {
	raw, err := decodeKeyBase64(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// hexKeyToBase64 converts a 64-character hex WireGuard key from UAPI to standard base64.
func hexKeyToBase64(hexKey string) (string, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return "", err
	}
	if len(raw) != wgKeyLen {
		return "", errors.New("hex key must decode to 32 bytes")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
