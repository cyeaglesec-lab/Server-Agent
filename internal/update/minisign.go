package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// PublicKey is a minisign public key: the key id and the Ed25519 key.
type PublicKey struct {
	ID  [8]byte
	Key ed25519.PublicKey
}

// ParsePublicKey reads the base64 line of a minisign .pub file ("RW...").
func ParsePublicKey(s string) (PublicKey, error) {
	var pk PublicKey
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 42 || string(b[:2]) != "Ed" {
		return pk, errors.New("not a minisign public key")
	}
	copy(pk.ID[:], b[2:10])
	pk.Key = ed25519.PublicKey(b[10:])
	return pk, nil
}

// Verify checks a minisign signature file (the .minisig text) over msg: the file signature, using the
// BLAKE2b prehash ("ED", minisign's default) or the plain message ("Ed"), and the signature over the
// trusted comment. Both must be valid for the same key.
func Verify(pk PublicKey, msg []byte, minisig string) error {
	lines := strings.Split(strings.ReplaceAll(minisig, "\r", ""), "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[0], "untrusted comment:") || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return errors.New("signature file is not in minisign format")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sig) != 74 {
		return errors.New("signature file is damaged")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != 64 {
		return errors.New("signature file is damaged")
	}
	if !bytes.Equal(sig[2:10], pk.ID[:]) {
		return errors.New("signed with a different key than the one built into this program")
	}
	signed := msg
	switch string(sig[:2]) {
	case "ED":
		d := blake2b512(msg)
		signed = d[:]
	case "Ed":
	default:
		return fmt.Errorf("unknown signature algorithm %q", sig[:2])
	}
	if !ed25519.Verify(pk.Key, signed, sig[10:]) {
		return errors.New("signature does not match the file")
	}
	trusted := append(append([]byte{}, sig[10:]...), strings.TrimPrefix(lines[2], "trusted comment: ")...)
	if !ed25519.Verify(pk.Key, trusted, global) {
		return errors.New("signature's trusted comment does not match")
	}
	return nil
}
