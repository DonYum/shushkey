package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

type Sealer interface {
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(ciphertext, aad []byte) ([]byte, error)
}
type AESGCMSealer struct{ aead cipher.AEAD }

// NewAESGCMSealer uses a fresh, prepended 96-bit random nonce for each seal.
func NewAESGCMSealer(key []byte) (*AESGCMSealer, error) {
	if len(key) != 32 {
		return nil, errors.New("expected 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &AESGCMSealer{a}, nil
}
func (s *AESGCMSealer) Seal(p, aad []byte) ([]byte, error) { return s.aead.Seal(nil, nil, p, aad), nil }
func (s *AESGCMSealer) Open(c, aad []byte) ([]byte, error) { return s.aead.Open(nil, nil, c, aad) }
