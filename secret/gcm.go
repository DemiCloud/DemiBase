//go:build linux || darwin

package secret

import (
	"crypto/aes"
	"crypto/cipher"
)

const keySize = 32

// gcm is AES-256-GCM with a random nonce before the ciphertext.
type gcm struct {
	aead  cipher.AEAD
	appID []byte
}

func newGCM(key []byte, appID string) (sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return gcm{aead, []byte(appID)}, nil
}

func (g gcm) seal(plain []byte) ([]byte, error) {
	return g.aead.Seal(nil, nil, plain, g.appID), nil
}

func (g gcm) unseal(data []byte) ([]byte, error) {
	return g.aead.Open(nil, nil, data, g.appID)
}
