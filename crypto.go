package snell

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"github.com/metacubex/blake3"
	"golang.org/x/crypto/argon2"
)

// Surge 6.7.0 (11520): FUN_1000123d0: AEAD keys are derived with these Argon2id parameters.
func DeriveKey(psk []byte, salt []byte) []byte {
	return argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
}

func NewAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// IdentityHeaderFromPSK derives the Snell v4 identity header from a pre-shared key.
func IdentityHeaderFromPSK(psk []byte) []byte {
	hash := blake3.Sum512(psk)
	return append([]byte(nil), hash[:IdentityHeaderLength]...)
}

const identityV2RootLabel = "oix/snell-ech/2/auth-root"

func IdentityV2HeaderFromPSK(psk []byte) []byte {
	root := identityV2Root(psk)
	expanded := identityV2Expand(root, "identity")
	return append([]byte(nil), expanded[:IdentityHeaderLength]...)
}

func IdentityV2AuthTag(psk, exporter, salt []byte) ([]byte, error) {
	if len(psk) == 0 {
		return nil, ErrMissingPSK
	}
	if len(exporter) != IdentityExporterLength {
		return nil, fmt.Errorf("snell: identity exporter length %d", len(exporter))
	}
	if len(salt) != SaltLen {
		return nil, fmt.Errorf("snell: identity salt length %d", len(salt))
	}

	root := identityV2Root(psk)
	authKey := identityV2Expand(root, "authentication")
	identity := IdentityV2HeaderFromPSK(psk)
	mac := hmac.New(sha256.New, authKey[:])
	_, _ = mac.Write([]byte(IdentityV2Magic))
	_, _ = mac.Write(exporter)
	_, _ = mac.Write(salt)
	_, _ = mac.Write(identity)
	return append([]byte(nil), mac.Sum(nil)[:IdentityAuthTagLength]...), nil
}

func identityV2Root(psk []byte) [sha256.Size]byte {
	salt := sha256.Sum256([]byte(identityV2RootLabel))
	mac := hmac.New(sha256.New, salt[:])
	_, _ = mac.Write(psk)
	var root [sha256.Size]byte
	copy(root[:], mac.Sum(nil))
	return root
}

func identityV2Expand(root [sha256.Size]byte, info string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, root[:])
	_, _ = mac.Write([]byte(info))
	_, _ = mac.Write([]byte{1})
	var expanded [sha256.Size]byte
	copy(expanded[:], mac.Sum(nil))
	return expanded
}

// Surge 6.7.0 (11520): FUN_100012944: nonce is u64le(counter) || 0x00000000.
func IncreaseNonce(nonce []byte) {
	for index := range nonce {
		nonce[index]++
		if nonce[index] != 0 {
			return
		}
	}
}
