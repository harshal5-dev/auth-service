package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const opaqueTokenBytes = 32

func GenerateOpaqueRefreshToken() (rawToken, tokenHash string, err error) {
	buf := make([]byte, opaqueTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("failed to read random bytes for refresh token: %w", err)
	}

	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	tokenHash = HashOpaqueToken(rawToken)

	return rawToken, tokenHash, nil
}

func HashOpaqueToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}
