package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2SaltLen = 16
	argon2KeyLen  = 32
)

var (
	ErrInvalidPHCHash        = errors.New("invalid argon2id PHC hash format")
	ErrIncompatibleArgon2Ver = errors.New("incompatible argon2 version")
)

type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

type PasswordHasher struct {
	params    Argon2Params
	dummyHash string
}

func NewPasswordHasher(params Argon2Params) (*PasswordHasher, error) {
	h := &PasswordHasher{params: params}
	dummy, err := h.HashPassword("dummy-timing-defense-secret-password")
	if err != nil {
		return nil, fmt.Errorf("failed to initialize dummy argon2 hash: %w", err)
	}
	h.dummyHash = dummy
	return h, nil
}

func (h *PasswordHasher) HashPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate random salt: %w", err)
	}

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		h.params.Iterations,
		h.params.MemoryKiB,
		h.params.Parallelism,
		argon2KeyLen,
	)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	phc := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.params.MemoryKiB,
		h.params.Iterations,
		h.params.Parallelism,
		b64Salt,
		b64Hash,
	)

	return phc, nil
}

func (h *PasswordHasher) VerifyPassword(password, encodedPHC string) (bool, error) {
	parts := strings.Split(encodedPHC, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidPHCHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, ErrIncompatibleArgon2Ver
	}
	if version != argon2.Version {
		return false, ErrIncompatibleArgon2Ver
	}

	var memory uint32
	var iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, ErrInvalidPHCHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidPHCHash
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidPHCHash
	}

	computedHash := argon2.IDKey(
		[]byte(password),
		salt,
		iterations,
		memory,
		parallelism,
		uint32(len(expectedHash)),
	)

	match := subtle.ConstantTimeCompare(expectedHash, computedHash) == 1
	return match, nil
}

func (h *PasswordHasher) VerifyDummy(password string) {
	_, _ = h.VerifyPassword(password, h.dummyHash)
}
