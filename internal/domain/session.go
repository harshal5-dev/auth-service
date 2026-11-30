package domain

import (
	"time"

	"github.com/google/uuid"
)

type RefreshSession struct {
	UserID    uuid.UUID `json:"userID"`
	UserAgent string    `json:"userAgent"`
	ClientIP  string    `json:"clientIP"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type TokenPair struct {
	AccessToken     string
	AccessExpiresIn int64
	RawRefreshToken string
	RefreshTTL      time.Duration
}
