package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/harshal5-dev/auth-service/internal/domain"
	goredis "github.com/redis/go-redis/v9"
)

const refreshKeyPrefix = "refresh:"

type SessionRepository struct {
	client *goredis.Client
}

func NewSessionRepository(client *goredis.Client) *SessionRepository {
	return &SessionRepository{client: client}
}

func buildKey(tokenHash string) string {
	return refreshKeyPrefix + tokenHash
}

func (r *SessionRepository) Save(
	ctx context.Context,
	tokenHash string,
	session *domain.RefreshSession,
	ttl time.Duration,
) error {
	payload, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("redis marshal session: %w", err)
	}

	if err := r.client.Set(ctx, buildKey(tokenHash), payload, ttl).Err(); err != nil {
		return fmt.Errorf("redis SET refresh session: %w", err)
	}

	return nil
}

func (r *SessionRepository) Delete(ctx context.Context, tokenHash string) error {
	if err := r.client.Del(ctx, buildKey(tokenHash)).Err(); err != nil {
		return fmt.Errorf("redis DEL refresh session: %w", err)
	}

	return nil
}
