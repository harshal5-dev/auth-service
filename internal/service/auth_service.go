package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/harshal5-dev/auth-service/internal/domain"
	"github.com/harshal5-dev/auth-service/internal/security"
)

type UserRepository interface {
	Create(ctx context.Context, user *domain.User) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	UpdateLastLogin(ctx context.Context, id uuid.UUID) error
}

type SessionRepository interface {
	Save(ctx context.Context, tokenHash string, session *domain.RefreshSession, ttl time.Duration) error
	Delete(ctx context.Context, tokenHash string) error
}

type AuthService struct {
	userRepo    UserRepository
	sessionRepo SessionRepository
	hasher      *security.PasswordHasher
	jwtManager  *security.JWTManager
	refreshTTL  time.Duration
	logger      *slog.Logger
}

func NewAuthService(
	userRepo UserRepository,
	sessionRepo SessionRepository,
	hasher *security.PasswordHasher,
	jwtManager *security.JWTManager,
	refreshTTL time.Duration,
	logger *slog.Logger,
) *AuthService {
	return &AuthService{
		userRepo:    userRepo,
		sessionRepo: sessionRepo,
		hasher:      hasher,
		jwtManager:  jwtManager,
		refreshTTL:  refreshTTL,
		logger:      logger,
	}
}
func (s *AuthService) JWKS() []byte {
	return s.jwtManager.JWKSBytes()
}

func (s *AuthService) Register(ctx context.Context, email, password string) (*domain.User, error) {
	normalizedEmail := normalizeEmail(email)

	passwordHash, err := s.hasher.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("generate UUIDv7: %w", err)
	}

	newUser := &domain.User{
		ID:            userID,
		Email:         normalizedEmail,
		PasswordHash:  passwordHash,
		Roles:         []string{domain.RoleUser},
		IsActive:      true,
		EmailVerified: false,
	}

	return s.userRepo.Create(ctx, newUser)
}

func (s *AuthService) Login(
	ctx context.Context,
	email, password, userAgent, clientIP string,
) (*domain.User, *domain.TokenPair, error) {
	normalizedEmail := normalizeEmail(email)

	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			s.hasher.VerifyDummy(password)
			return nil, nil, domain.ErrInvalidCredentials
		}

		return nil, nil, err
	}

	matched, err := s.hasher.VerifyPassword(password, user.PasswordHash)
	if err != nil {
		return nil, nil, fmt.Errorf("verify password: %w", err)
	}

	if !matched {
		return nil, nil, domain.ErrInvalidCredentials
	}

	if !user.IsActive {
		return nil, nil, domain.ErrAccountDisabled
	}

	tokenPair, err := s.issueTokenPair(ctx, user, userAgent, clientIP)
	if err != nil {
		return nil, nil, err
	}

	if err := s.userRepo.UpdateLastLogin(ctx, user.ID); err != nil {
		s.logger.WarnContext(ctx, "failed to update last_login_at", "user_id", user.ID, "err", err)
	}

	return user, tokenPair, nil
}

func (s *AuthService) Logout(ctx context.Context, rawRefreshToken string) error {
	if strings.TrimSpace(rawRefreshToken) == "" {
		return nil
	}
	tokenHash := security.HashOpaqueToken(rawRefreshToken)
	return s.sessionRepo.Delete(ctx, tokenHash)
}

func (s *AuthService) issueTokenPair(
	ctx context.Context,
	user *domain.User,
	userAgent, clientIP string,
) (*domain.TokenPair, error) {
	accessToken, expiresInSec, err := s.jwtManager.GenerateAccessToken(user.ID, user.Roles)
	if err != nil {
		return nil, err
	}

	rawRefresh, refreshHash, err := security.GenerateOpaqueRefreshToken()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	session := &domain.RefreshSession{
		UserID:    user.ID,
		UserAgent: userAgent,
		ClientIP:  clientIP,
		CreatedAt: now,
		ExpiresAt: now.Add(s.refreshTTL),
	}

	if err := s.sessionRepo.Save(ctx, refreshHash, session, s.refreshTTL); err != nil {
		return nil, err
	}

	return &domain.TokenPair{
		AccessToken:     accessToken,
		AccessExpiresIn: expiresInSec,
		RawRefreshToken: rawRefresh,
		RefreshTTL:      s.refreshTTL,
	}, nil
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
