package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/harshal5-dev/auth-service/internal/domain"
	"github.com/harshal5-dev/auth-service/internal/service"
)

const maxRequestBodyBytes = 1 << 20

type ReadinessChecker interface {
	PingPostgres(ctx context.Context) error
	PingRedis(ctx context.Context) error
}

type Handler struct {
	authService *service.AuthService
	readiness   ReadinessChecker
	logger      *slog.Logger
	cookies     *CookieManager
}

func NewHandler(
	authService *service.AuthService,
	readiness ReadinessChecker,
	logger *slog.Logger,
	cookies *CookieManager,
) *Handler {
	return &Handler{
		authService: authService,
		readiness:   readiness,
		logger:      logger,
		cookies:     cookies,
	}
}

func (h *Handler) HandleRegister(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed JSON request body.")
		return
	}

	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	user, err := h.authService.Register(r.Context(), req.Email, req.Password)
	if err != nil {
		handleDomainError(w, r, h.logger, err)
		return
	}

	writeJSON(w, http.StatusCreated, RegisterResponse{
		User: toUserDTO(user),
	})
}

func (h *Handler) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := h.readiness.PingPostgres(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "POSTGRES_UNAVAILABLE", "Database is not ready.")
		return
	}

	if err := h.readiness.PingRedis(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "REDIS_UNAVAILABLE", "Redis cache is not ready.")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "ready",
		"postgres": "up",
		"redis":    "up",
	})
}

func (h *Handler) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/jsonl charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(h.authService.JWKS())
}

func (h *Handler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed JSON request body.")
		return
	}

	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	user, tokenPair, err := h.authService.Login(
		r.Context(),
		req.Email,
		req.Password,
		r.UserAgent(),
		extractClientIP(r),
	)
	if err != nil {
		handleDomainError(w, r, h.logger, err)
		return
	}

	h.cookies.SetRefreshCookie(w, tokenPair.RawRefreshToken, tokenPair.RefreshTTL)

	writeJSON(w, http.StatusOK, LoginResponse{
		AccessToken: tokenPair.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   tokenPair.AccessExpiresIn,
		User:        toUserDTO(user),
	})
}

func (h *Handler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if rawRefreshToken, err := h.cookies.ReadRefreshCookie(r); err != nil {
		if delErr := h.authService.Logout(r.Context(), rawRefreshToken); delErr != nil {
			h.logger.WarnContext(r.Context(), "failed to delete refresh token from redis on logout", "err", delErr)
		}
	}

	h.cookies.ClearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func extractClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}

	return host
}

func toUserDTO(u *domain.User) UserDTO {
	return UserDTO{
		ID:        u.ID,
		Email:     u.Email,
		Roles:     u.Roles,
		CreatedAt: u.CreatedAt,
	}
}
