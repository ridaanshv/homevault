package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	MinPasswordLength = 8
	MaxPasswordLength = 128

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16

	SessionCookieName = "hv_session"
	CSRFHeaderName    = "X-CSRF-Token"
	DefaultSessionTTL = 12 * time.Hour

	MaxFailedAttempts = 5
	RateLimitWindow   = 5 * time.Minute
)

var (
	ErrPasswordTooShort = errors.New("password must be at least 8 characters long")
	ErrPasswordTooLong  = errors.New("password must not exceed 128 characters")
	ErrInvalidPassword  = errors.New("invalid password")
	ErrRateLimited      = errors.New("too many failed login attempts; please wait 5 minutes before trying again")
	ErrUnauthorized     = errors.New("authentication required")
	ErrInvalidCSRF      = errors.New("invalid or missing CSRF security token")
)

// HashPassword validates password length and computes an Argon2id hash with a random 16-byte salt.
func HashPassword(password string) (hashB64 string, saltB64 string, err error) {
	if len(password) < MinPasswordLength {
		return "", "", ErrPasswordTooShort
	}
	if len(password) > MaxPasswordLength {
		return "", "", ErrPasswordTooLong
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return base64.RawStdEncoding.EncodeToString(hash), base64.RawStdEncoding.EncodeToString(salt), nil
}

// VerifyPassword compares a plaintext password against a base64 Argon2id hash and salt in constant time.
func VerifyPassword(password, hashB64, saltB64 string) error {
	if hashB64 == "" || saltB64 == "" {
		return ErrInvalidPassword
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(hashB64)
	if err != nil {
		return ErrInvalidPassword
	}
	salt, err := base64.RawStdEncoding.DecodeString(saltB64)
	if err != nil {
		return ErrInvalidPassword
	}

	computed := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, uint32(len(expectedHash)))
	if subtle.ConstantTimeCompare(computed, expectedHash) != 1 {
		return ErrInvalidPassword
	}
	return nil
}

// Session represents an authenticated owner browser session.
type Session struct {
	Token     string
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type ipAttempt struct {
	failures    int
	firstFailed time.Time
	lockedUntil time.Time
}

// SessionManager manages active browser sessions and login rate limiting.
type SessionManager struct {
	mu       sync.Mutex
	sessions map[string]*Session
	attempts map[string]*ipAttempt
	ttl      time.Duration
}

// NewSessionManager creates an in-memory session and rate-limit store.
func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &SessionManager{
		sessions: make(map[string]*Session),
		attempts: make(map[string]*ipAttempt),
		ttl:      ttl,
	}
}

// CheckRateLimit verifies whether clientIP is currently locked out from login attempts.
func (sm *SessionManager) CheckRateLimit(clientIP string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := time.Now()
	rec, ok := sm.attempts[clientIP]
	if !ok {
		return nil
	}
	if now.Before(rec.lockedUntil) {
		return ErrRateLimited
	}
	if now.Sub(rec.firstFailed) > RateLimitWindow {
		delete(sm.attempts, clientIP)
	}
	return nil
}

// RecordLoginResult updates the per-IP rate limiter after a login check.
func (sm *SessionManager) RecordLoginResult(clientIP string, success bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if success {
		delete(sm.attempts, clientIP)
		return
	}

	now := time.Now()
	rec, ok := sm.attempts[clientIP]
	if !ok || now.Sub(rec.firstFailed) > RateLimitWindow {
		rec = &ipAttempt{
			failures:    1,
			firstFailed: now,
		}
		sm.attempts[clientIP] = rec
		return
	}

	rec.failures++
	if rec.failures >= MaxFailedAttempts {
		rec.lockedUntil = now.Add(RateLimitWindow)
	}
}

// CreateSession generates a new session token and paired CSRF token.
func (sm *SessionManager) CreateSession() (*Session, error) {
	tok, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	sess := &Session{
		Token:     tok,
		CSRFToken: csrf,
		CreatedAt: now,
		ExpiresAt: now.Add(sm.ttl),
	}

	sm.mu.Lock()
	sm.cleanupExpiredLocked(now)
	sm.sessions[tok] = sess
	sm.mu.Unlock()

	return sess, nil
}

// ValidateSession checks whether a session token is valid and extends its expiration.
func (sm *SessionManager) ValidateSession(token string) (*Session, error) {
	if token == "" {
		return nil, ErrUnauthorized
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := time.Now()
	sess, ok := sm.sessions[token]
	if !ok {
		return nil, ErrUnauthorized
	}
	if now.After(sess.ExpiresAt) {
		delete(sm.sessions, token)
		return nil, ErrUnauthorized
	}

	sess.ExpiresAt = now.Add(sm.ttl)
	copySess := *sess
	return &copySess, nil
}

// VerifyCSRF checks that the provided CSRF token matches the session's CSRF token in constant time.
func VerifyCSRF(sess *Session, provided string) error {
	if sess == nil || provided == "" {
		return ErrInvalidCSRF
	}
	if subtle.ConstantTimeCompare([]byte(sess.CSRFToken), []byte(provided)) != 1 {
		return ErrInvalidCSRF
	}
	return nil
}

// RevokeSession deletes a single session token.
func (sm *SessionManager) RevokeSession(token string) {
	sm.mu.Lock()
	delete(sm.sessions, token)
	sm.mu.Unlock()
}

// RevokeAll clears all active sessions (used when changing owner password or stopping server).
func (sm *SessionManager) RevokeAll() {
	sm.mu.Lock()
	sm.sessions = make(map[string]*Session)
	sm.mu.Unlock()
}

func (sm *SessionManager) cleanupExpiredLocked(now time.Time) {
	for k, s := range sm.sessions {
		if now.After(s.ExpiresAt) {
			delete(sm.sessions, k)
		}
	}
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
