package usecase

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"

	"auth/domain"
	"auth/token"
)

const (
	resetTokenTTL = 10 // min
)

type dbRepository interface {
	CreateUser(ctx context.Context, user *domain.User) (*domain.User, error)
	GetUserByLogin(ctx context.Context, login string) (*domain.User, error)
	GetUserByID(ctx context.Context, id int64) (*domain.User, error)
	UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error
	UpdateNickname(ctx context.Context, userID int64, nickname string) (*domain.User, error)
}

type redisRepository interface {
	BlacklistRefreshToken(ctx context.Context, jti string, ttl time.Duration) (bool, error)
	IsRefreshTokenBlacklisted(ctx context.Context, jti string) (bool, error)
	SavePasswordResetToken(ctx context.Context, resetToken string, userID int64, ttl time.Duration) error
	ConsumePasswordResetToken(ctx context.Context, resetToken string) (int64, bool, error)
}

type authUC struct {
	jwt       *token.JWT
	dbRepo    dbRepository
	redisRepo redisRepository
}

func NewAuthUC(jwt *token.JWT, dbRepo dbRepository, rdb redisRepository) *authUC {
	return &authUC{jwt: jwt, dbRepo: dbRepo, redisRepo: rdb}
}

func (u *authUC) Register(
	ctx context.Context, login, password, nickname string,
) (*domain.User, *domain.TokenPair, error) {
	hashPasswd, err := hashPassword(password)
	if err != nil {
		return nil, nil, fmt.Errorf("usecase.Register -> password hash error: %w", err)
	}
	user := &domain.User{
		Login:        login,
		PasswordHash: hashPasswd,
		Nickname:     nickname,
	}

	user, err = u.dbRepo.CreateUser(ctx, user)
	if err != nil {
		return nil, nil, fmt.Errorf("usecase.Register -> %w", err)
	}

	tokens, err := u.jwt.GeneratePair(
		user.ID, user.Login, user.Nickname, user.PasswordVersion,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("usecase.Register -> %w", err)
	}

	tokenPair := &domain.TokenPair{
		AccessToken:      tokens.Access,
		RefreshToken:     tokens.Refresh,
		AccessExpiresAt:  tokens.AccessExpiresAt,
		RefreshExpiresAt: tokens.RefreshExpiresAt,
	}
	return user, tokenPair, nil
}

func (u *authUC) Login(
	ctx context.Context, login, password string,
) (*domain.User, *domain.TokenPair, error) {
	user, err := u.dbRepo.GetUserByLogin(ctx, login)
	if err != nil {
		return nil, nil, fmt.Errorf("usecase.Login -> %w", err)
	}

	if err := comparePasswords(user.PasswordHash, password); err != nil {
		return nil, nil, fmt.Errorf("usecase.Login -> compare password error %w", err)
	}

	tokens, err := u.jwt.GeneratePair(
		user.ID, user.Login, user.Nickname, user.PasswordVersion,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("usecase.Login -> %w", err)
	}

	tokenPair := &domain.TokenPair{
		AccessToken:      tokens.Access,
		RefreshToken:     tokens.Refresh,
		AccessExpiresAt:  tokens.AccessExpiresAt,
		RefreshExpiresAt: tokens.RefreshExpiresAt,
	}

	return user, tokenPair, nil
}

func (u *authUC) Logout(ctx context.Context, refreshToken string) error {
	claims, err := u.jwt.ValidateRefreshToken(refreshToken)
	if err != nil {
		return fmt.Errorf("usecase.Logout -> validate refresh token %w", err)
	}

	ttl := time.Until(claims.ExpiresAt.Time)
	if ttl <= 0 {
		return errors.New("usecase.Logout -> refresh token expired")
	}

	_, err = u.redisRepo.BlacklistRefreshToken(ctx, claims.ID, ttl)
	if err != nil {
		return fmt.Errorf("usecase.Logout -> %w", err)
	}

	return nil
}

func (u *authUC) RefreshTokens(
	ctx context.Context, refreshToken string,
) (*domain.TokenPair, error) {
	claims, err := u.jwt.ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> validate refresh token %w", err)
	}

	blacklisted, err := u.redisRepo.IsRefreshTokenBlacklisted(ctx, claims.ID)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> %w", err)
	}
	if blacklisted {
		return nil, errors.New("usecase.RefreshTokens -> token in blacklist")
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> %w", err)
	}
	user, err := u.dbRepo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> %w", err)
	}

	if claims.PasswordVersion != user.PasswordVersion {
		return nil, errors.New("usecase.RefreshTokens -> password version mismatch")
	}

	newTokens, err := u.jwt.GeneratePair(
		user.ID, user.Login, user.Nickname, user.PasswordVersion,
	)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> generate token pair -> %w", err)
	}

	ttl := time.Until(claims.ExpiresAt.Time)
	if ttl <= 0 {
		return nil, errors.New("usecase.RefreshTokens -> refresh token expired")
	}

	added, err := u.redisRepo.BlacklistRefreshToken(ctx, claims.ID, ttl)
	if err != nil {
		return nil, fmt.Errorf("usecase.RefreshTokens -> %w", err)
	}
	if !added {
		return nil, errors.New("usecase.RefreshTokens -> invalid token")
	}

	tokenPair := &domain.TokenPair{
		AccessToken:      newTokens.Access,
		RefreshToken:     newTokens.Refresh,
		AccessExpiresAt:  newTokens.AccessExpiresAt,
		RefreshExpiresAt: newTokens.RefreshExpiresAt,
	}
	return tokenPair, nil
}

func (u *authUC) RequestPasswordReset(ctx context.Context, login string) error {
	user, err := u.dbRepo.GetUserByLogin(ctx, login)
	if err != nil {
		return fmt.Errorf("usecase.RequestPasswordReset -> %w", err)
	}

	resetToken, err := generateResetToken()
	if err != nil {
		return fmt.Errorf("usecase.RequestPasswordReset -> generate reset token -> %w", err)
	}

	if err := u.redisRepo.SavePasswordResetToken(
		ctx, resetToken, user.ID, resetTokenTTL*time.Minute,
	); err != nil {
		return fmt.Errorf("usecase.RequestPasswordReset -> %w", err)
	}

	fmt.Printf("ALARM! %s - token: %s\n", user.Login, resetToken)

	return nil
}

func (u *authUC) ResetPassword(ctx context.Context, resetToken, newPassword string) error {
	hashPasswd, err := hashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("usecase.ResetPassword -> password hash error: %w", err)
	}
	userID, found, err := u.redisRepo.ConsumePasswordResetToken(ctx, resetToken)
	if err != nil {
		return fmt.Errorf("usecase.ResetPassword -> %w", err)
	}
	if !found {
		return errors.New("invalid reset token")
	}
	if err := u.dbRepo.UpdateUserPassword(ctx, userID, hashPasswd); err != nil {
		return fmt.Errorf("usecase.ResetPassword -> %w", err)
	}
	return nil
}

func (u *authUC) GetProfile(ctx context.Context, userID int64) (*domain.User, error) {
	user, err := u.dbRepo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("usecase.GetProfile -> %w", err)
	}
	return user, nil
}

func (u *authUC) UpdateProfile(ctx context.Context, userID int64, login, nickname string) (*domain.User, error) {
	if login != "" {
		return nil, errors.New("login cannot be changed")
	}
	if nickname == "" {
		return nil, errors.New("no profile fields provided")
	}

	user, err := u.dbRepo.UpdateNickname(ctx, userID, nickname)
	if err != nil {
		return nil, fmt.Errorf("usecase.UpdateProfile -> %w", err)
	}

	return user, nil
}

func hashPassword(p string) (string, error) {
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(p), bcrypt.DefaultCost,
	)
	if err != nil {
		return "", err
	}
	return string(hashedPassword), nil
}

func comparePasswords(a, b string) error {
	if err := bcrypt.CompareHashAndPassword(
		[]byte(a), []byte(b),
	); err != nil {
		return err
	}
	return nil
}

func generateResetToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
