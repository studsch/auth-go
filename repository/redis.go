package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

type redisRepo struct {
	client *redis.Client
}

func NewRedisRepo(rc *redis.Client) *redisRepo {
	return &redisRepo{client: rc}
}

func (r *redisRepo) BlacklistRefreshToken(
	ctx context.Context, jti string, ttl time.Duration,
) (bool, error) {
	key := "auth:refresh:blacklist:" + jti
	return r.client.SetNX(ctx, key, "1", ttl).Result()
}

func (r *redisRepo) IsRefreshTokenBlacklisted(ctx context.Context, jti string) (bool, error) {
	key := "auth:refresh:blacklist:" + jti
	n, err := r.client.Exists(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("redisRepo.IsRefreshTokenBlacklisted -> %w", err)
	}
	return n > 0, nil
}

func (r *redisRepo) SavePasswordResetToken(
	ctx context.Context, resetToken string, userID int64, ttl time.Duration,
) error {
	key := resetTokenKey(resetToken)
	err := r.client.Set(ctx, key, strconv.FormatInt(userID, 10), ttl).Err()
	if err != nil {
		return fmt.Errorf("redisRepo.SavePasswordResetToken -> %w", err)
	}
	return nil
}

func (r *redisRepo) ConsumePasswordResetToken(
	ctx context.Context, resetToken string,
) (int64, bool, error) {
	key := resetTokenKey(resetToken)
	v, err := r.client.GetDel(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("redisRepo.ConsumePasswordResetToken -> %w", err)
	}

	userID, err := strconv.ParseInt(v, 10, 64)
	if err != nil || userID <= 0 {
		return 0, false, errors.New("redisRepo.ConsumePasswordResetToken -> invalid user ID in reset token")
	}
	return userID, true, nil
}

func resetTokenKey(token string) string {
	hash := sha256.Sum256([]byte(token))
	return "auth:password-reset:" + hex.EncodeToString(hash[:])
}
