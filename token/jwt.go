package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWT struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	accessTTL  time.Duration
	refreshTTL time.Duration
}

type Claims struct {
	TokenType       string `json:"token_type"`
	Login           string `json:"login"`
	Nickname        string `json:"nickname"`
	PasswordVersion int    `json:"password_version"`

	jwt.RegisteredClaims
}

type TokenPair struct {
	Access           string
	Refresh          string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

func NewJWT(
	privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey,
	accessTTL time.Duration, refreshTTL time.Duration,
) (*JWT, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key")
	}
	derivedPublicKey := privateKey.Public().(ed25519.PublicKey)
	if !bytes.Equal(derivedPublicKey, publicKey) {
		return nil, errors.New("private and public keys do not match")
	}

	if accessTTL <= 0 || refreshTTL <= 0 {
		return nil, errors.New("invalid token TTL")
	}

	out := &JWT{
		privateKey: privateKey,
		publicKey:  publicKey,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
	}
	return out, nil
}

func (j *JWT) GeneratePair(
	userID int64, login, nickname string, passwordVersion int,
) (*TokenPair, error) {
	now := time.Now().UTC()

	accessExpiresAt := now.Add(j.accessTTL)
	refreshExpiresAt := now.Add(j.refreshTTL)

	accessClaims := &Claims{
		TokenType: "access",
		Login:     login,
		Nickname:  nickname,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.FormatInt(userID, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(accessExpiresAt),
		},
	}
	accessToken, err := j.sign(accessClaims)
	if err != nil {
		return nil, fmt.Errorf("sign access token: %w", err)
	}

	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate refresh JTI: %w", err)
	}
	jti := base64.RawURLEncoding.EncodeToString(b)
	refreshClaims := &Claims{
		TokenType:       "refresh",
		PasswordVersion: passwordVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.FormatInt(userID, 10),
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(refreshExpiresAt),
		},
	}
	refreshToken, err := j.sign(refreshClaims)
	if err != nil {
		return nil, fmt.Errorf("sign refresh token: %w", err)
	}

	return &TokenPair{
		Access:           accessToken,
		Refresh:          refreshToken,
		AccessExpiresAt:  accessExpiresAt,
		RefreshExpiresAt: refreshExpiresAt,
	}, nil

}

func (j *JWT) ValidateAccessToken(raw string) (*Claims, error) {
	claims, err := j.validate(raw)
	if err != nil {
		return nil, err
	}

	if claims.TokenType != "access" {
		return nil, errors.New("wrong token type")
	}
	if claims.Login == "" || claims.PasswordVersion != 0 || claims.ID != "" {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}

func (j *JWT) ValidateRefreshToken(raw string) (*Claims, error) {
	claims, err := j.validate(raw)
	if err != nil {
		return nil, err
	}

	if claims.TokenType != "refresh" {
		return nil, errors.New("wrong token type")
	}
	if claims.ID == "" || claims.PasswordVersion < 1 {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}

func (j *JWT) validate(raw string) (*Claims, error) {
	claims := &Claims{}
	parsedToken, err := jwt.ParseWithClaims(
		raw, claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
				return nil, errors.New("invalid token")
			}
			return j.publicKey, nil
		},
		jwt.WithValidMethods([]string{
			jwt.SigningMethodEdDSA.Alg(),
		}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	if parsedToken == nil || !parsedToken.Valid {
		return nil, errors.New("invalid token")
	}

	if claims.Subject == "" || claims.IssuedAt == nil {
		return nil, errors.New("invalid token")
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}

func (j *JWT) sign(claims *Claims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	return t.SignedString(j.privateKey)
}

func ParseEd25519PrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key is not Ed25519")
	}
	return privateKey, nil
}

func ParseEd25519PublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("key is not Ed25519")
	}
	return publicKey, nil
}
