package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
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
		return nil, ErrInvalidPrivateKey
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	derivedPublicKey := privateKey.Public().(ed25519.PublicKey)
	if !bytes.Equal(derivedPublicKey, publicKey) {
		return nil, ErrKeysDontMatch
	}

	if accessTTL <= 0 || refreshTTL <= 0 {
		return nil, ErrInvalidTokenTTL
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
		return nil, err
	}

	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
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
		return nil, err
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
		return nil, ErrWrongTokenType
	}
	if claims.Login == "" || claims.PasswordVersion != 0 || claims.ID != "" {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

func (j *JWT) ValidateRefreshToken(raw string) (*Claims, error) {
	claims, err := j.validate(raw)
	if err != nil {
		return nil, err
	}

	if claims.TokenType != "refresh" {
		return nil, ErrWrongTokenType
	}
	if claims.ID == "" || claims.PasswordVersion < 1 {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

func (j *JWT) validate(raw string) (*Claims, error) {
	claims := &Claims{}
	parsedToken, err := jwt.ParseWithClaims(
		raw, claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
				return nil, ErrInvalidToken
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
		return nil, err
	}

	if parsedToken == nil || !parsedToken.Valid {
		return nil, ErrInvalidToken
	}

	if claims.Subject == "" || claims.IssuedAt == nil {
		return nil, ErrInvalidToken
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 {
		return nil, ErrInvalidToken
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
		return nil, ErrInvalidPrivateKeyPEM
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrKeyIsNotType
	}
	return privateKey, nil
}

func ParseEd25519PublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPublicKeyPEM
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, ErrKeyIsNotType
	}
	return publicKey, nil
}
