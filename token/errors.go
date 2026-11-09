package token

import "errors"

var (
	ErrInvalidPrivateKey    = errors.New("invalid private key")
	ErrInvalidPrivateKeyPEM = errors.New("invalid private key PEM")
	ErrInvalidPublicKey     = errors.New("invalid public key")
	ErrInvalidPublicKeyPEM  = errors.New("invalid public key PEM")
	ErrInvalidToken         = errors.New("invalid token")
	ErrInvalidTokenTTL      = errors.New("invalid token TTL")
	ErrKeyIsNotType         = errors.New("key is not Ed25519")
	ErrKeysDontMatch        = errors.New("private and public keys do not match")
	ErrWrongTokenType       = errors.New("wrong token type")
)
