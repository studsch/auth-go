package domain

import "time"

type User struct {
	ID              int64
	Login           string
	PasswordHash    string
	PasswordVersion int
	Nickname        string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type TokenPair struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}
