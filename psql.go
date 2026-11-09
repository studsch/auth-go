package main

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

func NewPsqlPool(ctx context.Context, connURL string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(connURL)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		defer pool.Close()
		return nil, err
	}
	return pool, nil
}
