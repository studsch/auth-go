package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"auth/domain"
)

type pgRepo struct {
	db *pgxpool.Pool
}

func NewPgRepo(db *pgxpool.Pool) *pgRepo {
	return &pgRepo{db: db}
}

func (r *pgRepo) CreateUser(ctx context.Context, user *domain.User) (*domain.User, error) {
	u := &domain.User{}
	createUserQuery := `
	insert into users(login, password_hash, nickname)
	values ($1, $2, $3) returning id, login, password_version, nickname, created_at, updated_at
	`
	if err := r.db.QueryRow(
		ctx, createUserQuery,
		&user.Login, &user.PasswordHash, &user.Nickname,
	).Scan(
		&u.ID, &u.Login, &u.PasswordVersion, &u.Nickname, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, domain.ErrAlreadyExists
		}
		return nil, err
	}
	return u, nil
}

func (r *pgRepo) GetUserByLogin(ctx context.Context, login string) (*domain.User, error) {
	u := &domain.User{}
	getByLoginQuery := `
	select id, login, password_hash, password_version, nickname, created_at, updated_at
	from users
	where login = $1
	`
	if err := r.db.QueryRow(ctx, getByLoginQuery, login).Scan(
		&u.ID, &u.Login, &u.PasswordHash, &u.PasswordVersion,
		&u.Nickname, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return u, nil
}

func (r *pgRepo) GetUserByID(ctx context.Context, id int64) (*domain.User, error) {
	u := &domain.User{}
	getByIDQuery := `
	select id, login, password_version, nickname, created_at, updated_at
	from users
	where id = $1
	`
	if err := r.db.QueryRow(ctx, getByIDQuery, id).Scan(
		&u.ID, &u.Login, &u.PasswordVersion,
		&u.Nickname, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return u, nil
}

func (r *pgRepo) UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error {
	updatePasswordByIDQuery := `
	update users
	set password_hash = $1
	where id = $2
	returning id
	`
	if err := r.db.QueryRow(ctx, updatePasswordByIDQuery, passwordHash, userID).Scan(&userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	return nil
}

func (r *pgRepo) UpdateNickname(ctx context.Context, userID int64, nickname string) (*domain.User, error) {
	u := &domain.User{}
	updateNicknameQuery := `
	update users
	set nickname = $1
	where id = $2
	returning id, login, password_version, nickname, created_at, updated_at
	`
	if err := r.db.QueryRow(ctx, updateNicknameQuery, nickname, userID).Scan(
		&u.ID, &u.Login, &u.PasswordVersion, &u.Nickname, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return u, nil
}
