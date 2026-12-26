package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/homesnitch/homesnitch/internal/model"
)

// CreateAPIToken stores a hashed bearer token and returns its metadata. The
// caller keeps the plaintext token and gives it to the client once.
func (s *Store) CreateAPIToken(ctx context.Context, name, tokenHash string, now int64) (model.APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.APIToken{}, errors.New("token name is required")
	}
	if tokenHash == "" {
		return model.APIToken{}, errors.New("token hash is required")
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	tok := model.APIToken{
		ID:        uuid.NewString(),
		Name:      name,
		CreatedAt: now,
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens(id, name, token_hash, created_at, last_used_at, revoked_at)
		VALUES(?,?,?,?,0,0)`, tok.ID, tok.Name, tokenHash, tok.CreatedAt)
	if err != nil {
		return model.APIToken{}, err
	}
	return tok, nil
}

// ListAPITokens returns every token (revoked ones included) newest first. The
// hash is never returned.
func (s *Store) ListAPITokens(ctx context.Context) ([]model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, created_at, last_used_at, revoked_at FROM api_tokens ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIToken{}
	for rows.Next() {
		var t model.APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken revokes an active token. Revoking an already-revoked or
// unknown token returns ErrNotFound.
func (s *Store) RevokeAPIToken(ctx context.Context, id string, now int64) error {
	if now <= 0 {
		now = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at=0`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// APITokenByHash returns the active token matching hash, or ErrNotFound.
func (s *Store) APITokenByHash(ctx context.Context, tokenHash string) (model.APIToken, error) {
	var t model.APIToken
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, created_at, last_used_at, revoked_at FROM api_tokens WHERE token_hash=? AND revoked_at=0`, tokenHash).
		Scan(&t.ID, &t.Name, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// TouchAPIToken records token usage.
func (s *Store) TouchAPIToken(ctx context.Context, id string, now int64) error {
	if now <= 0 {
		now = time.Now().Unix()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, now, id)
	return err
}
