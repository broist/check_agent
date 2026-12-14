package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// AdminMFA is the administrator's authenticator enrollment.
type AdminMFA struct {
	SealedSecret string
	EnrolledAt   time.Time
	LastStep     int64
}

// AdminMFA returns the enrollment; ok is false when there is none yet.
func (s *Store) AdminMFA(ctx context.Context) (AdminMFA, bool, error) {
	var result AdminMFA
	var enrolled string
	err := s.db.QueryRowContext(ctx,
		"SELECT secret, enrolled_at, last_step FROM admin_mfa WHERE id = 1").
		Scan(&result.SealedSecret, &enrolled, &result.LastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return AdminMFA{}, false, nil
	}
	if err != nil {
		return AdminMFA{}, false, err
	}
	result.EnrolledAt, _ = time.Parse(time.RFC3339Nano, enrolled)
	return result, true, nil
}

// EnrollAdminMFA stores a confirmed enrollment. It refuses to overwrite an
// existing one (two browsers finishing setup at once): created is false then.
func (s *Store) EnrollAdminMFA(ctx context.Context, sealedSecret string, step int64, now time.Time) (bool, error) {
	result, err := s.db.ExecContext(ctx,
		"INSERT INTO admin_mfa(id, secret, enrolled_at, last_step) VALUES(1, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
		sealedSecret, now.UTC().Format(time.RFC3339Nano), step)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// UseAdminMFAStep records an accepted time step. It succeeds only when the
// step is newer than the stored one, so two parallel logins with the same
// code cannot both pass.
func (s *Store) UseAdminMFAStep(ctx context.Context, step int64) (bool, error) {
	result, err := s.db.ExecContext(ctx,
		"UPDATE admin_mfa SET last_step = ? WHERE id = 1 AND last_step < ?", step, step)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// ResetAdminMFA deletes the enrollment (lost phone); the next login sets up
// a new authenticator. It reports whether there was one.
func (s *Store) ResetAdminMFA(ctx context.Context) (bool, error) {
	result, err := s.db.ExecContext(ctx, "DELETE FROM admin_mfa WHERE id = 1")
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}
