package remains

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Words is SQL for the places that an operator said are no more. All of them, for everybody: that one
// was said before a person's key was made would be a comparison of two clocks, and a word that is
// missing makes the evidence wrong, where one too many does not.
const Words = `(SELECT jsonb_agg(` + wordJSON + ` ORDER BY w.id) FROM clean_word w)`

const wordJSON = `jsonb_build_object('id', w.id, 'forgotten', w.name, 'about', w.about, 'by', w.said_by, 'as', w.os_user, 'at', w.said_at)`

// Forget is an operator's word that a place is no more: a server whose disk is lost for good,
// or an index file that was deleted. No program can find that out, and the evidence relies on
// it; so it is written down with who said it and when, by the login that owns the tables.
func Forget(ctx context.Context, owner, place, by string) error {
	if strings.TrimSpace(by) == "" {
		return errors.New("remains: -by is needed: who says so, for the evidence")
	}
	as := "unknown"
	if u, err := user.Current(); err == nil {
		as = u.Username
	}
	db, err := pgx.Connect(ctx, owner)
	if err != nil {
		return fmt.Errorf("remains: this host's database, as the vault's login: %w", err)
	}
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	var schema string
	if err := db.QueryRow(ctx, `SELECT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = 'clean_word'::regclass`).Scan(&schema); err != nil {
		return fmt.Errorf("remains: where the vault's tables are: %w", err)
	}
	if err := only(ctx, db, schema); err != nil {
		return err
	}
	kind, name, _ := strings.Cut(place, ":")
	tag, err := db.Exec(ctx, `
		WITH gone AS (DELETE FROM clean_place WHERE kind = $1 AND name = $2 RETURNING kind, name, about, system_id)
		INSERT INTO clean_word (name, about, system_id, said_by, os_user) SELECT kind || ':' || name, about, system_id, $3, $4 FROM gone`, kind, name, by, as)
	if err != nil {
		return fmt.Errorf("remains: writing down that a place is no more, on the primary's host: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("remains: no place %s has been seen; it is server:<name> or index:<name>", place)
	}
	return nil
}
