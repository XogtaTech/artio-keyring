package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// database is where the pool connects, which SIGHUP can move: a failover gives
// the vault another primary, and following it must not need a restart, because
// a restart needs the KEKs again and so whatever holds them.
type database struct {
	at   atomic.Pointer[pgx.ConnConfig]
	pool *pgxpool.Pool
}

func openDatabase(ctx context.Context, dsn string) (*database, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	d := &database{}
	d.at.Store(cfg.ConnConfig.Copy())
	cfg.BeforeConnect = func(_ context.Context, cc *pgx.ConnConfig) error {
		*cc = *d.at.Load().Copy()
		return nil
	}
	if d.pool, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		return nil, err
	}
	return d, nil
}

// follow moves the pool to the database dsn names, once it has shown itself to
// be this vault's and, for a vault that writes, a primary. The connections there
// were are closed. On any error nothing has changed.
func (d *database) follow(ctx context.Context, dsn, vaultID string, role pgstore.Role) error {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	var id string
	var standby bool
	if err := conn.QueryRow(ctx, `SELECT vault_id::text, pg_is_in_recovery() FROM vault_state`).Scan(&id, &standby); err != nil {
		return err
	}
	if id != vaultID {
		return fmt.Errorf("it is the database of vault %s, and this is vault %s", id, vaultID)
	}
	if standby && role == pgstore.RolePrimary {
		return errors.New("it is a standby, and this vault writes: promote it first")
	}
	d.at.Store(cfg.ConnConfig)
	d.pool.Reset()
	return nil
}

// catchHangup takes SIGHUP from now on, whatever the process is doing: it must
// be the first thing main does, because by default the signal ends a process,
// and one that is still starting would be ended by a failover. A signal that
// comes before the vault serves is acted on once it does.
func catchHangup() <-chan os.Signal {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	return hangup
}

// reloadRetry is the pause between tries to load the index after a move.
const reloadRetry = 3 * time.Second

// followOnHangup re-reads the DSN file on SIGHUP and moves to the database it
// names. The resolve index is loaded again from there, as a restart would: the
// new primary is the authority on what was written before the old one went, and
// until the load is done the database answers.
//
// The log says when the pool has moved, which is when no write can reach the
// database that was left, and separately when the index is loaded.
func followOnHangup(ctx context.Context, hangup <-chan os.Signal, d *database, store *pgstore.Store) error {
	id, err := pgstore.VaultID(ctx, d.pool)
	if err != nil {
		return err
	}
	go func() {
		var retry <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-retry:
			case <-hangup:
				dsn, err := secretString(processEnv{}, DSNEnv)
				if err == nil && dsn == "" {
					err = fmt.Errorf("%s_FILE is not set; only a DSN in a file can be read again", DSNEnv)
				}
				if err == nil {
					err = d.follow(ctx, dsn, id, store.Role())
				}
				if err != nil {
					logger.Error("SIGHUP: still on the database there was", "error", err.Error())
					continue
				}
				at := d.at.Load()
				logger.Info("SIGHUP: on the database the DSN file names now, with the KEKs this process holds",
					"host", at.Host, "port", at.Port, "role", store.Role().String())
			}
			retry = nil
			if err := store.ReloadIndex(ctx); err != nil {
				logger.Error("the index of that database did not load, so the database answers for it; trying again", "error", err.Error())
				retry = time.After(reloadRetry)
				continue
			}
			logger.Info("the index of that database is loaded")
		}
	}()
	return nil
}

// keepListening runs listen until ctx ends. It ends for no other reason, and if it
// ever does this vault no longer hears what others erase: that is an error, said
// each time, and it is started again.
func keepListening(ctx context.Context, listen func() error, pause time.Duration) {
	for {
		err := listen()
		if ctx.Err() != nil {
			return
		}
		logger.Error("the listener for other processes' erasures ended, and is started again", "error", fmt.Sprint(err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}
