package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	maxTries = 5
	maxTexts = 20_000
	maxRows  = 200_000
)

// SQLite wipes the overflow pages of a cleared text, but tree pages keep pieces of rows it moved.
// A tree page never takes more than its own size of a row, so with a page of filler in front no piece of the text gets there.
var filler = strings.Repeat(".", 4096)

var ttls = map[string]time.Duration{"hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour}

var (
	errGone   = errors.New("gone")
	errBroken = errors.New("broken")
	errPass   = errors.New("wrong_pass")
	errBusy   = errors.New("busy")
)

const schema = `CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  proof_hash TEXT NOT NULL,
  data TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  opened_at INTEGER,
  views_left INTEGER NOT NULL,
  views_total INTEGER NOT NULL,
  pass_salt TEXT,
  pass_hash TEXT,
  pass_fails INTEGER NOT NULL DEFAULT 0,
  status_hash TEXT,
  ended TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_expires ON secrets (expires_at);`

type store struct {
	db  *sql.DB
	now func() time.Time
}

type passInfo struct {
	Salt      string `json:"salt"`
	TriesLeft int    `json:"triesLeft"`
}

// what a link may know about its text; label is always null here, requests exist only on send.makseong.com
type peek struct {
	State      string    `json:"state"`
	Label      *string   `json:"label"`
	ExpiresAt  string    `json:"expiresAt"`
	OpenedAt   *string   `json:"openedAt"`
	ViewsLeft  int       `json:"viewsLeft"`
	ViewsTotal int       `json:"viewsTotal"`
	Pass       *passInfo `json:"pass"`
}

type row struct {
	proofHash                             string
	data, salt, passHash, statusHash, end sql.NullString
	expires                               int64
	opened                                sql.NullInt64
	left, total, fails                    int
}

type newSecret struct {
	Data, ProofHash, TTL, Salt, PassHash, StatusHash string
	Views                                            int
}

func openStore(path string) (*store, error) {
	// the file holds only ciphertext, still nobody else on the machine needs to read it
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	// secure_delete overwrites a cleared text with zeros, and without a WAL no second copy of it stays around
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=page_size(4096)&_pragma=journal_mode(TRUNCATE)&_pragma=secure_delete(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	// one connection: every operation below is a transaction that nothing can cut into
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db: db, now: time.Now}, nil
}

func (s *store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := f(t); err != nil {
		return err
	}
	return t.Commit()
}

func iso(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z") }

func (r *row) view() *peek {
	p := &peek{State: "waiting", ExpiresAt: iso(r.expires), ViewsTotal: r.total}
	switch {
	case r.end.Valid:
		p.State = r.end.String
	case r.data.Valid:
		p.State = "ready"
	case r.opened.Valid:
		p.State = "opened"
	}
	if r.opened.Valid {
		at := iso(r.opened.Int64)
		p.OpenedAt = &at
	}
	if r.data.Valid {
		p.ViewsLeft = r.left
	}
	if r.salt.Valid && r.data.Valid {
		p.Pass = &passInfo{Salt: r.salt.String, TriesLeft: max(0, maxTries-r.fails)}
	}
	return p
}

func proves(hash sql.NullString, proof string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil || !hash.Valid || proof == "" {
		return false
	}
	sum := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare([]byte(hash.String), []byte(hex.EncodeToString(sum[:]))) == 1
}

func (s *store) find(ctx context.Context, t *sql.Tx, id string) (*row, error) {
	r := &row{}
	err := t.QueryRowContext(ctx, `SELECT proof_hash, data, expires_at, opened_at, views_left, views_total, pass_salt, pass_hash, pass_fails, status_hash, ended
		FROM secrets WHERE id = ? AND expires_at > ?`, id, s.now().UnixMilli()).
		Scan(&r.proofHash, &r.data, &r.expires, &r.opened, &r.left, &r.total, &r.salt, &r.passHash, &r.fails, &r.statusHash, &r.end)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errGone
	}
	return r, err
}

func (s *store) purge(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM secrets WHERE expires_at <= ?", s.now().UnixMilli())
	return err
}

func null(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }

func (s *store) create(ctx context.Context, n newSecret) (id, expiresAt string, err error) {
	if err = s.purge(ctx); err != nil {
		return
	}
	b := make([]byte, 16)
	rand.Read(b)
	id = base64.RawURLEncoding.EncodeToString(b)
	now := s.now()
	until := now.Add(ttls[n.TTL]).UnixMilli()
	err = s.tx(ctx, func(t *sql.Tx) error {
		var rows, texts int
		if err := t.QueryRowContext(ctx, "SELECT COUNT(*), COUNT(data) FROM secrets").Scan(&rows, &texts); err != nil {
			return err
		}
		if rows >= maxRows || texts >= maxTexts {
			return errBusy
		}
		_, err := t.ExecContext(ctx, `INSERT INTO secrets (id, proof_hash, data, created_at, expires_at, views_left, views_total, pass_salt, pass_hash, status_hash)
			VALUES (?,?,?,?,?,?,?,?,?,?)`, id, n.ProofHash, filler+n.Data, now.UnixMilli(), until, n.Views, n.Views, null(n.Salt), null(n.PassHash), null(n.StatusHash))
		return err
	})
	return id, iso(until), err
}

func (s *store) peek(ctx context.Context, id, proof string) (p *peek, err error) {
	err = s.tx(ctx, func(t *sql.Tx) error {
		r, err := s.find(ctx, t, id)
		if err != nil {
			return err
		}
		if !proves(null(r.proofHash), proof) {
			return errBroken
		}
		p = r.view()
		return nil
	})
	return
}

// forget clears what is left of the passphrase once the text is gone
func forget(ctx context.Context, t *sql.Tx, id string) error {
	_, err := t.ExecContext(ctx, "UPDATE secrets SET pass_salt = NULL, pass_hash = NULL WHERE id = ? AND data IS NULL", id)
	return err
}

// open hands the encrypted text out once per view; the last view also clears it.
// Without a text it returns what the link may know, for example that somebody was here before.
func (s *store) open(ctx context.Context, id, proof, check string) (data string, left int, p *peek, err error) {
	wrong := false
	err = s.tx(ctx, func(t *sql.Tx) error {
		r, err := s.find(ctx, t, id)
		if err != nil {
			return err
		}
		if !proves(null(r.proofHash), proof) {
			return errBroken
		}
		if !r.data.Valid || (r.passHash.Valid && check == "") {
			p = r.view()
			return nil
		}
		if r.passHash.Valid && !proves(r.passHash, check) {
			r.fails++
			if r.fails >= maxTries {
				r.data, r.end = sql.NullString{}, null("locked")
				p = r.view()
			} else {
				wrong = true
			}
			if _, err := t.ExecContext(ctx, "UPDATE secrets SET pass_fails = ?, data = ?, ended = ? WHERE id = ?", r.fails, r.data, r.end, id); err != nil {
				return err
			}
			return forget(ctx, t, id)
		}
		data, left = r.data.String[len(filler):], r.left-1
		if left <= 0 {
			r.data = sql.NullString{}
		}
		_, err = t.ExecContext(ctx, "UPDATE secrets SET data = ?, opened_at = COALESCE(opened_at, ?), views_left = ? WHERE id = ?", r.data, s.now().UnixMilli(), left, id)
		if err != nil {
			return err
		}
		return forget(ctx, t, id)
	})
	if err != nil {
		return "", 0, nil, err
	}
	if wrong {
		// reported after the commit: the failed try has to stay counted
		return "", 0, nil, errPass
	}
	return
}

// status sees what happened to the text and, with destroy, deletes it; it can never read it
func (s *store) status(ctx context.Context, id, proof string, destroy bool) (p *peek, err error) {
	err = s.tx(ctx, func(t *sql.Tx) error {
		r, err := s.find(ctx, t, id)
		if err != nil {
			return err
		}
		if !proves(r.statusHash, proof) {
			return errBroken
		}
		if destroy && r.data.Valid {
			r.data, r.end = sql.NullString{}, null("destroyed")
			if _, err := t.ExecContext(ctx, "UPDATE secrets SET data = NULL, ended = 'destroyed' WHERE id = ?", id); err != nil {
				return err
			}
			if err := forget(ctx, t, id); err != nil {
				return err
			}
		}
		p = r.view()
		return nil
	})
	return
}
