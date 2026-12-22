// Package pgfake is a scripted pgx.Tx for unit tests: every statement goes to
// a handler and the transaction lifecycle is recorded, with no database.
package pgfake

import (
	"context"
	"fmt"
	"reflect"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Handler answers one statement with result rows, or an error; for Exec the row count is the rows affected.
type Handler func(sql string, args []any) ([][]any, error)

// DB hands out fake transactions and records what they did.
type DB struct {
	Handler  Handler
	BeginErr error

	mu  sync.Mutex
	log []string
}

// Begin starts a fake top-level transaction.
func (d *DB) Begin(context.Context) (pgx.Tx, error) {
	if d.BeginErr != nil {
		return nil, d.BeginErr
	}
	d.record("begin")
	return &Tx{db: d}, nil
}

// Log returns lifecycle events and statements in order.
func (d *DB) Log() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.log...)
}

func (d *DB) record(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.log = append(d.log, s)
}

func (d *DB) run(sql string, args []any) ([][]any, error) {
	d.record(sql)
	if d.Handler == nil {
		return nil, nil
	}
	return d.Handler(sql, args)
}

// Tx implements the pgx.Tx methods autosre uses; the rest panic via the nil embedded interface.
type Tx struct {
	pgx.Tx
	db     *DB
	nested bool
	closed bool
}

func (t *Tx) Begin(context.Context) (pgx.Tx, error) {
	if t.closed {
		return nil, pgx.ErrTxClosed
	}
	t.db.record("savepoint")
	return &Tx{db: t.db, nested: true}, nil
}

func (t *Tx) Commit(context.Context) error {
	if t.closed {
		return pgx.ErrTxClosed
	}
	t.closed = true
	if t.nested {
		t.db.record("release")
	} else {
		t.db.record("commit")
	}
	return nil
}

func (t *Tx) Rollback(context.Context) error {
	if t.closed {
		return pgx.ErrTxClosed
	}
	t.closed = true
	if t.nested {
		t.db.record("rollback to savepoint")
	} else {
		t.db.record("rollback")
	}
	return nil
}

func (t *Tx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	rows, err := t.db.run(sql, args)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", len(rows))), nil
}

func (t *Tx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := t.db.run(sql, args)
	if err != nil {
		return nil, err
	}
	return &Rows{rows: rows}, nil
}

func (t *Tx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	rows, err := t.db.run(sql, args)
	return Row{rows: rows, err: err}
}

func (t *Tx) SendBatch(_ context.Context, b *pgx.Batch) pgx.BatchResults {
	return &BatchResults{db: t.db, queue: b.QueuedQueries}
}

// Row is a single-row result; no rows scans as pgx.ErrNoRows.
type Row struct {
	rows [][]any
	err  error
}

func (r Row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(r.rows) == 0 {
		return pgx.ErrNoRows
	}
	return assign(r.rows[0], dest)
}

// Rows iterates scripted rows.
type Rows struct {
	pgx.Rows
	rows [][]any
	i    int
	err  error
}

func (r *Rows) Next() bool {
	if r.err != nil || r.i >= len(r.rows) {
		return false
	}
	r.i++
	return true
}

func (r *Rows) Scan(dest ...any) error {
	if err := assign(r.rows[r.i-1], dest); err != nil {
		r.err = err
		return err
	}
	return nil
}

func (r *Rows) Err() error { return r.err }
func (r *Rows) Close()     {}

// BatchResults answers queued statements in order.
type BatchResults struct {
	db    *DB
	queue []*pgx.QueuedQuery
	i     int
}

func (b *BatchResults) next() ([][]any, error) {
	if b.i >= len(b.queue) {
		return nil, fmt.Errorf("pgfake: batch has %d statements", len(b.queue))
	}
	q := b.queue[b.i]
	b.i++
	return b.db.run(q.SQL, q.Arguments)
}

func (b *BatchResults) Exec() (pgconn.CommandTag, error) {
	_, err := b.next()
	return pgconn.CommandTag{}, err
}

func (b *BatchResults) Query() (pgx.Rows, error) {
	rows, err := b.next()
	if err != nil {
		return nil, err
	}
	return &Rows{rows: rows}, nil
}

func (b *BatchResults) QueryRow() pgx.Row {
	rows, err := b.next()
	return Row{rows: rows, err: err}
}

func (b *BatchResults) Close() error { return nil }

// assign copies row values into scan destinations; nil leaves the zero value, as SQL NULL does for pointer targets.
func assign(row []any, dest []any) error {
	if len(row) != len(dest) {
		return fmt.Errorf("pgfake: row has %d columns, scan wants %d", len(row), len(dest))
	}
	for i, v := range row {
		d := reflect.ValueOf(dest[i])
		if d.Kind() != reflect.Pointer || d.IsNil() {
			return fmt.Errorf("pgfake: dest %d is not a pointer", i)
		}
		target := d.Elem()
		if v == nil {
			target.SetZero()
			continue
		}
		val := reflect.ValueOf(v)
		switch {
		case val.Type().AssignableTo(target.Type()):
			target.Set(val)
		case target.Kind() == reflect.Pointer && val.Type().AssignableTo(target.Type().Elem()):
			p := reflect.New(target.Type().Elem())
			p.Elem().Set(val)
			target.Set(p)
		default:
			return fmt.Errorf("pgfake: column %d is %s, dest is %s", i, val.Type(), target.Type())
		}
	}
	return nil
}
