// Package dbread bounds API reads on the pool they share with the processor, triage and the issue writer: each read has
// a deadline the server enforces too, and a gate caps how many hold a connection at once.
package dbread

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Defaults for a read.
const (
	DefaultTimeout = 5 * time.Second
	DefaultSlots   = 2
)

// ErrBusy means every read slot stayed taken until the read's deadline.
var ErrBusy = errors.New("read capacity exhausted")

// ReadOnlySQL makes a read one snapshot that cannot write; it must be the transaction's first statement.
const ReadOnlySQL = `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`

// TimeoutSQL is SET LOCAL statement_timeout with a bind parameter, in milliseconds.
const TimeoutSQL = `SELECT set_config('statement_timeout', $1, true)`

// Begin makes tx a read-only snapshot whose statements the server cancels at ctx's deadline, or after DefaultTimeout without one.
func Begin(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, ReadOnlySQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, TimeoutSQL, strconv.FormatInt(StatementTimeout(ctx).Milliseconds(), 10))
	return err
}

// StatementTimeout is what remains of ctx's deadline, at least a millisecond, or DefaultTimeout without one.
func StatementTimeout(ctx context.Context) time.Duration {
	d, ok := ctx.Deadline()
	if !ok {
		return DefaultTimeout
	}
	return max(time.Until(d), time.Millisecond)
}

// TimedOut reports whether err is a read that ran out of time or slots, rather than a store failure.
func TimedOut(err error) bool {
	var pg *pgconn.PgError
	return errors.Is(err, ErrBusy) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &pg) && pg.Code == "57014")
}

// Gate caps concurrent reads below the pool size so reads can never take every connection.
type Gate struct {
	slots   chan struct{}
	timeout time.Duration
}

// NewGate allows slots concurrent reads of at most timeout each; non-positive values take the defaults.
func NewGate(slots int, timeout time.Duration) *Gate {
	if slots <= 0 {
		slots = DefaultSlots
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Gate{slots: make(chan struct{}, slots), timeout: timeout}
}

// Enter waits for a slot until the read's deadline, which the returned context carries; call done when the read ends.
func (g *Gate) Enter(ctx context.Context) (context.Context, func(), error) {
	rctx, cancel := context.WithTimeout(ctx, g.timeout)
	select {
	case g.slots <- struct{}{}:
		return rctx, func() { <-g.slots; cancel() }, nil
	case <-rctx.Done():
		err := rctx.Err()
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			err = ErrBusy
		}
		return ctx, func() {}, err
	}
}
