// Package inbox durably records Alertmanager alerts received by webhook or
// recovered by polling, idempotently per firing episode.
package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Source records how an alert first reached the inbox.
type Source string

const (
	SourceWebhook Source = "webhook"
	SourcePoll    Source = "poll"
)

const (
	StatusFiring   = "firing"
	StatusResolved = "resolved"
)

// Alert is one Alertmanager alert normalised from either intake path.
type Alert struct {
	Fingerprint  string
	Status       string
	StartsAt     time.Time
	EndsAt       *time.Time
	Labels       map[string]string
	Annotations  map[string]string
	GeneratorURL string
	Raw          json.RawMessage
}

// Key is the inbox idempotency key.
type Key struct {
	Fingerprint string
	Status      string
	StartsAt    time.Time
}

// keyPrecision matches the v2 API, which renders times in milliseconds while the webhook sends nanoseconds.
const keyPrecision = time.Millisecond

// Key returns the idempotency key; StartsAt is truncated so webhook and poll copies agree.
func (a Alert) Key() Key {
	return Key{Fingerprint: a.Fingerprint, Status: a.Status, StartsAt: a.StartsAt.UTC().Truncate(keyPrecision)}
}

// Result counts how a batch landed in the store.
type Result struct {
	Stored    int
	Duplicate int
}

// Store persists alerts; Put returns only after the whole batch is durable.
type Store interface {
	Put(ctx context.Context, src Source, alerts []Alert) (Result, error)
}

// alertJSON is the subset of fields shared by the webhook (template.Alert) and v2 API (gettableAlert) shapes.
type alertJSON struct {
	Fingerprint  string            `json:"fingerprint"`
	Status       json.RawMessage   `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt"`
	GeneratorURL string            `json:"generatorURL"`
}

const maxFingerprintLen = 64

// errUnstorable marks an alert Alertmanager accepts but Postgres cannot store, so callers skip it instead of failing the batch.
var errUnstorable = errors.New("alert contains a NUL character, which Postgres text and jsonb reject")

func (a alertJSON) toAlert(status string, raw json.RawMessage) (Alert, error) {
	if err := validFingerprint(a.Fingerprint); err != nil {
		return Alert{}, err
	}
	if status != StatusFiring && status != StatusResolved {
		return Alert{}, fmt.Errorf("status must be firing or resolved")
	}
	if a.StartsAt.IsZero() {
		return Alert{}, errors.New("startsAt is missing")
	}
	if len(a.Labels) == 0 {
		return Alert{}, errors.New("labels are empty")
	}
	if hasEscapedNUL(raw) {
		return Alert{}, errUnstorable
	}
	out := Alert{
		Fingerprint:  a.Fingerprint,
		Status:       status,
		StartsAt:     a.StartsAt,
		Labels:       a.Labels,
		Annotations:  a.Annotations,
		GeneratorURL: a.GeneratorURL,
		Raw:          raw,
	}
	if out.Annotations == nil {
		out.Annotations = map[string]string{}
	}
	// Firing endsAt is only a provisional expiry; Alertmanager zeroes it in webhook notifications.
	if status == StatusResolved && !a.EndsAt.IsZero() {
		e := a.EndsAt
		out.EndsAt = &e
	}
	return out, nil
}

func validFingerprint(fp string) error {
	if fp == "" || len(fp) > maxFingerprintLen {
		return errors.New("fingerprint must be 1 to 64 hex characters")
	}
	for _, c := range fp {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errors.New("fingerprint must be 1 to 64 hex characters")
		}
	}
	return nil
}

// hasEscapedNUL reports a \u0000 escape in valid JSON; raw covers labels, annotations and generatorURL too.
func hasEscapedNUL(raw []byte) bool {
	for i := 0; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		if raw[i+1] == 'u' && i+6 <= len(raw) && string(raw[i+2:i+6]) == "0000" {
			return true
		}
		i++
	}
	return false
}
