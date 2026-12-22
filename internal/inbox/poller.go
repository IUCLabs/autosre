package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxPollBody caps one /api/v2/alerts/groups response so a misbehaving target cannot exhaust memory.
const maxPollBody = 32 << 20

// PollerOptions configures a Poller.
type PollerOptions struct {
	URLs     []string
	Interval time.Duration
	Timeout  time.Duration
	Receiver string
	Store    Store
	Metrics  *Metrics
	Log      *slog.Logger
	Client   *http.Client
}

// Poller repairs webhook gaps by reading active alerts from each Alertmanager.
type Poller struct {
	targets  []string
	interval time.Duration
	timeout  time.Duration
	store    Store
	metrics  *Metrics
	log      *slog.Logger
	client   *http.Client
}

// NewPoller builds a Poller; it does nothing until Run.
func NewPoller(opts PollerOptions) (*Poller, error) {
	if opts.Store == nil || opts.Metrics == nil {
		return nil, errors.New("poller needs a store and metrics")
	}
	if opts.Interval <= 0 || opts.Timeout <= 0 {
		return nil, errors.New("poller interval and timeout must be positive")
	}
	targets := make([]string, 0, len(opts.URLs))
	for i, raw := range opts.URLs {
		t, err := alertsURL(raw, opts.Receiver)
		if err != nil {
			return nil, fmt.Errorf("alertmanager url %d: %w", i, err)
		}
		targets = append(targets, t)
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{}
	}
	p := &Poller{
		targets:  targets,
		interval: opts.Interval,
		timeout:  opts.Timeout,
		store:    opts.Store,
		metrics:  opts.Metrics,
		log:      log,
		client:   client,
	}
	for i := range targets {
		opts.Metrics.pollErrors.WithLabelValues(strconv.Itoa(i))
		opts.Metrics.pollLastSuccess.WithLabelValues(strconv.Itoa(i))
	}
	return p, nil
}

// alertsURL asks only for alerts Alertmanager would notify, matching what the webhook sees;
// only the groups endpoint honours muted, as /api/v2/alerts ignores time intervals.
func alertsURL(base, receiver string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("must be an http(s) base URL")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v2/alerts/groups"
	q := url.Values{}
	q.Set("silenced", "false")
	q.Set("inhibited", "false")
	q.Set("muted", "false")
	if receiver != "" {
		q.Set("receiver", receiver)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Run polls immediately and then every interval until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	if len(p.targets) == 0 {
		return
	}
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		p.PollOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// PollOnce polls every target once; a failing target is logged and counted, never fatal.
func (p *Poller) PollOnce(ctx context.Context) {
	for i, target := range p.targets {
		if ctx.Err() != nil {
			return
		}
		idx := strconv.Itoa(i)
		alerts, err := p.fetch(ctx, i, target)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.metrics.pollErrors.WithLabelValues(idx).Inc()
			p.log.Warn("alertmanager poll failed", "target", i)
			p.log.Debug("alertmanager poll error", "target", i, "url", target, "err", err)
			continue
		}
		var res Result
		if len(alerts) > 0 {
			res, err = p.put(ctx, alerts)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				p.log.Warn("inbox store failed", "source", SourcePoll, "target", i, "alerts", len(alerts))
				p.log.Debug("inbox store error", "target", i, "err", err)
				continue
			}
		}
		p.metrics.pollLastSuccess.WithLabelValues(idx).SetToCurrentTime()
		if res.Stored > 0 {
			p.log.Info("stored alerts first seen by poll", "target", i, "stored", res.Stored)
		}
	}
}

// put bounds the write like the fetch, so a stalled database cannot hold up the remaining targets.
func (p *Poller) put(ctx context.Context, alerts []Alert) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	return p.metrics.put(ctx, p.store, SourcePoll, alerts)
}

func (p *Poller) fetch(ctx context.Context, i int, target string) ([]Alert, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPollBody))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPollBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPollBody {
		return nil, errors.New("response exceeds size limit")
	}
	alerts, skipped, err := parseAlertGroups(body)
	if skipped > 0 {
		p.metrics.skipped.WithLabelValues(string(SourcePoll)).Add(float64(skipped))
		p.log.Warn("alertmanager poll skipped malformed alerts", "target", i, "skipped", skipped)
	}
	return alerts, err
}

// parseAlertGroups flattens api/v2 alertGroups, keeping each fingerprint once since an alert routed to several receivers appears in several groups.
// The API omits resolved alerts, so all are firing; malformed entries are skipped so one bad alert cannot block gap repair for the rest.
func parseAlertGroups(body []byte) ([]Alert, int, error) {
	var groups []struct {
		Alerts []json.RawMessage `json:"alerts"`
	}
	if err := json.Unmarshal(body, &groups); err != nil {
		return nil, 0, errors.New("response is not a JSON array of alert groups")
	}
	var out []Alert
	seen := map[string]bool{}
	skipped := 0
	for _, g := range groups {
		for _, raw := range g.Alerts {
			a, err := parseGettableAlert(raw)
			if err != nil {
				skipped++
				continue
			}
			if seen[a.Fingerprint] {
				continue
			}
			seen[a.Fingerprint] = true
			out = append(out, a)
		}
	}
	return out, skipped, nil
}

func parseGettableAlert(raw json.RawMessage) (Alert, error) {
	var aj alertJSON
	if err := json.Unmarshal(raw, &aj); err != nil {
		return Alert{}, err
	}
	return aj.toAlert(StatusFiring, raw)
}
