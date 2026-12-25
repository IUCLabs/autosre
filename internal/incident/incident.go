// Package incident folds inbox alert rows into incidents, one open (not
// closed) incident per fingerprint, and holds the incident triage rules.
package incident

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// Alert status, stored in incidents.state; it is independent of the triage state.
const (
	StateOpen     = "open"
	StateResolved = "resolved"

	statusFiring   = "firing"
	statusResolved = "resolved"
)

// Incident is one row of the incidents table.
type Incident struct {
	ID              int64
	Fingerprint     string
	State           string
	Labels          map[string]string
	Annotations     map[string]string
	FirstStartsAt   time.Time
	EpisodeStartsAt time.Time
	ResolvedAt      *time.Time
	ReopenCount     int
	TriageState     string
	WontFixRefires  int
}

// Event is one unprocessed inbox row.
type Event struct {
	InboxID     int64
	Fingerprint string
	Status      string
	StartsAt    time.Time
	EndsAt      *time.Time
	Labels      map[string]string
	Annotations map[string]string
}

// Outcome says what an event did to the fingerprint's latest incident.
type Outcome int

const (
	// Ignored events are older than the incident's state, such as a late firing for an already resolved episode.
	Ignored Outcome = iota
	// Attached events belong to the firing incident and leave it firing.
	Attached
	Opened
	Reopened
	Resolved
	// OpenedResolved records an episode whose resolve arrived with no incident to resolve.
	OpenedResolved
	// ReopenedResolved folds an unseen episode that both fired and resolved into the open incident.
	ReopenedResolved
	// RefiredWontFix is a new firing episode on a resolved wont_fix incident; it is counted on the incident, not as a reopen.
	RefiredWontFix
	// RefiredWontFixResolved folds an unseen episode that both fired and resolved into a wont_fix incident.
	RefiredWontFixResolved
)

func (o Outcome) String() string {
	switch o {
	case Attached:
		return "attached"
	case Opened:
		return "opened"
	case Reopened:
		return "reopened"
	case Resolved:
		return "resolved"
	case OpenedResolved:
		return "opened_resolved"
	case ReopenedResolved:
		return "reopened_resolved"
	case RefiredWontFix:
		return "refired_wont_fix"
	case RefiredWontFixResolved:
		return "refired_wont_fix_resolved"
	default:
		return "ignored"
	}
}

// Apply returns the incident after ev and what happened; cur is the fingerprint's latest incident or nil.
// It returns cur itself when nothing changed and an incident with ID 0 when one must be created; cur is never modified.
// Until cur is closed every new episode attaches to it; once closed, a new episode opens a new incident.
// A duplicate incident must be closed, and a closed one still firing resolved, by the caller before a new episode is applied
// (see SupersededBy and Unresolved).
func Apply(cur *Incident, ev Event, now time.Time) (*Incident, Outcome) {
	if ev.Status == statusFiring {
		return applyFiring(cur, ev)
	}
	return applyResolved(cur, ev, now)
}

func applyFiring(cur *Incident, ev Event) (*Incident, Outcome) {
	switch {
	case cur == nil:
		return newIncident(ev, StateOpen, nil), Opened
	case cur.State == StateOpen && !cur.Closed():
		if !ev.StartsAt.After(cur.EpisodeStartsAt) {
			return cur, Attached
		}
		next := cur.clone()
		next.EpisodeStartsAt = ev.StartsAt
		next.setAlert(ev)
		if next.refired() {
			return next, RefiredWontFix
		}
		return next, Attached
	case !ev.StartsAt.After(cur.EpisodeStartsAt):
		return cur, Ignored
	case !cur.Closed():
		next := cur.clone()
		next.State = StateOpen
		next.ResolvedAt = nil
		next.EpisodeStartsAt = ev.StartsAt
		next.setAlert(ev)
		if next.refired() {
			return next, RefiredWontFix
		}
		next.ReopenCount++
		return next, Reopened
	default:
		return newIncident(ev, StateOpen, nil), Opened
	}
}

func applyResolved(cur *Incident, ev Event, now time.Time) (*Incident, Outcome) {
	end := now.UTC()
	if ev.EndsAt != nil {
		end = ev.EndsAt.UTC()
	}
	switch {
	case cur == nil:
		return newIncident(ev, StateResolved, &end), OpenedResolved
	case ev.StartsAt.Before(cur.EpisodeStartsAt):
		return cur, Ignored
	case cur.State == StateOpen && (!cur.Closed() || !ev.StartsAt.After(cur.EpisodeStartsAt)):
		next := cur.clone()
		next.State = StateResolved
		next.ResolvedAt = &end
		if !ev.StartsAt.After(cur.EpisodeStartsAt) {
			return next, Resolved
		}
		next.EpisodeStartsAt = ev.StartsAt
		next.setAlert(ev)
		if next.refired() {
			return next, RefiredWontFixResolved
		}
		return next, Resolved
	case !ev.StartsAt.After(cur.EpisodeStartsAt):
		return cur, Ignored
	case !cur.Closed():
		next := cur.clone()
		next.State = StateResolved
		next.ResolvedAt = &end
		next.EpisodeStartsAt = ev.StartsAt
		next.setAlert(ev)
		if next.refired() {
			return next, RefiredWontFixResolved
		}
		next.ReopenCount++
		return next, ReopenedResolved
	default:
		return newIncident(ev, StateResolved, &end), OpenedResolved
	}
}

// Closed reports whether the incident is out of triage, so a new episode needs a new incident.
func (i *Incident) Closed() bool { return i.TriageState == TriageClosed }

// SupersededBy reports whether ev starts a new episode on a duplicate incident; a duplicate takes no new episodes,
// so it is closed and the episode opens a new incident instead of the LLM's duplicate call absorbing every later refire.
func (i *Incident) SupersededBy(ev Event) bool {
	return i.TriageState == TriageDuplicate && ev.StartsAt.After(i.EpisodeStartsAt)
}

// RefiresFixed reports whether ev starts a new episode on a fixed incident; the fix did not hold, so the caller moves it
// back to investigating before applying ev.
func (i *Incident) RefiresFixed(ev Event) bool {
	return i.TriageState == TriageFixed && ev.StartsAt.After(i.EpisodeStartsAt)
}

// Unresolved reports whether ev starts a new episode while the closed incident is still firing; that incident's resolve
// would be ignored once the new episode has its own incident, so the caller resolves it at ev's start first.
func (i *Incident) Unresolved(ev Event) bool {
	return i.Closed() && i.State == StateOpen && ev.StartsAt.After(i.EpisodeStartsAt)
}

// resolvedAt returns a copy resolved at t.
func (i *Incident) resolvedAt(t time.Time) *Incident {
	next := i.clone()
	next.State, next.ResolvedAt = StateResolved, &t
	return next
}

// refired counts a new episode on a wont_fix incident, which raises nothing but is kept for review.
func (i *Incident) refired() bool {
	if i.TriageState != TriageWontFix {
		return false
	}
	i.WontFixRefires++
	return true
}

func newIncident(ev Event, state string, resolvedAt *time.Time) *Incident {
	inc := &Incident{
		Fingerprint:     ev.Fingerprint,
		State:           state,
		TriageState:     TriageNew,
		FirstStartsAt:   ev.StartsAt,
		EpisodeStartsAt: ev.StartsAt,
		ResolvedAt:      resolvedAt,
	}
	inc.setAlert(ev)
	return inc
}

func (i *Incident) setAlert(ev Event) {
	i.Labels = maps.Clone(ev.Labels)
	i.Annotations = maps.Clone(ev.Annotations)
}

func (i *Incident) clone() *Incident {
	c := *i
	if i.ResolvedAt != nil {
		r := *i.ResolvedAt
		c.ResolvedAt = &r
	}
	return &c
}

// sortEvents orders one fingerprint's events by episode, firing before resolved, so a batch replays in alert time not arrival order.
func sortEvents(evs []Event) {
	slices.SortStableFunc(evs, func(a, b Event) int {
		return cmp.Or(
			a.StartsAt.Compare(b.StartsAt),
			cmp.Compare(statusRank(a.Status), statusRank(b.Status)),
			cmp.Compare(a.InboxID, b.InboxID),
		)
	})
}

func statusRank(s string) int {
	if s == statusFiring {
		return 0
	}
	return 1
}

// groupByFingerprint splits a claimed batch per fingerprint, in lock-key order so two replicas always take advisory locks in the same order even when keys collide.
func groupByFingerprint(evs []Event) [][]Event {
	byFP := map[string][]Event{}
	for _, ev := range evs {
		byFP[ev.Fingerprint] = append(byFP[ev.Fingerprint], ev)
	}
	fps := slices.SortedFunc(maps.Keys(byFP), func(a, b string) int {
		return cmp.Or(cmp.Compare(lockKey(a), lockKey(b)), cmp.Compare(a, b))
	})
	out := make([][]Event, 0, len(fps))
	for _, fp := range fps {
		g := byFP[fp]
		sortEvents(g)
		out = append(out, g)
	}
	return out
}
