package incident

import (
	"errors"
	"slices"

	"github.com/IUCLabs/autosre/internal/auth"
)

// Triage states; an incident is open until it is closed.
const (
	TriageNew           = "new"
	TriageInvestigating = "investigating"
	TriageNeedsInfo     = "needs_info"
	TriageWillFix       = "will_fix"
	TriageWontFix       = "wont_fix"
	TriageDuplicate     = "duplicate"
	TriageFixed         = "fixed"
	TriageClosed        = "closed"
)

// TriageStates lists every state in lifecycle order.
var TriageStates = []string{TriageNew, TriageInvestigating, TriageNeedsInfo, TriageWillFix, TriageWontFix, TriageDuplicate, TriageFixed, TriageClosed}

var (
	ErrUnknownState      = errors.New("unknown triage state")
	ErrInvalidTransition = errors.New("transition is not allowed from the current state")
	ErrForbidden         = errors.New("actor may not make this transition")
	ErrReasonRequired    = errors.New("this transition requires a reason")
)

type rule struct {
	from     []string
	who      []auth.Class
	approver bool
}

var (
	undecided = []string{TriageNew, TriageInvestigating, TriageNeedsInfo}
	anyone    = []auth.Class{auth.ClassSystem, auth.ClassLLM, auth.ClassHuman}
	agents    = []auth.Class{auth.ClassLLM, auth.ClassHuman}
	people    = []auth.Class{auth.ClassHuman}
	mechanics = []auth.Class{auth.ClassSystem, auth.ClassHuman}
	system    = []auth.Class{auth.ClassSystem}
)

// transitions is the state table: the LLM only makes moves with no outward effect, and a person moving into or out of
// will_fix or wont_fix must be an approver; autosre may still move will_fix to fixed when the fix merges.
var transitions = map[string][]rule{
	TriageInvestigating: {
		{from: []string{TriageNew, TriageNeedsInfo}, who: anyone},
		{from: []string{TriageFixed}, who: mechanics},
		{from: []string{TriageDuplicate, TriageClosed}, who: people},
		{from: []string{TriageWontFix}, who: people, approver: true},
	},
	TriageNeedsInfo: {{from: []string{TriageInvestigating}, who: agents}},
	TriageWillFix:   {{from: undecided, who: people, approver: true}},
	TriageWontFix:   {{from: undecided, who: people, approver: true}},
	TriageDuplicate: {{from: undecided, who: agents}},
	TriageFixed: {
		{from: []string{TriageWillFix}, who: system},
		{from: []string{TriageWillFix}, who: people, approver: true},
	},
	TriageClosed: {{from: []string{TriageFixed, TriageDuplicate}, who: mechanics}},
}

var needsReason = []string{TriageWontFix, TriageDuplicate, TriageNeedsInfo}

// ValidState reports whether s is a triage state.
func ValidState(s string) bool { return slices.Contains(TriageStates, s) }

// ReasonRequired reports whether moving to state needs a reason.
func ReasonRequired(state string) bool { return slices.Contains(needsReason, state) }

func (r rule) permits(a auth.Actor) bool {
	return slices.Contains(r.who, a.Class) && (!r.approver || a.Approver && a.Class == auth.ClassHuman)
}

// MaySet reports whether a may move any incident to state, from whatever state allows it.
func MaySet(a auth.Actor, state string) bool {
	for _, r := range transitions[state] {
		if r.permits(a) {
			return true
		}
	}
	return false
}

// CheckTransition decides whether a may move an incident from one state to another; an actor barred from the target state gets ErrForbidden whatever the current state.
func CheckTransition(from, to string, a auth.Actor, reason string) error {
	if !ValidState(from) || !ValidState(to) {
		return ErrUnknownState
	}
	if !MaySet(a, to) {
		return ErrForbidden
	}
	if reason == "" && ReasonRequired(to) {
		return ErrReasonRequired
	}
	reachable := false
	for _, r := range transitions[to] {
		if slices.Contains(r.from, from) {
			if r.permits(a) {
				return nil
			}
			reachable = true
		}
	}
	if reachable {
		return ErrForbidden
	}
	return ErrInvalidTransition
}
