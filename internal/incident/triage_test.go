package incident

import (
	"errors"
	"testing"

	"github.com/IUCLabs/autosre/internal/auth"
)

var (
	sys      = auth.System
	llm      = auth.Actor{Name: "investigator", Class: auth.ClassLLM}
	human    = auth.Actor{Name: "sam", Class: auth.ClassHuman}
	approver = auth.Actor{Name: "ben", Class: auth.ClassHuman, Approver: true}
	// fakeApprover is malformed config: approver is only honoured on a human.
	fakeApprover = auth.Actor{Name: "rogue", Class: auth.ClassLLM, Approver: true}
)

// allowed lists every permitted move per actor; every pair not listed must be refused.
var allowed = map[auth.Actor]map[string][]string{
	sys: {
		TriageInvestigating: {TriageNew, TriageNeedsInfo, TriageFixed},
		TriageFixed:         {TriageWillFix},
		TriageClosed:        {TriageFixed, TriageDuplicate},
	},
	llm: {
		TriageInvestigating: {TriageNew, TriageNeedsInfo},
		TriageNeedsInfo:     {TriageInvestigating},
		TriageDuplicate:     {TriageNew, TriageInvestigating, TriageNeedsInfo},
	},
	human: {
		TriageInvestigating: {TriageNew, TriageNeedsInfo, TriageFixed, TriageDuplicate, TriageClosed},
		TriageNeedsInfo:     {TriageInvestigating},
		TriageDuplicate:     {TriageNew, TriageInvestigating, TriageNeedsInfo},
		TriageClosed:        {TriageFixed, TriageDuplicate},
	},
	approver: {
		TriageInvestigating: {TriageNew, TriageNeedsInfo, TriageFixed, TriageWontFix, TriageDuplicate, TriageClosed},
		TriageNeedsInfo:     {TriageInvestigating},
		TriageWillFix:       {TriageNew, TriageInvestigating, TriageNeedsInfo},
		TriageWontFix:       {TriageNew, TriageInvestigating, TriageNeedsInfo},
		TriageDuplicate:     {TriageNew, TriageInvestigating, TriageNeedsInfo},
		TriageFixed:         {TriageWillFix},
		TriageClosed:        {TriageFixed, TriageDuplicate},
	},
	fakeApprover: {
		TriageInvestigating: {TriageNew, TriageNeedsInfo},
		TriageNeedsInfo:     {TriageInvestigating},
		TriageDuplicate:     {TriageNew, TriageInvestigating, TriageNeedsInfo},
	},
}

func TestTransitionTable(t *testing.T) {
	for a, moves := range allowed {
		for _, to := range TriageStates {
			for _, from := range TriageStates {
				if from == to {
					continue
				}
				want := false
				for _, f := range moves[to] {
					want = want || f == from
				}
				err := CheckTransition(from, to, a, "because")
				if want && err != nil {
					t.Errorf("%s (%s): %s -> %s refused: %v", a.Name, a.Class, from, to, err)
				}
				if !want && err == nil {
					t.Errorf("%s (%s): %s -> %s allowed", a.Name, a.Class, from, to)
				}
			}
		}
	}
}

// Decision 9: only a human approver sets will_fix; no other actor, autosre included, ever can.
func TestOnlyApproverSetsWillFixOrWontFix(t *testing.T) {
	for _, to := range []string{TriageWillFix, TriageWontFix} {
		for _, a := range []auth.Actor{sys, llm, human, fakeApprover} {
			if MaySet(a, to) {
				t.Errorf("%s (%s) may set %s", a.Name, a.Class, to)
			}
			if err := CheckTransition(TriageInvestigating, to, a, "r"); !errors.Is(err, ErrForbidden) {
				t.Errorf("%s -> %s by %s: %v, want forbidden", TriageInvestigating, to, a.Name, err)
			}
		}
		if !MaySet(approver, to) {
			t.Errorf("approver may not set %s", to)
		}
	}
}

func TestCheckTransitionErrors(t *testing.T) {
	cases := []struct {
		name     string
		from, to string
		actor    auth.Actor
		reason   string
		want     error
	}{
		{"unknown target", TriageNew, "done", approver, "", ErrUnknownState},
		{"unknown source", "open", TriageInvestigating, approver, "", ErrUnknownState},
		{"nobody sets new", TriageInvestigating, TriageNew, approver, "", ErrForbidden},
		{"llm barred before the state is checked", TriageFixed, TriageWillFix, llm, "", ErrForbidden},
		{"permitted target, wrong source", TriageNew, TriageFixed, approver, "", ErrInvalidTransition},
		{"plain human may not leave will_fix", TriageWillFix, TriageFixed, human, "", ErrForbidden},
		{"approver may mark will_fix fixed", TriageWillFix, TriageFixed, approver, "", nil},
		{"autosre may mark will_fix fixed", TriageWillFix, TriageFixed, sys, "", nil},
		{"will_fix cannot follow wont_fix", TriageWontFix, TriageWillFix, approver, "", ErrInvalidTransition},
		{"llm may not reopen", TriageWontFix, TriageInvestigating, llm, "", ErrForbidden},
		{"plain human may not undo wont_fix", TriageWontFix, TriageInvestigating, human, "", ErrForbidden},
		{"approver may undo wont_fix", TriageWontFix, TriageInvestigating, approver, "", nil},
		{"plain human may reopen closed", TriageClosed, TriageInvestigating, human, "", nil},
		{"wont_fix needs a reason", TriageNew, TriageWontFix, approver, "", ErrReasonRequired},
		{"duplicate needs a reason", TriageNew, TriageDuplicate, llm, "", ErrReasonRequired},
		{"needs_info needs a reason", TriageInvestigating, TriageNeedsInfo, llm, "", ErrReasonRequired},
		{"will_fix needs no reason", TriageNew, TriageWillFix, approver, "", nil},
		{"investigating needs no reason", TriageNew, TriageInvestigating, llm, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := CheckTransition(c.from, c.to, c.actor, c.reason); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}
