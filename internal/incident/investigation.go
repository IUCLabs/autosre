package incident

import (
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
)

// Event kinds; a triage event is a transition, the rest (queue being a move in the agent queue) are recorded in whatever state the incident is in.
const (
	EventTriage         = "triage"
	EventRun            = "run"
	EventFinding        = "finding"
	EventRecommendation = "recommendation"
	EventQueue          = "queue"
)

// Run statuses; queued and running are open, succeeded and failed are final.
const (
	RunQueued    = "queued"
	RunRunning   = "running"
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
)

// RunStatuses lists every run status in lifecycle order.
var RunStatuses = []string{RunQueued, RunRunning, RunSucceeded, RunFailed}

// FindingKinds are what a finding may say about an incident.
var FindingKinds = []string{"observation", "hypothesis", "cause", "impact", "mitigation"}

// EvidenceTypes name what an evidence ref points at: an investigator tool's query, a kube object, another incident or a link.
var EvidenceTypes = []string{"metrics", "logs", "kube", "incident", "link"}

// RecommendableStates are the triage states a recommendation may propose; a person still makes the move.
var RecommendableStates = []string{TriageNeedsInfo, TriageWillFix, TriageWontFix, TriageDuplicate}

// Confidences grade a recommendation.
var Confidences = []string{"low", "medium", "high"}

// Per-incident caps on llm writes, counted over llm rows only, so a looping investigator can neither grow a detail read without bound nor lock people out.
const (
	MaxRuns     = 50
	MaxFindings = 200
)

// RunIDRE is a Kubernetes object name, the shape a run's Job or CR name has.
var RunIDRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var (
	// ErrRunNotFound means a finding or recommendation named a run the incident does not have.
	ErrRunNotFound = errors.New("run_id names no run of this incident")
	// ErrRunOwner means a run is written to by an actor other than the one that started it.
	ErrRunOwner = errors.New("run belongs to another actor")
	// ErrRunExists means autosre queued a run for an llm on an incident that already has a run, or used up MaxAutoAttempts.
	ErrRunExists = errors.New("incident already has a run")
	// ErrRunFinished means a run already succeeded or failed.
	ErrRunFinished = errors.New("run has finished")
	// ErrRunStatus means the status cannot follow the run's current one.
	ErrRunStatus = errors.New("run status cannot move backwards or start finished")
	// ErrRecommended means the run already made its recommendation.
	ErrRecommended = errors.New("run already has a recommendation")
	// ErrTooMany means the incident holds MaxRuns llm runs or MaxFindings llm findings.
	ErrTooMany = errors.New("incident has the maximum number of llm runs or findings")
	// ErrActorClass means the actor's class may not write investigation results.
	ErrActorClass = errors.New("only llm and human actors may write investigation results")
	// ErrRunRequired means an llm wrote a finding outside any run.
	ErrRunRequired = errors.New("run_id is required for an llm actor")
)

// Evidence points at what supports a finding; Ref is a query, object, incident ref or link, shown as text.
type Evidence struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

// Run is one investigation of an incident.
type Run struct {
	RunID      string `json:"run_id"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	Actor      string `json:"actor"`
	ActorClass string `json:"actor_class"`
	Via        string `json:"via,omitempty"`
	// Subject is the OIDC sub of a person who started the run through a delegate; it decides who may write to the run.
	Subject   string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// HasTranscript says whether the run stored a session transcript; the text is only served by the transcript endpoint.
	HasTranscript bool `json:"has_transcript"`
}

// Finding is one thing an investigator found; RunID is empty for a person's finding outside a run, and an llm's always has one.
type Finding struct {
	RunID      string     `json:"run_id,omitempty"`
	Kind       string     `json:"kind"`
	Text       string     `json:"text"`
	Evidence   []Evidence `json:"evidence"`
	Actor      string     `json:"actor"`
	ActorClass string     `json:"actor_class"`
	Via        string     `json:"via,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Recommendation is a run's proposed triage state; it never moves the incident.
type Recommendation struct {
	RunID       string    `json:"run_id"`
	State       string    `json:"state"`
	DuplicateOf string    `json:"duplicate_of,omitempty"`
	Rationale   string    `json:"rationale"`
	Confidence  string    `json:"confidence"`
	Actor       string    `json:"actor"`
	ActorClass  string    `json:"actor_class"`
	Via         string    `json:"via,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// RunUpdate starts a run or moves it on.
type RunUpdate struct {
	Ref    string
	RunID  string
	Status string
	Error  string
	Actor  auth.Actor
	// For is the llm actor autosre queues a new run for: the run is For's to move, the event is Actor's.
	For auth.Actor
}

// NewFinding adds a finding to an incident, under a run when RunID is set.
type NewFinding struct {
	Ref      string
	RunID    string
	Kind     string
	Text     string
	Evidence []Evidence
	Actor    auth.Actor
}

// NewRecommendation records a run's recommendation.
type NewRecommendation struct {
	Ref         string
	RunID       string
	State       string
	DuplicateOf string
	Rationale   string
	Confidence  string
	Actor       auth.Actor
}

// MayInvestigate reports whether a may write runs, findings and recommendations; a delegate arrives here as its human.
func MayInvestigate(a auth.Actor) bool { return a.Class == auth.ClassLLM || a.Class == auth.ClassHuman }

// MayFailRun reports whether a may move another actor's open run to status: autosre or any person may fail a run whose owner died.
func MayFailRun(a auth.Actor, status string) bool {
	return (a.Class == auth.ClassSystem || a.Class == auth.ClassHuman) && status == RunFailed
}

// MayQueueFor reports whether a may start a queued run owned by owner: autosre queues runs for an llm, which then moves them.
func MayQueueFor(a, owner auth.Actor, status string) bool {
	return a.Class == auth.ClassSystem && owner.Class == auth.ClassLLM && owner.Via == "" && owner.Subject == "" && status == RunQueued
}

// RunFinished reports whether status is final.
func RunFinished(status string) bool { return status == RunSucceeded || status == RunFailed }

// CheckRunStatus decides whether a run in from (empty when it does not exist yet) may move to to; a repeat changes nothing.
func CheckRunStatus(from, to string) (changed bool, err error) {
	switch {
	case !slices.Contains(RunStatuses, to):
		return false, ErrRunStatus
	case from == "":
		if RunFinished(to) {
			return false, ErrRunStatus
		}
		return true, nil
	case from == to:
		return false, nil
	case RunFinished(from):
		return false, ErrRunFinished
	case slices.Index(RunStatuses, to) < slices.Index(RunStatuses, from):
		return false, ErrRunStatus
	}
	return true, nil
}

// OwnsRun reports whether a is the actor that started the run; a person through a delegate matches on subject too.
func OwnsRun(r Run, a auth.Actor) bool {
	return r.Actor == a.Name && r.ActorClass == string(a.Class) && r.Subject == a.Subject
}
