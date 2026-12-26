package incident

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/issue"
)

func viewRefs(views []View) []string {
	out := []string{}
	for _, v := range views {
		out = append(out, v.Ref)
	}
	return out
}

func issueRefs(rows []issue.Summary) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Ref)
	}
	return out
}

func setAlert(t *testing.T, db *pgxpool.Pool, id int64, labels, annotations string) {
	t.Helper()
	exec(t, db, `UPDATE incidents SET labels = $2::jsonb, annotations = $3::jsonb WHERE id = $1`, id, labels, annotations)
}

func TestIntegrationRead(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	human := auth.Actor{Name: "sam", Class: auth.ClassHuman}
	approver := auth.Actor{Name: "ben", Class: auth.ClassHuman, Approver: true}
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	t.Run("detail shows the timeline oldest first and links both ways, and writes nothing", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s := NewTriageStore(db)
		const ref, other = "inc-0000000000000a01", "inc-0000000000000a02"
		id := seed(t, db, "fp-a", StateOpen, start, nil, ref)
		seed(t, db, "fp-b", StateOpen, start, nil, other)
		if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: TriageInvestigating, Actor: human}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: other, To: TriageDuplicate, Reason: "same disk", DuplicateOf: ref, Actor: human}); err != nil {
			t.Fatal(err)
		}
		before := snapshot(t, db)
		d, err := s.Get(ctx, ref, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range d.Events {
			got = append(got, e.From+"->"+e.To+" "+e.Actor)
		}
		if want := []string{"->new autosre", "new->investigating sam"}; !reflect.DeepEqual(got, want) || d.EventsTruncated {
			t.Fatalf("events = %v", got)
		}
		if len(d.Links) != 1 || d.Links[0].Kind != LinkDuplicateOf || d.Links[0].Direction != LinkInbound || d.Links[0].Ref != other {
			t.Fatalf("links = %+v", d.Links)
		}
		if d.ID != id || d.TriageState != TriageInvestigating || !d.FirstStartsAt.Equal(start) {
			t.Fatalf("view = %+v", d.View)
		}
		if !reflect.DeepEqual(snapshot(t, db), before) {
			t.Fatal("a detail read changed incidents or events")
		}
		if _, err := s.Get(ctx, "inc-0000000000000fff", nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown ref: %v", err)
		}
	})

	t.Run("search matches label and annotation values, the reason and the ref, literally and case-insensitively", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s := NewTriageStore(db)
		const disk, crash, pct, quiet = "inc-0000000000000b01", "inc-0000000000000b02", "inc-0000000000000b03", "inc-0000000000000b04"
		setAlert(t, db, seed(t, db, "fp-1", StateOpen, start, nil, disk), `{"alertname":"NodeDiskFull","namespace":"ceph"}`, `{"summary":"Disk almost full"}`)
		setAlert(t, db, seed(t, db, "fp-2", StateOpen, start, nil, crash), `{"alertname":"KubePodCrashLooping","namespace":"ceph"}`, `{"sre_public_summary":"pod restarts"}`)
		setAlert(t, db, seed(t, db, "fp-3", StateOpen, start, nil, pct), `{"alertname":"CPUHigh"}`, `{"summary":"cpu at 100%"}`)
		seed(t, db, "fp-4", StateOpen, start, nil, quiet)
		if _, _, err := s.Triage(ctx, Transition{Ref: quiet, To: TriageWontFix, Reason: "Known flake in the exporter", Actor: approver}); err != nil {
			t.Fatal(err)
		}
		list := func(f Filter) []string {
			t.Helper()
			f.Limit, f.Now = 10, time.Now()
			views, err := s.List(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			return viewRefs(views)
		}
		for q, want := range map[string][]string{
			"diskfull":  {disk},
			"DISK":      {disk},
			"restarts":  {crash},
			"ceph":      {crash, disk},
			"100%":      {pct},
			"%":         {pct},
			"_":         {},
			"flake":     {quiet},
			disk:        {disk},
			"alertname": {},
		} {
			if got := list(Filter{Query: q}); !reflect.DeepEqual(got, want) {
				t.Errorf("q=%q: %v, want %v", q, got, want)
			}
		}
		if got := list(Filter{Labels: map[string]string{"namespace": "ceph", "alertname": "NodeDiskFull"}}); !reflect.DeepEqual(got, []string{disk}) {
			t.Errorf("labels: %v", got)
		}
		if got := list(Filter{Labels: map[string]string{"namespace": "Ceph"}}); len(got) != 0 {
			t.Errorf("label values match exactly: %v", got)
		}
		if got := list(Filter{Query: "ceph", States: []string{TriageNew}, Labels: map[string]string{"alertname": "KubePodCrashLooping"}}); !reflect.DeepEqual(got, []string{crash}) {
			t.Errorf("combined: %v", got)
		}
		page, err := s.List(ctx, Filter{Query: "ceph", Limit: 1, Now: time.Now()})
		if err != nil || !reflect.DeepEqual(viewRefs(page), []string{crash}) {
			t.Fatalf("page 1: %v %v", viewRefs(page), err)
		}
		page, err = s.List(ctx, Filter{Query: "ceph", Before: crash, Limit: 1, Now: time.Now()})
		if err != nil || !reflect.DeepEqual(viewRefs(page), []string{disk}) {
			t.Fatalf("page 2: %v %v", viewRefs(page), err)
		}
	})

	t.Run("issue list filters by incident, state, provider and close, newest first, and pages", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const accepted, undecided = "inc-0000000000000c01", "inc-0000000000000c02"
		id := seed(t, db, "fp-c1", StateOpen, start, nil, accepted)
		seed(t, db, "fp-c2", StateOpen, start, nil, undecided)
		a1, a2 := submitIssue(t, db, 1, accepted), submitIssue(t, db, 2, accepted)
		u := submitIssue(t, db, 3, undecided)
		if _, _, err := s.Triage(ctx, Transition{Ref: accepted, To: TriageWillFix, Actor: approver}); err != nil {
			t.Fatal(err)
		}
		ids := writeIssues(t, db, id)
		if _, err := issues.RecordClosed(ctx, ids[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		list := func(f issue.ListFilter) []issue.Summary {
			t.Helper()
			if f.Limit == 0 {
				f.Limit = 10
			}
			rows, err := issues.List(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			return rows
		}
		all := list(issue.ListFilter{})
		if got := issueRefs(all); !reflect.DeepEqual(got, []string{u.Ref, a2.Ref, a1.Ref}) {
			t.Fatalf("all = %v", got)
		}
		if all[0].State != "held" || all[0].IncidentRef != undecided || all[0].Title != "bug: t" || all[0].Target != "github:IUCLabs/autosre" {
			t.Fatalf("held row = %+v", all[0])
		}
		if all[2].State != "created" || all[2].ClosedAt == nil || all[2].CloseReason != "completed" || all[2].Number == 0 {
			t.Fatalf("closed row = %+v", all[2])
		}
		closed, open := true, false
		for name, c := range map[string]struct {
			f    issue.ListFilter
			want []string
		}{
			"incident":         {issue.ListFilter{IncidentRef: accepted}, []string{a2.Ref, a1.Ref}},
			"state":            {issue.ListFilter{States: []string{"held"}}, []string{u.Ref}},
			"closed":           {issue.ListFilter{Closed: &closed}, []string{a1.Ref}},
			"open":             {issue.ListFilter{Closed: &open, IncidentRef: accepted}, []string{a2.Ref}},
			"provider":         {issue.ListFilter{Provider: "wiki"}, []string{}},
			"unknown incident": {issue.ListFilter{IncidentRef: "inc-0000000000000fff"}, []string{}},
			"page":             {issue.ListFilter{Before: a2.Ref, Limit: 1}, []string{a1.Ref}},
		} {
			if got := issueRefs(list(c.f)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s: %v, want %v", name, got, c.want)
			}
		}
		if _, err := issues.List(ctx, issue.ListFilter{Before: "iss-0000000000000fff", Limit: 1}); !errors.Is(err, issue.ErrUnknownCursor) {
			t.Fatalf("unknown cursor: %v", err)
		}
	})
}
