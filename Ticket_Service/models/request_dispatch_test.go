package models

import (
	"errors"
	"testing"
)

func TestIntakeDispatchKinds(t *testing.T) {
	work := &Ticket{DispatchKind: DispatchIncidentWork}
	summary := &Ticket{DispatchKind: DispatchSummary}
	cases := []struct {
		name          string
		report        bool
		intent        string
		existing      *Ticket
		parent, child DispatchKind
		err           error
	}{
		{"resident first", true, "", nil, DispatchIncidentWork, DispatchReport, nil},
		{"staff records observation", false, "REPORT", nil, DispatchIncidentWork, DispatchReport, nil},
		{"resident duplicate", true, "", work, DispatchIncidentWork, DispatchReport, nil},
		{"staff duplicate without explicit work", false, "", summary, DispatchSummary, DispatchReport, nil},
		{"legacy staff first", false, "", nil, DispatchSummary, DispatchWorkPart, nil},
		{"extra explicit work", false, "WORK_PART", summary, DispatchSummary, DispatchWorkPart, nil},
		{"cannot silently reclassify active work", false, "WORK_PART", work, "", "", ErrInvalidTicketRelation},
		{"resident cannot create independent job", true, "WORK_PART", nil, "", "", ErrPermissionDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, k, err := (&CreateRequestInput{ReportOnly: c.report, IntakeKind: c.intent}).ResolveDispatchKinds(c.existing)
			if p != c.parent || k != c.child || !errors.Is(err, c.err) {
				t.Fatalf("roles=(%q,%q,%v), want (%q,%q,%v)", p, k, err, c.parent, c.child, c.err)
			}
		})
	}
}
