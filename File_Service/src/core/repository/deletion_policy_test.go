package repository

import (
	"testing"

	"github.com/google/uuid"
)

// TestReportEvidenceDeletionPolicy отделяет удаление черновика от компенсации документа.
func TestReportEvidenceDeletionPolicy(t *testing.T) {
	report := uuid.New()
	other := uuid.New()
	resourceType := "work_report"

	for _, tc := range []struct {
		name       string
		kind       *string
		resource   *uuid.UUID
		compensate uuid.UUID
		want       bool
	}{
		{"draft", nil, nil, uuid.Nil, true},
		{"linked evidence", &resourceType, &report, uuid.Nil, false},
		{"matching compensation", &resourceType, &report, report, true},
		{"wrong report", &resourceType, &report, other, false},
		{"unlinked compensation", nil, nil, report, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowsDeletion(tc.kind, tc.resource, tc.compensate); got != tc.want {
				t.Fatalf("allowsDeletion = %t, want %t", got, tc.want)
			}
		})
	}
}
