package handler

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/metadata"
)

func TestReadScopeRequiresAuthenticatedSingleGrant(t *testing.T) {
	h := New(nil, nil, "unit-test-token")
	report := uuid.New()

	for _, tc := range []struct {
		name      string
		metadata  metadata.MD
		roles     []string
		wantScope bool
		wantAdmin bool
	}{
		{"dispatcher by role", nil, []string{"dispatcher"}, false, false},
		{"unattested admin", nil, []string{"admin"}, false, false},
		{"confirmed admin", metadata.Pairs("x-report-link-token", "unit-test-token"), []string{"admin"}, false, true},
		{"unattested", metadata.Pairs("x-authorized-work-report-id", report.String()), nil, false, false},
		{"attested", metadata.Pairs("x-report-link-token", "unit-test-token", "x-authorized-work-report-id", report.String()), nil, true, false},
		{"ambiguous", metadata.Pairs("x-report-link-token", "unit-test-token", "x-authorized-work-report-id", report.String(), "x-authorized-work-report-id", report.String()), nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := h.readScope(metadata.NewIncomingContext(context.Background(), tc.metadata), tc.roles)

			if (scope.WorkReportID == report) != tc.wantScope || scope.Admin != tc.wantAdmin {
				t.Errorf("read scope = %+v, want attested=%t admin=%t", scope, tc.wantScope, tc.wantAdmin)
			}
		})
	}
}
