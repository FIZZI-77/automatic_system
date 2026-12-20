package handler

import (
	"context"
	"testing"

	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestWorkReportBundleGuard проверяет внутреннюю команду с настоящим gRPC-обработчиком.
func TestWorkReportBundleGuard(t *testing.T) {
	h := New(nil, zap.NewNop(), "private-token")
	req := &filev1.LinkFileRequest{
		FileId: uuid.NewString(), ResourceId: uuid.NewString(),
		ActorUserId: uuid.NewString(), ActorRoles: []string{"admin"}, ResourceType: "work_report_bundle",
	}
	if _, err := h.LinkFile(context.Background(), req); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("public admin reached report bundle: %v", err)
	}

	badID := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"x-report-link-token", "private-token", "x-work-report-attachment-id", "not-a-uuid",
	))
	if _, err := h.LinkFile(badID, req); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid attachment reached persistence: %v", err)
	}
}
