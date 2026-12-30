package handler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"file/models"
	"file/src/core/repository"
	"file/src/core/service"
	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestResourceLinkCapabilityAndMixedOwnerList(t *testing.T) {
	dsn := os.Getenv("SECURITY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set SECURITY_TEST_DATABASE_URL for isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	schema := "security_files_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	scoped, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	paths, err := filepath.Glob("../../../scheme/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("migrations: %v", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = scoped.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0]); err != nil {
			t.Fatal(err)
		}
	}
	repo := repository.New(scoped, scoped)
	owner, other, resource := uuid.New(), uuid.New(), uuid.New()
	first, err := repo.Create(ctx, models.CreateInput{OwnerUserID: owner, Name: "own.csv", ContentType: "text/csv", Size: 4}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	second, err := repo.Create(ctx, models.CreateInput{OwnerUserID: other, Name: "other.csv", ContentType: "text/csv", Size: 4}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{first.ID, second.ID} {
		if _, err = repo.Confirm(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	svc := service.New(repo, nil, time.Minute, zap.NewNop())
	h := New(svc, zap.NewNop(), "report-test-token")
	request := &filev1.LinkFileRequest{FileId: first.ID.String(), ActorUserId: owner.String(), ActorRoles: []string{"worker"}, ResourceType: "work_report", ResourceId: resource.String()}
	if _, err = h.LinkFile(ctx, request); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("public link=%v", err)
	}
	file, err := repo.Get(ctx, first.ID)
	if err != nil || file.Status != models.StatusUploaded {
		t.Fatalf("denied link changed metadata: %+v %v", file, err)
	}
	internal := metadata.NewIncomingContext(ctx, metadata.Pairs("x-report-link-token", "report-test-token"))
	if _, err = h.LinkFile(internal, request); err != nil {
		t.Fatalf("report workflow link=%v", err)
	}
	if _, err = repo.Link(ctx, second.ID, models.LinkInput{ResourceType: "work_report", ResourceID: resource}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.List(ctx, "work_report", resource, owner, service.ReadScope{}); !errors.Is(err, models.ErrPermissionDenied) {
		t.Fatalf("act list without Ticket permission: %v", err)
	}

	visible, err := svc.List(ctx, "work_report", resource, owner, service.ReadScope{WorkReportID: resource})
	if err != nil || len(visible) != 2 {
		t.Fatalf("authorized act list=%v err=%v", visible, err)
	}

	deletion := &filev1.DeleteFileRequest{FileId: first.ID.String(), ActorUserId: owner.String(), ActorRoles: []string{"admin"}}
	if _, err := h.DeleteFile(ctx, deletion); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ordinary delete of a linked act: %v", err)
	}

	wrongReport := metadata.NewIncomingContext(ctx, metadata.Pairs("x-report-link-token", "report-test-token", "x-compensate-work-report-id", uuid.NewString()))
	if _, err := h.DeleteFile(wrongReport, deletion); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("compensation for another act: %v", err)
	}

	compensation := metadata.NewIncomingContext(ctx, metadata.Pairs("x-report-link-token", "report-test-token", "x-compensate-work-report-id", resource.String()))
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := h.DeleteFile(compensation, deletion); err != nil {
			t.Fatalf("compensate act file (attempt %d): %v", attempt, err)
		}
	}

	t.Run("report bundle", func(t *testing.T) {
		checkReportBundle(ctx, t, repo, h, owner, other)
	})
}

// checkReportBundle проверяет откат всей привязки и повтор после исправления набора.
func checkReportBundle(ctx context.Context, t *testing.T, repo *repository.Repository, h *Handler, owner, other uuid.UUID) {
	t.Helper()

	makeUpload := func(owner uuid.UUID, contentType string) uuid.UUID {
		t.Helper()

		file, err := repo.Create(ctx, models.CreateInput{OwnerUserID: owner, Name: "fixture", ContentType: contentType, Size: 4}, uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}

		if _, err := repo.Confirm(ctx, file.ID); err != nil {
			t.Fatal(err)
		}

		return file.ID
	}

	first := makeUpload(owner, "image/png")
	second := makeUpload(owner, "image/jpeg")
	foreign := makeUpload(other, "image/jpeg")
	document := makeUpload(owner, "application/pdf")
	report := uuid.New()
	req := &filev1.LinkFileRequest{
		FileId: document.String(), ActorUserId: owner.String(), ActorRoles: []string{"worker"},
		ResourceId: report.String(), ResourceType: "work_report_bundle",
	}

	badBundle := metadata.NewIncomingContext(ctx, metadata.MD{
		"x-report-link-token":         {"report-test-token"},
		"x-work-report-attachment-id": {first.String(), foreign.String()},
	})
	if _, err := h.LinkFile(badBundle, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("bundle with foreign attachment error=%v", err)
	}

	for _, id := range []uuid.UUID{first, foreign, document} {
		file, err := repo.Get(ctx, id)
		if err != nil || file.Status != models.StatusUploaded || file.ResourceID != nil {
			t.Fatalf("failed bundle partially linked %s: %v %v", id, file, err)
		}
	}

	goodBundle := metadata.NewIncomingContext(ctx, metadata.MD{
		"x-report-link-token":         {"report-test-token"},
		"x-work-report-attachment-id": {first.String(), second.String()},
	})
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := h.LinkFile(goodBundle, req); err != nil {
			t.Fatalf("bundle attempt %d: %v", attempt, err)
		}
	}

	files, err := repo.List(ctx, "work_report", report)
	if err != nil || len(files) != 3 {
		t.Fatalf("report lost document or attachments: %v %v", files, err)
	}
}
