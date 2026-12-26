package fileclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"report/models"

	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type linkStub struct {
	filev1.FileServiceClient
	file        uuid.UUID
	request     *filev1.LinkFileRequest
	token       string
	attachments []string
	confirmed   bool
}

func (s *linkStub) CreateUpload(context.Context, *filev1.CreateUploadRequest, ...grpc.CallOption) (*filev1.CreateUploadResponse, error) {
	return &filev1.CreateUploadResponse{File: &filev1.File{Id: s.file.String()}, UploadUrl: "http://file.invalid/document"}, nil
}

func (s *linkStub) ConfirmUpload(context.Context, *filev1.ConfirmUploadRequest, ...grpc.CallOption) (*filev1.ConfirmUploadResponse, error) {
	s.confirmed = true
	return &filev1.ConfirmUploadResponse{}, nil
}

func (s *linkStub) LinkFile(ctx context.Context, request *filev1.LinkFileRequest, _ ...grpc.CallOption) (*filev1.LinkFileResponse, error) {
	s.request = request
	md, _ := metadata.FromOutgoingContext(ctx)
	values := md.Get("x-report-link-token")
	if len(values) == 1 {
		s.token = values[0]
	}

	s.attachments = md.Get("x-work-report-attachment-id")
	return &filev1.LinkFileResponse{}, nil
}

type uploadTransport int

func (code uploadTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		Status:     fmt.Sprint(int(code)),
		StatusCode: int(code),
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

// TestReportBundleUpload закрепляет оригиналы только вместе с уже загруженным PDF.
func TestReportBundleUpload(t *testing.T) {
	resource, owner := uuid.New(), uuid.New()
	attachments := []uuid.UUID{uuid.New(), uuid.New()}
	artifact := models.Artifact{Name: "act.pdf", ContentType: "application/pdf", Data: []byte("%PDF")}
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"x-report-link-token", "stale", "x-work-report-attachment-id", "stale",
	))

	t.Run("success", func(t *testing.T) {
		api := &linkStub{file: uuid.New()}
		client := New(api, "http://minio:9000", "private-token")
		client.http.Transport = uploadTransport(http.StatusOK)

		file, err := client.UploadWorkReport(ctx, resource, owner, []string{"worker"}, attachments, artifact)
		if err != nil || file != api.file || !api.confirmed {
			t.Fatalf("unexpected upload: %v %v", file, err)
		}

		wantAttachments := []string{attachments[0].String(), attachments[1].String()}
		if api.token != "private-token" || api.request.GetActorUserId() != owner.String() ||
			api.request.GetResourceId() != resource.String() || api.request.GetResourceType() != "work_report_bundle" ||
			!reflect.DeepEqual(api.attachments, wantAttachments) {
			t.Fatalf("incomplete bundle: request=%+v attachments=%v", api.request, api.attachments)
		}
	})

	t.Run("PDF store unavailable", func(t *testing.T) {
		api := &linkStub{file: uuid.New()}
		client := New(api, "", "private-token")
		client.http.Transport = uploadTransport(http.StatusServiceUnavailable)

		_, err := client.UploadWorkReport(ctx, resource, owner, []string{"worker"}, attachments, artifact)
		if err == nil || api.request != nil || api.confirmed {
			t.Fatalf("failed PDF attempted attachment linking: request=%+v err=%v", api.request, err)
		}
	})
}
