package fileclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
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

type photoAPI struct {
	filev1.FileServiceClient
	bytes int64
}

func (s photoAPI) GetDownloadURL(_ context.Context, req *filev1.GetDownloadURLRequest, _ ...grpc.CallOption) (*filev1.GetDownloadURLResponse, error) {
	return &filev1.GetDownloadURLResponse{
		File:        &filev1.File{Id: req.GetFileId(), Name: "photo.png", ContentType: "image/png", Size: s.bytes},
		DownloadUrl: "http://storage.invalid/photo",
	}, nil
}

type photoTransport struct {
	body   []byte
	length int64
	calls  int
}

func (tr *photoTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	tr.calls++

	return &http.Response{
		StatusCode:    http.StatusOK,
		Body:          io.NopCloser(bytes.NewReader(tr.body)),
		ContentLength: tr.length,
	}, nil
}

func TestDownloadImagesCountsTheWholeReport(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}

	size := int64(buf.Len())
	for _, tc := range []struct {
		name                    string
		metadata, length, limit int64
		requests                int
		accepted                bool
	}{
		{"exact boundary", size, size, 2 * size, 2, true},
		{"metadata rejects before second download", size, size, 2*size - 1, 1, false},
		{"declared response is larger than remaining", 0, size, 2*size - 1, 2, false},
		{"chunked response is larger than remaining", 0, -1, 2*size - 1, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &photoTransport{body: buf.Bytes(), length: tc.length}
			client := New(photoAPI{bytes: tc.metadata}, "", "local-test")
			client.http.Transport = tr

			ids := []uuid.UUID{uuid.New(), uuid.New()}
			images, err := client.downloadImages(context.Background(), ids, uuid.New(), nil, tc.limit)
			if tr.calls != tc.requests {
				t.Fatalf("downloadImages: got %d downloads; want %d", tr.calls, tc.requests)
			}

			if tc.accepted {
				if err != nil || len(images) != 2 {
					t.Fatalf("downloadImages: got %d images, %v; want both photos", len(images), err)
				}

				return
			}

			if !errors.Is(err, models.ErrCompletionBudget) || len(images) != 0 {
				t.Fatalf("downloadImages: got %d images, %v; want no partial batch and a budget error", len(images), err)
			}
		})
	}
}
