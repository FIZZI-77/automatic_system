package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type recordingFileReader struct {
	filev1.FileServiceClient
	report string
	calls  int
}

func (r *recordingFileReader) capture(ctx context.Context) {
	md, _ := metadata.FromOutgoingContext(ctx)
	r.calls++

	if got := md.Get("x-authorized-work-report-id"); len(got) == 1 && len(md.Get("x-report-link-token")) == 1 {
		r.report = got[0]
	}
}

func (r *recordingFileReader) GetDownloadURL(ctx context.Context, _ *filev1.GetDownloadURLRequest, _ ...grpc.CallOption) (*filev1.GetDownloadURLResponse, error) {
	r.capture(ctx)
	return &filev1.GetDownloadURLResponse{}, nil
}

func (r *recordingFileReader) ListResourceFiles(ctx context.Context, _ *filev1.ListResourceFilesRequest, _ ...grpc.CallOption) (*filev1.ListResourceFilesResponse, error) {
	r.capture(ctx)
	return &filev1.ListResourceFilesResponse{}, nil
}

func TestDispatcherFileScope(t *testing.T) {
	const missing = "00000000-0000-4000-8000-000000000004"

	for _, tc := range []struct {
		name, route, query string
		allowed            bool
		status             int
	}{
		{"download", "/download", "file_id=" + missing + "&ticket_id=" + testTicketID + "&work_report_id=" + testActID, true, 200},
		{"list", "/list", "resource_type=work_report&ticket_id=" + testTicketID + "&resource_id=" + testActID, true, 200},
		{"act not in ticket", "/download", "file_id=" + missing + "&ticket_id=" + testTicketID + "&work_report_id=" + missing, true, 404},
		{"no working department", "/list", "resource_type=work_report&ticket_id=" + testTicketID + "&resource_id=" + testActID, false, 403},
		{"missing ticket", "/list", "resource_type=work_report&resource_id=" + testActID, true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := &recordingFileReader{}
			handler := NewFileHandler(files, ticketActs{t: t}, reportDepartment{allowed: tc.allowed}, nil, "unit-test-token")
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set("user_id", testDepartmentID)
				c.Set("roles", []string{"dispatcher"})
			})
			router.GET("/download", handler.GetDownloadURL)
			router.GET("/list", handler.ListResourceFiles)

			result := httptest.NewRecorder()
			router.ServeHTTP(result, httptest.NewRequest(http.MethodGet, tc.route+"?"+tc.query, nil))

			if result.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", result.Code, tc.status, result.Body.String())
			}

			if tc.status == 200 && (files.calls != 1 || files.report != testActID) || tc.status != 200 && files.calls != 0 {
				t.Errorf("File RPC count=%d report=%q for HTTP %d", files.calls, files.report, result.Code)
			}
		})
	}
}
