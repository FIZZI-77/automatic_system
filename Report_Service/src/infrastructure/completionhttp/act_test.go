package completionhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"report/models"
	"report/src/infrastructure/generator"

	"github.com/google/uuid"
)

// actFiles записывает только побочные эффекты, нужные для проверки внутреннего HTTP-входа.
type actFiles struct {
	completionFiles
	photos   []models.EmbeddedImage
	linked   []uuid.UUID
	artifact models.Artifact
	result   uuid.UUID
}

func (f *actFiles) DownloadImages(context.Context, uuid.UUID, []uuid.UUID, uuid.UUID, []string) ([]models.EmbeddedImage, error) {
	return f.photos, nil
}

func (f *actFiles) UploadWorkReport(_ context.Context, _, _ uuid.UUID, _ []string, attachments []uuid.UUID, a models.Artifact) (uuid.UUID, error) {
	f.artifact = a
	f.linked = append(f.linked, attachments...)
	return f.result, nil
}

// TestCompletionHTTPDraft проверяет реальный маршрут и не даёт забрать черновик при ошибке PDF.
func TestCompletionHTTPDraft(t *testing.T) {
	fileID := uuid.New()
	input := models.CompletionReport{
		WorkReportID: uuid.NewString(),
		RequestedBy:  uuid.NewString(),
		Ticket:       models.CompletionTicket{ID: uuid.NewString(), Address: "ул. Городская, 1"},
		FileIDs:      []string{fileID.String()},
		Description:  "Работы завершены",
	}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		photos []models.EmbeddedImage
		want   int
	}{
		{"non-image attachment", nil, http.StatusCreated},
		{"broken photo", []models.EmbeddedImage{{Name: "photo.webp", Data: []byte("incomplete")}}, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := &actFiles{photos: tc.photos, result: uuid.New()}
			server := newServer(files, generator.New(), "local-test", nil)

			req := httptest.NewRequest(http.MethodPost, "/internal/completion-reports", bytes.NewReader(body))
			req.Header.Set("X-Report-Internal-Token", "local-test")
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, req)

			if response.Code != tc.want {
				t.Fatalf("HTTP %d: %s", response.Code, response.Body)
			}
			if tc.want != http.StatusCreated {
				if len(files.linked) != 0 || len(files.artifact.Data) != 0 {
					t.Fatal("broken attachment was linked or PDF uploaded")
				}
				return
			}

			var created models.CompletionReportResult
			if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			if created.FileID != files.result.String() || !bytes.HasPrefix(files.artifact.Data, []byte("%PDF")) || len(files.linked) != 1 || files.linked[0] != fileID {
				t.Fatal("completed act did not retain its document and attachment")
			}
		})
	}
}

func TestCompletionAttachmentBoundary(t *testing.T) {
	t.Parallel()

	id := uuid.NewString()
	input := models.CompletionReport{
		WorkReportID: uuid.NewString(),
		RequestedBy:  uuid.NewString(),
		Ticket:       models.CompletionTicket{ID: uuid.NewString(), Address: "Test street 1"},
		Description:  "Test work report",
	}

	s := newServer(nil, generator.New(), "local-test", nil)
	for _, tc := range []struct {
		name   string
		ids    []string
		status int
	}{
		{"too many", make([]string, models.MaxCompletionAttachments+1), http.StatusRequestEntityTooLarge},
		{"duplicate", []string{id, strings.ToUpper(id)}, http.StatusBadRequest},
		{"zero", []string{uuid.Nil.String()}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input.FileIDs = tc.ids
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}

			r := httptest.NewRequest(http.MethodPost, "/internal/completion-reports", bytes.NewReader(body))
			r.Header.Set("X-Report-Internal-Token", "local-test")
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)

			if w.Code != tc.status {
				t.Fatalf("create: got HTTP %d; want %d", w.Code, tc.status)
			}
		})
	}

	input.FileIDs = nil
	s.renderSlot <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := s.Process(ctx, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("Process while slot occupied: got %v; want canceled without file access", err)
	}
}
