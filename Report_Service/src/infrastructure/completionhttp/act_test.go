package completionhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func (f *actFiles) DownloadImages(context.Context, []uuid.UUID, uuid.UUID, []string) ([]models.EmbeddedImage, error) {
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
			server := &Server{files: files, generator: generator.New(), secret: "local-test"}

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
