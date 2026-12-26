package service

import (
	"errors"
	"testing"

	"file/models"

	"github.com/google/uuid"
)

// TestWorkReportFilesRejected не разрешает документу или файлу повториться в наборе.
func TestWorkReportFilesRejected(t *testing.T) {
	report, document, photo := uuid.New(), uuid.New(), uuid.New()
	for _, files := range [][]uuid.UUID{{photo, photo}, {document}, {uuid.Nil}} {
		if _, err := workReportFiles(report, document, files); !errors.Is(err, models.ErrValidation) {
			t.Fatalf("accepted invalid bundle %v: %v", files, err)
		}
	}

	files, err := workReportFiles(report, document, []uuid.UUID{photo})
	if err != nil || len(files) != 2 || files[0] != document || files[1] != photo {
		t.Fatalf("invalid normalized bundle %v: %v", files, err)
	}
}
