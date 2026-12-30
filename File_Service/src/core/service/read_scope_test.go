package service

import (
	"testing"

	"file/models"

	"github.com/google/uuid"
)

func TestFileReadUsesOwningResource(t *testing.T) {
	actor, owner, report, fileID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	workType, exportType := "work_report", "report"
	act := &models.File{ID: fileID, OwnerUserID: owner, ResourceType: &workType, ResourceID: &report}
	export := &models.File{ID: fileID, OwnerUserID: owner, ResourceType: &exportType, ResourceID: &report}
	upload := &models.File{ID: fileID, OwnerUserID: owner}

	for _, tc := range []struct {
		name  string
		file  *models.File
		actor uuid.UUID
		scope ReadScope
		want  bool
	}{
		{"ticket reader", act, actor, ReadScope{WorkReportID: report}, true},
		{"different act", act, actor, ReadScope{WorkReportID: uuid.New()}, false},
		{"no ticket scope", act, owner, ReadScope{}, false},
		{"analytics grant is not an act grant", act, actor, ReadScope{AnalyticsFileID: fileID}, false},
		{"admin", act, actor, ReadScope{Admin: true}, true},
		{"own upload", upload, owner, ReadScope{}, true},
		{"other upload", upload, actor, ReadScope{WorkReportID: report}, false},
		{"authorized export", export, actor, ReadScope{AnalyticsFileID: fileID}, true},
		{"different export", export, actor, ReadScope{AnalyticsFileID: uuid.New()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.scope.allowsFile(tc.file, tc.actor); got != tc.want {
				t.Errorf("allowsFile = %t, want %t", got, tc.want)
			}
		})
	}
}
