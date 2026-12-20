package repository

import (
	"brigade/models"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestOvernightShiftUsesLocalStartDate проверяет календарь начала смены в Москве,
// включая последнюю ночь срока действия и невключённую правую границу.
func TestOvernightShiftUsesLocalStartDate(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	repo := NewRepository(DBPools{Write: db, Read: db})
	brigade := createTestBrigade(t, repo, uuid.New())
	monday := time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC)
	_, err := repo.SetBrigadeSchedule(t.Context(), &models.SetBrigadeScheduleInput{
		BrigadeID: brigade.ID,
		Items: []*models.BrigadeScheduleItem{{
			DayOfWeek: 1,
			StartsAt:  "22:00",
			EndsAt:    "06:00",
			Timezone:  "Europe/Moscow",
			ValidFrom: &monday,
			ValidTo:   &monday,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		utc  string
		want bool
	}{
		{"2026-12-20T23:00:00Z", false},
		{"2026-12-21T18:59:59Z", false},
		{"2026-12-21T19:00:00Z", true},
		{"2026-12-22T02:59:59Z", true},
		{"2026-12-22T03:00:00Z", false},
	} {
		t.Run(tt.utc, func(t *testing.T) {
			stamp, err := time.Parse(time.RFC3339, tt.utc)
			if err != nil {
				t.Fatal(err)
			}

			var active bool
			query := "SELECT " + brigadeIsOnShiftAtSQL("$1", "$2::timestamptz")
			if err := db.QueryRow(t.Context(), query, brigade.ID, stamp).Scan(&active); err != nil {
				t.Fatal(err)
			}
			if active != tt.want {
				t.Errorf("on shift = %v; want %v", active, tt.want)
			}
		})
	}
}
