package repository

import (
	"testing"

	"analytics/models"
)

func TestCrewEstimateSeparatesNoDemandFromUnknownCapacity(t *testing.T) {
	tests := []struct {
		name          string
		peak, seconds float64
		want          uint64
		unknown       bool
	}{
		{name: "no demand"},
		{name: "incoming without duration", peak: 12, unknown: true},
		{name: "observed duration", peak: 6, seconds: 800, want: 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := models.CapacityForecast{PeakHourlyIncoming: test.peak}
			applyCrewEstimate(&result, test.seconds)

			unknown := result.Formula == "insufficient_resolution_data"
			if result.RequiredBrigades != test.want || unknown != test.unknown {
				t.Fatalf("estimate = %+v; want crews=%d, unknown=%t", result, test.want, test.unknown)
			}
		})
	}
}
