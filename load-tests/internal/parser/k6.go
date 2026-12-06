package parser

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/FIZZI-77/automatic_system/load-tests/internal/capacity"
)

// K6Stages reads the measurement-only artifact emitted by the k6 profiles.
func K6Stages(reader io.Reader) ([]capacity.Stage, error) {
	var stages []capacity.Stage
	if err := json.NewDecoder(reader).Decode(&stages); err != nil {
		return nil, fmt.Errorf("decode k6 stages: %w", err)
	}
	names := make(map[string]bool, len(stages))
	for _, stage := range stages {
		if stage.Name == "" || names[stage.Name] || !stage.Measurement {
			return nil, fmt.Errorf("invalid or duplicate k6 measurement stage %q", stage.Name)
		}
		names[stage.Name] = true
	}
	if len(stages) == 0 {
		return nil, fmt.Errorf("no k6 measurement stages")
	}
	return stages, nil
}

type k6Summary struct {
	Metrics map[string]json.RawMessage `json:"metrics"`
}

func phaseValues(raw json.RawMessage) map[string]*float64 {
	var metric struct {
		Values map[string]*float64 `json:"values"`
	}
	if json.Unmarshal(raw, &metric) == nil && metric.Values != nil {
		return metric.Values
	}
	var values map[string]*float64
	if json.Unmarshal(raw, &values) == nil {
		return values
	}
	return nil
}

// K6Summary reads phase-level diagnostics from a legacy export. Those exports
// lack the per-stage business counters needed for a capacity verdict.
func K6Summary(reader io.Reader, targetRate float64) (capacity.Stage, error) {
	var summary k6Summary
	if err := json.NewDecoder(reader).Decode(&summary); err != nil {
		return capacity.Stage{}, fmt.Errorf("decode k6 summary: %w", err)
	}
	duration := phaseValues(summary.Metrics["http_req_duration{phase:measurement}"])
	failed := phaseValues(summary.Metrics["http_req_failed{phase:measurement}"])
	return capacity.Stage{
		TargetIterationsPerSecond: &targetRate,
		AverageLatencyMS:          duration["avg"],
		P50MS:                     duration["med"],
		P95MS:                     duration["p(95)"],
		P99MS:                     duration["p(99)"],
		ErrorRate:                 failed["rate"],
		Measurement:               duration != nil,
	}, nil
}
