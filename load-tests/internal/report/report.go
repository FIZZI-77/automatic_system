package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/FIZZI-77/automatic_system/load-tests/internal/bottleneck"
	"github.com/FIZZI-77/automatic_system/load-tests/internal/capacity"
)

type Latency struct {
	P50MS *float64 `json:"p50_ms"`
	P95MS *float64 `json:"p95_ms"`
	P99MS *float64 `json:"p99_ms"`
}
type Capacity struct {
	NPlusOneBasis string   `json:"n_plus_1_basis,omitempty"`
	PerReplica    *float64 `json:"per_replica"`
	Nominal       *float64 `json:"nominal"`
	NPlusOne      *float64 `json:"n_plus_1"`
}
type Derived struct {
	EstimatedActiveUsers *float64           `json:"estimated_active_users"`
	Brigades             map[string]float64 `json:"brigades"`
	LittleLawConcurrency *float64           `json:"little_law_concurrency"`
}
type Summary struct {
	FailureTarget         *float64                   `json:"failure_target_iterations_per_second,omitempty"`
	Assessments           []capacity.StageAssessment `json:"stage_assessments,omitempty"`
	RunID                 string                     `json:"run_id"`
	Scenario              string                     `json:"scenario"`
	GitSHA                string                     `json:"git_sha"`
	Server                any                        `json:"server"`
	SustainableThroughput *float64                   `json:"sustainable_throughput"`
	KneePoint             *float64                   `json:"knee_point"`
	FailurePoint          *float64                   `json:"failure_point"`
	Latency               Latency                    `json:"latency"`
	ErrorRate             *float64                   `json:"error_rate"`
	ResourceUsage         map[string]float64         `json:"resource_usage"`
	Bottleneck            bottleneck.Result          `json:"bottleneck"`
	Capacity              Capacity                   `json:"capacity"`
	Derived               Derived                    `json:"derived"`
	Measured              []capacity.Stage           `json:"measured"`
	Extrapolated          []Extrapolated             `json:"extrapolated"`
	Limitations           []string                   `json:"limitations"`
}
type Extrapolated struct {
	Name       string  `json:"name"`
	Value      float64 `json:"value"`
	Confidence string  `json:"confidence"`
	Basis      string  `json:"basis"`
}

func WriteJSON(writer io.Writer, summary Summary) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(summary); err != nil {
		return fmt.Errorf("encode summary JSON: %w", err)
	}

	return nil
}
func WriteCSV(writer io.Writer, summary Summary) error {
	csvWriter := csv.NewWriter(writer)
	rows := [][]string{
		{"scenario", "sustainable", "knee", "failure", "p95_ms", "p99_ms", "bottleneck", "confidence"},
		{
			summary.Scenario,
			optional(summary.SustainableThroughput),
			optional(summary.KneePoint),
			optional(summary.FailurePoint),
			optional(summary.Latency.P95MS),
			optional(summary.Latency.P99MS),
			summary.Bottleneck.Component,
			summary.Bottleneck.Confidence,
		},
	}

	if err := csvWriter.WriteAll(rows); err != nil {
		return fmt.Errorf("encode summary CSV: %w", err)
	}

	return nil
}
func WriteMarkdown(writer io.Writer, summary Summary) error {
	sustainable := optional(summary.SustainableThroughput)
	text := fmt.Sprintf("# Automatic System Capacity Report\n\n## Capacity\n\n| Scenario | Sustainable | Knee | Failure | p95 | p99 | Bottleneck |\n|---|---:|---:|---:|---:|---:|---|\n| %s | %s | %s | %s | %s | %s | %s (%s) |\n\n## Confidence / Limitations\n\n", summary.Scenario, sustainable, optional(summary.KneePoint), optional(summary.FailurePoint), optional(summary.Latency.P95MS), optional(summary.Latency.P99MS), summary.Bottleneck.Component, summary.Bottleneck.Confidence)

	if len(summary.Limitations) == 0 {
		text += "- No limitations were recorded.\n"
	} else {
		for _, limitation := range summary.Limitations {
			text += "- " + limitation + "\n"
		}
	}

	if summary.Capacity.NPlusOne != nil {
		text += "\nN+1 projection (replica loss not tested): " + optional(summary.Capacity.NPlusOne) + " successful operations/s.\n"
	}
	for _, assessment := range summary.Assessments {
		stage := assessment.Stage
		throughput := optional(stage.Throughput)
		text += fmt.Sprintf("\n## Measurement stage %s\n\n", stage.Name)
		if stage.FixtureProfile != "" {
			text += fmt.Sprintf("Fixture profile %s.\n\n", stage.FixtureProfile)
		}
		text += fmt.Sprintf("Target %s iterations/s, %s successful operations/s, %s completed iterations, %s dropped iterations. Verdict: **%s**.\n\n",
			optional(stage.TargetIterationsPerSecond), throughput, optionalInt(stage.CompletedIterations), optionalInt(stage.DroppedIterations), assessment.Verdict)
		if len(assessment.Missing) > 0 {
			text += "Missing: " + strings.Join(assessment.Missing, ", ") + ".\n\n"
		}
		if len(assessment.Violations) > 0 {
			text += "Violations: " + strings.Join(assessment.Violations, ", ") + ".\n\n"
		}
		text += "| Operation | Attempts | Share (%) | Success/s | Errors | Error rate | p95 (ms) | p99 (ms) |\n|---|---:|---:|---:|---:|---:|---:|---:|\n"
		names := make([]string, 0, len(stage.Operations))
		for name := range stage.Operations {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			op := stage.Operations[name]
			share := "N/A"
			if op.Share != nil {
				percent := *op.Share * 100
				share = optional(&percent)
			}
			text += fmt.Sprintf("| %s | %d | %s | %s | %s | %s | %s | %s |\n",
				name, op.Attempts, share, optional(op.SuccessfulPerSecond), optionalInt(op.Errors),
				optional(op.ErrorRate), optional(op.P95MS), optional(op.P99MS))
		}
	}

	if _, err := io.Copy(writer, strings.NewReader(text)); err != nil {
		return fmt.Errorf("write Markdown report: %w", err)
	}

	return nil
}
func optional(value *float64) string {

	if value == nil {
		return "N/A"
	}

	return strconv.FormatFloat(*value, 'f', 3, 64)
}

func optionalInt(value *int) string {
	if value == nil {
		return "N/A"
	}
	return strconv.Itoa(*value)
}
