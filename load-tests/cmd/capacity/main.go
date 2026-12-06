package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FIZZI-77/automatic_system/load-tests/internal/bottleneck"
	"github.com/FIZZI-77/automatic_system/load-tests/internal/capacity"
	configpkg "github.com/FIZZI-77/automatic_system/load-tests/internal/config"
	"github.com/FIZZI-77/automatic_system/load-tests/internal/parser"
	reportpkg "github.com/FIZZI-77/automatic_system/load-tests/internal/report"
)

type analysisInput struct {
	RunID              string                `json:"run_id"`
	Scenario           string                `json:"scenario"`
	GitSHA             string                `json:"git_sha"`
	Stages             []capacity.Stage      `json:"stages"`
	Thresholds         capacity.Thresholds   `json:"thresholds"`
	Evidence           []bottleneck.Evidence `json:"bottleneck_evidence"`
	Replicas           int                   `json:"replicas"`
	UserIntervals      []float64             `json:"user_intervals"`
	TelemetryIntervals []float64             `json:"telemetry_intervals"`
	Limitations        []string              `json:"limitations"`
}

func main() {

	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "automatic-capacity:", err)
		os.Exit(1)
	}

}

func run(ctx context.Context, args []string) error {

	if len(args) == 0 {
		return errors.New("usage: automatic-capacity <run|analyze|report|compare|estimate> [options]")
	}

	switch args[0] {
	case "run":
		return runScenario(ctx, args[1:])
	case "analyze":
		return analyze(args[1:])
	case "report":
		return renderReport(args[1:])
	case "compare":
		return compare(args[1:])
	case "estimate":
		return estimate(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func analyze(args []string) error {
	flags := flag.NewFlagSet("analyze", flag.ContinueOnError)
	inputPath := flags.String("input", "", "analysis input JSON")
	outputDir := flags.String("output", "", "report directory")
	k6StagesPath := flags.String("k6-stages", "", "measurement artifact from the k6 runner")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *inputPath == "" && *k6StagesPath == "" {
		return errors.New("analyze requires --input or --k6-stages")
	}

	var input analysisInput
	if *inputPath != "" {
		if err := readJSON(*inputPath, &input); err != nil {
			return err
		}
	} else {
		directory := filepath.Dir(*k6StagesPath)
		input.RunID = filepath.Base(directory)
		if err := readJSON(filepath.Join(directory, "config.json"), &input); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	if *k6StagesPath != "" {
		if err := readK6Stages(*k6StagesPath, &input); err != nil {
			return err
		}
	}
	summary := buildSummary(input)
	directory := *outputDir

	if directory == "" {
		directory = filepath.Join("load-tests", "reports", input.RunID)
	}

	return writeReports(directory, summary)
}

func readK6Stages(path string, input *analysisInput) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open k6 stages: %w", err)
	}
	defer file.Close()
	stages, err := parser.K6Stages(file)
	if err != nil {
		return err
	}
	evidence := make(map[string]capacity.Stage, len(input.Stages))
	for _, stage := range input.Stages {
		if stage.Name == "" {
			return errors.New("infrastructure evidence must name its k6 stage")
		}
		if _, exists := evidence[stage.Name]; exists {
			return fmt.Errorf("duplicate infrastructure evidence for stage %q", stage.Name)
		}
		evidence[stage.Name] = stage
	}
	for i, stage := range stages {
		if sample, exists := evidence[stage.Name]; exists {
			if sample.MeasurementStartedAt == "" || sample.MeasurementStartedAt != stage.MeasurementStartedAt {
				return fmt.Errorf("infrastructure evidence does not match the measurement start of stage %q", stage.Name)
			}
			stage.CPU, stage.Memory = sample.CPU, sample.Memory
			stage.KafkaLagSlope, stage.QueueSlope = sample.KafkaLagSlope, sample.QueueSlope
			stage.PgBouncerWaitingSlope, stage.BacklogSlopes = sample.PgBouncerWaitingSlope, sample.BacklogSlopes
			stage.OOMKills, stage.Restarts = sample.OOMKills, sample.Restarts
			stage.ObservedConcurrency = sample.ObservedConcurrency
			stages[i] = stage
			delete(evidence, stage.Name)
		}
	}
	if len(evidence) > 0 {
		return errors.New("infrastructure evidence contains unknown k6 stages")
	}
	input.Stages = stages
	return nil
}

func buildSummary(input analysisInput) reportpkg.Summary {
	if input.Thresholds.P95MS <= 0 || input.Thresholds.P99MS <= 0 ||
		input.Thresholds.CPUTarget <= 0 || input.Thresholds.MemoryTarget <= 0 {
		input.Limitations = append(input.Limitations, "capacity thresholds are incomplete")
	}
	switch input.Scenario {
	case "location", "ticket-write", "ticket-mixed", "ticket-saturation",
		"analytics", "gateway-read-mix", "gateway-parallel-reads", "full", "services-parallel":
		if !slices.Contains(input.Thresholds.RequiredMetrics, "kafka_lag_slope") {
			input.Thresholds.RequiredMetrics = append(input.Thresholds.RequiredMetrics, "kafka_lag_slope")
		}
	}
	if input.Scenario == "location" && !slices.Contains(input.Thresholds.RequiredMetrics, "queue_slope") {
		input.Thresholds.RequiredMetrics = append(input.Thresholds.RequiredMetrics, "queue_slope")
	}
	summary := reportpkg.Summary{
		RunID:         input.RunID,
		Scenario:      input.Scenario,
		GitSHA:        input.GitSHA,
		ResourceUsage: map[string]float64{},
		Bottleneck:    bottleneck.Detect(input.Evidence),
		Derived:       reportpkg.Derived{Brigades: map[string]float64{}},
		Measured:      input.Stages,
		Extrapolated:  []reportpkg.Extrapolated{},
		Limitations:   input.Limitations,
	}

	conclusive := make([]capacity.Stage, 0, len(input.Stages))
	for _, stage := range input.Stages {
		assessment := capacity.Assess(stage, input.Thresholds)
		summary.Assessments = append(summary.Assessments, assessment)
		if assessment.Verdict != "insufficient data" {
			conclusive = append(conclusive, stage)
		}
	}
	if sustainable, ok := capacity.Sustainable(input.Stages, input.Thresholds); ok {
		value := *sustainable.Throughput
		summary.SustainableThroughput = &value
		summary.Latency = reportpkg.Latency{P50MS: sustainable.P50MS, P95MS: sustainable.P95MS, P99MS: sustainable.P99MS}
		summary.ErrorRate = sustainable.ErrorRate
		summary.ResourceUsage["cpu"] = *sustainable.CPU
		summary.ResourceUsage["memory"] = *sustainable.Memory
		if sustainable.AverageLatencyMS != nil {
			concurrency := capacity.LittleLaw(value, *sustainable.AverageLatencyMS/1000)
			summary.Derived.LittleLawConcurrency = &concurrency
		}

		if input.Replicas > 0 {
			perReplica := value / float64(input.Replicas)
			nominal := capacity.Nominal(input.Replicas, perReplica)
			summary.Capacity.PerReplica, summary.Capacity.Nominal = &perReplica, &nominal

			if n1, available := capacity.NPlusOne(input.Replicas, perReplica); available {
				summary.Capacity.NPlusOne = &n1
				summary.Capacity.NPlusOneBasis = "linear projection from measured capacity; replica loss unverified"
			}

		}

		if users, err := capacity.ActiveUsers(value, input.UserIntervals); err == nil {
			summary.Derived.EstimatedActiveUsers = &users
		}

		for _, interval := range input.TelemetryIntervals {
			summary.Derived.Brigades[strconv.FormatFloat(interval, 'f', -1, 64)+"s"] = capacity.Brigades(value, interval)
		}
	}

	if knee, ok := capacity.KneePoint(conclusive, 2.5); ok {
		summary.KneePoint = knee.Stage.Throughput
	}

	if failure, ok := capacity.FailurePoint(input.Stages, input.Thresholds); ok {
		summary.FailurePoint = failure.Throughput
		summary.FailureTarget = failure.TargetIterationsPerSecond
	}

	return summary
}

func renderReport(args []string) error {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	input := flags.String("input", "", "summary JSON")
	output := flags.String("output", "", "Markdown output")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *input == "" {
		return errors.New("report requires --input")
	}

	var summary reportpkg.Summary

	if err := readJSON(*input, &summary); err != nil {
		return err
	}

	writer, closeWriter, err := outputWriter(*output)

	if err != nil {
		return err
	}

	defer closeWriter()
	return reportpkg.WriteMarkdown(writer, summary)
}

func compare(args []string) error {
	flags := flag.NewFlagSet("compare", flag.ContinueOnError)
	baselinePath := flags.String("baseline", "", "baseline summary")
	currentPath := flags.String("current", "", "current summary")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *baselinePath == "" || *currentPath == "" {
		return errors.New("compare requires --baseline and --current")
	}

	var baseline, current reportpkg.Summary

	if err := readJSON(*baselinePath, &baseline); err != nil {
		return err
	}

	if err := readJSON(*currentPath, &current); err != nil {
		return err
	}

	result := map[string]any{
		"scenario":                 current.Scenario,
		"throughput_delta_percent": delta(baseline.SustainableThroughput, current.SustainableThroughput),
		"p95_delta_percent":        latencyDelta(baseline, current, baseline.Latency.P95MS, current.Latency.P95MS),
		"p99_delta_percent":        latencyDelta(baseline, current, baseline.Latency.P99MS, current.Latency.P99MS),
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func estimate(args []string) error {
	flags := flag.NewFlagSet("estimate", flag.ContinueOnError)
	resultPath := flags.String("result", "", "summary JSON")
	measuredServer := flags.String("measured-server", "", "measured server YAML")
	targetServer := flags.String("server", "", "target server YAML")
	efficiency := flags.Float64("efficiency", 0, "measured scaling efficiency")
	points := flags.Int("points", 0, "number of measured scaling points")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *resultPath == "" || *measuredServer == "" || *targetServer == "" {
		return errors.New("estimate requires --result, --measured-server and --server")
	}

	var summary reportpkg.Summary

	if err := readJSON(*resultPath, &summary); err != nil {
		return err
	}

	if summary.SustainableThroughput == nil {
		return errors.New("result has no measured sustainable throughput")
	}

	var measured, target configpkg.ServerProfile

	if err := configpkg.Load(*measuredServer, &measured); err != nil {
		return err
	}

	if err := configpkg.Load(*targetServer, &target); err != nil {
		return err
	}

	if *points < 2 || *efficiency <= 0 {
		return errors.New("insufficient measurements for reliable extrapolation")
	}

	ratio := target.Server.CPUCores / measured.Server.CPUCores

	if ratio <= 0 {
		return capacity.ErrInvalidInput
	}

	confidence := capacity.ExtrapolationConfidence(capacity.ExtrapolationEvidence{
		MeasuredPoints:     *points,
		MinEfficiency:      *efficiency,
		SameBottleneck:     true,
		DownstreamHeadroom: .2,
		TargetScale:        ratio,
	})
	result := reportpkg.Extrapolated{
		Name:       target.Server.Name,
		Value:      *summary.SustainableThroughput * ratio * *efficiency,
		Confidence: confidence,
		Basis:      fmt.Sprintf("CPU ratio %.3f x measured efficiency %.3f; stateful ceilings must be checked separately", ratio, *efficiency),
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func runScenario(ctx context.Context, args []string) error {

	if len(args) == 0 {
		return errors.New("run requires a scenario name")
	}

	scenario := args[0]
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	rate := flags.Int("rate", 10, "arrival rate")
	duration := flags.Duration("timeout", 2*time.Hour, "process timeout")
	baseURL := flags.String("base-url", "http://localhost:8081", "gateway URL")

	if err := flags.Parse(args[1:]); err != nil {
		return err
	}

	script, ok := scenarioScripts()[scenario]

	if !ok {
		return fmt.Errorf("scenario %q is not implemented", scenario)
	}

	runID := time.Now().UTC().Format("20060102T150405Z") + "-" + strings.ReplaceAll(scenario, "/", "-")

	if (scenario == "location" || scenario == "ticket-write" || scenario == "ticket-mixed" || scenario == "ticket-saturation") && os.Getenv("LOAD_TEST_ALLOW_DESTRUCTIVE") != "true" {
		return errors.New("write scenario requires LOAD_TEST_ALLOW_DESTRUCTIVE=true")
	}

	if strings.Contains(strings.ToLower(*baseURL), "prod") {
		return errors.New("production target is forbidden")
	}

	rawDirectory := filepath.Join("load-tests", "results", "raw", runID)

	if err := os.MkdirAll(rawDirectory, 0o755); err != nil {
		return fmt.Errorf("create raw result directory: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()
	summaryPath := filepath.Join(rawDirectory, "k6.json")
	command := exec.CommandContext(runCtx, "k6", "run", "--summary-export", summaryPath, "--env", "BASE_URL="+*baseURL, "--env", fmt.Sprintf("K6_RATE=%d", *rate), "--env", "K6_RUN_ID="+runID, "--env", "K6_STAGES_PATH="+filepath.Join(rawDirectory, "stages.json"), script)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr

	runErr := command.Run()

	metadata := map[string]any{
		"run_id":       runID,
		"scenario":     scenario,
		"base_url":     *baseURL,
		"rate":         *rate,
		"git_sha":      gitSHA(ctx),
		"ended_at":     time.Now().UTC(),
		"k6_succeeded": runErr == nil,
	}
	file, err := os.Create(filepath.Join(rawDirectory, "config.json"))

	if err != nil {
		return fmt.Errorf("create run metadata: %w", err)
	}

	encodeErr := json.NewEncoder(file).Encode(metadata)
	closeErr := file.Close()

	if encodeErr != nil {
		return fmt.Errorf("encode run metadata: %w", encodeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close run metadata: %w", closeErr)
	}

	if runErr != nil {
		return fmt.Errorf("run k6 scenario %s: %w", scenario, runErr)
	}
	return nil
}

func gitSHA(ctx context.Context) string {
	output, err := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()

	if err != nil {
		return "unknown"
	}

	return strings.TrimSpace(string(output))
}

func scenarioScripts() map[string]string {
	return map[string]string{
		"gateway":                    "load-tests/k6/gateway/baseline.js",
		"gateway-authenticated-read": "load-tests/k6/gateway/authenticated-read.js",
		"auth-login":                 "load-tests/k6/auth/login.js",
		"auth-refresh-replay":        "load-tests/k6/auth/refresh-replay.js",
		"auth-refresh":               "load-tests/k6/auth/refresh.js",
		"ticket-read":                "load-tests/k6/ticket/read.js",
		"location":                   "load-tests/k6/location/steady.js",
		"dispatch-preview":           "load-tests/k6/dispatch/preview.js",
		"analytics":                  "load-tests/k6/analytics/queries.js",
		"gateway-read-mix":           "load-tests/k6/full-system/mixed.js",
		"gateway-parallel-reads":     "load-tests/k6/services/parallel-read.js",
		"services-parallel":          "load-tests/k6/services/parallel-read.js",
		"ticket-baseline":            "load-tests/k6/ticket/baseline.js",
		"ticket-write":               "load-tests/k6/ticket/write.js",
		"ticket-mixed":               "load-tests/k6/ticket/mixed.js",
		"ticket-saturation":          "load-tests/k6/ticket/saturation.js",
		"full":                       "load-tests/k6/full-system/mixed.js",
	}
}

func writeReports(directory string, summary reportpkg.Summary) error {

	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}

	writers := []struct {
		name  string
		write func(*os.File) error
	}{
		{"summary.json", func(file *os.File) error { return reportpkg.WriteJSON(file, summary) }},
		{"summary.csv", func(file *os.File) error { return reportpkg.WriteCSV(file, summary) }},
		{"report.md", func(file *os.File) error { return reportpkg.WriteMarkdown(file, summary) }},
	}
	for _, item := range writers {
		file, err := os.Create(filepath.Join(directory, item.name))

		if err != nil {
			return fmt.Errorf("create %s: %w", item.name, err)
		}

		writeErr := item.write(file)
		closeErr := file.Close()

		if writeErr != nil {
			return writeErr
		}

		if closeErr != nil {
			return closeErr
		}

	}
	return nil
}
func readJSON(path string, destination any) error {
	file, err := os.Open(path)

	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}

	defer file.Close()

	if err := json.NewDecoder(file).Decode(destination); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}

	return nil
}
func outputWriter(path string) (*os.File, func(), error) {

	if path == "" {
		return os.Stdout, func() {}, nil
	}

	file, err := os.Create(path)

	if err != nil {
		return nil, func() {}, err
	}

	return file, func() { _ = file.Close() }, nil
}
func delta(base, current *float64) any {

	if base == nil || current == nil || *base == 0 {
		return "N/A"
	}

	return percentDelta(*base, *current)
}
func latencyDelta(baseline, current reportpkg.Summary, previous, next *float64) any {
	if baseline.SustainableThroughput == nil || current.SustainableThroughput == nil {
		return nil
	}
	return delta(previous, next)
}

func percentDelta(base, current float64) any {

	if base == 0 {
		return "N/A"
	}

	return (current - base) / base * 100
}
