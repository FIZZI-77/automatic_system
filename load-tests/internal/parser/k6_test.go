package parser

import (
	"strings"
	"testing"
)

func TestK6Summary(t *testing.T) {
	t.Parallel()
	input := `{"metrics":{"http_req_duration":{"values":{"p(99)":30}},"http_req_failed":{"values":{"rate":0}},"http_req_duration{phase:measurement}":{"values":{"p(95)":50}}}}`
	got, err := K6Summary(strings.NewReader(input), 100)
	if err != nil || !got.Measurement || got.P95MS == nil || *got.P95MS != 50 || got.P99MS != nil || got.ErrorRate != nil {
		t.Fatalf("K6Summary = %+v, %v, want measurement p95=50 and missing p99/error rate", got, err)
	}
}

func TestK6Stages(t *testing.T) {
	t.Parallel()
	input := `[{"name":"25","measurement":true,"target_iterations_per_second":25,"throughput":24,"dropped_iterations":0,"p99_ms":null}]`
	stages, err := K6Stages(strings.NewReader(input))
	if err != nil || len(stages) != 1 {
		t.Fatalf("K6Stages = %+v, %v, want one stage", stages, err)
	}
	got := stages[0]
	if got.Throughput == nil || *got.Throughput != 24 || got.DroppedIterations == nil || *got.DroppedIterations != 0 || got.P99MS != nil {
		t.Fatalf("K6Stages = %+v, want measured throughput, zero drops and unavailable p99", got)
	}
}
