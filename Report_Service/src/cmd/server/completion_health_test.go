package main

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
)

func TestCompletionFailureChangesKubernetesHealth(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		shutdown bool
		want     healthv1.HealthCheckResponse_ServingStatus
	}{
		{"unexpected consumer exit", false, healthv1.HealthCheckResponse_NOT_SERVING},
		{"normal shutdown", true, healthv1.HealthCheckResponse_SERVING},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			h := health.NewServer()

			if tc.shutdown {
				cancel()
			}

			superviseCompletion(ctx, func(context.Context) error { return errors.New("terminal failure") }, h, zap.NewNop())
			result, err := h.Check(context.Background(), &healthv1.HealthCheckRequest{})

			if err != nil || result.GetStatus() != tc.want {
				t.Fatalf("health=%s error=%v", result.GetStatus(), err)
			}
		})
	}
}
