package main

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
)

func TestSuperviseHealth(t *testing.T) {
	for _, tc := range []struct {
		name     string
		canceled bool
		err      error
		want     healthv1.HealthCheckResponse_ServingStatus
	}{
		{"fatal", false, errors.New("authorization failed"), healthv1.HealthCheckResponse_NOT_SERVING},
		{"unexpected clean return", false, nil, healthv1.HealthCheckResponse_NOT_SERVING},
		{"normal shutdown", true, context.Canceled, healthv1.HealthCheckResponse_SERVING},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			probe := health.NewServer()
			supervise(ctx, "ticket consumer", func(context.Context) error {
				if tc.canceled {
					cancel()
				}

				return tc.err
			}, probe, zap.NewNop())

			res, err := probe.Check(context.Background(), &healthv1.HealthCheckRequest{})
			if err != nil || res.GetStatus() != tc.want {
				t.Fatalf("health = %v, %v; want %v", res, err, tc.want)
			}
		})
	}
}
