package telemetry

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

func TestTicketStatusCollectorSnapshots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		collector := &ticketStatusCollector{}
		registry := prometheus.NewRegistry()
		registry.MustRegister(collector)

		const metricName = "ticket_current_status_count"

		before, err := registry.Gather()

		if err != nil || len(before) != 0 {
			t.Fatalf("Gather before first successful query returned %d metrics, error=%v; want no metrics", len(before), err)
		}

		var calls atomic.Int32
		done := make(chan struct{})

		go func() {
			defer close(done)

			collector.run(ctx, func(ctx context.Context) (map[string]int64, error) {
				call := calls.Add(1)

				switch call {
				case 1:
					return map[string]int64{"NEW": 3, "DONE": 0}, nil
				case 2:
					return nil, errors.New("temporary database failure")
				default:
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}, zap.NewNop())
		}()

		synctest.Wait()
		families, err := registry.Gather()

		if err != nil || len(families) != 2 {
			t.Fatalf("Gather after successful query returned %d families, error=%v; want two families", len(families), err)
		}

		counts := make(map[string]float64)

		for _, family := range families {
			if family.GetName() != metricName {
				continue
			}

			for _, metric := range family.GetMetric() {
				counts[metric.GetLabel()[0].GetValue()] = metric.GetGauge().GetValue()
			}
		}

		if done, ok := counts["DONE"]; len(counts) != 2 || !ok || done != 0 || counts["NEW"] != 3 {
			t.Fatalf("Gather counts = %v, want NEW=3 and DONE=0", counts)
		}

		snapshot := collector.latest.Load()
		time.Sleep(ticketStatusSnapshotInterval)
		synctest.Wait()

		afterFailure := calls.Load()

		if got := collector.latest.Load(); afterFailure != 2 || got != snapshot {
			t.Fatalf("snapshot after failure changed: calls = %d, snapshot preserved = %t", afterFailure, got == snapshot)
		}

		time.Sleep(ticketStatusSnapshotInterval + ticketStatusSnapshotTimeout)
		synctest.Wait()

		afterDeadline := calls.Load()

		if got := collector.latest.Load(); afterDeadline != 3 || got != snapshot {
			t.Fatalf("snapshot after deadline changed: calls = %d, snapshot preserved = %t", afterDeadline, got == snapshot)
		}

		cancel()
		<-done
	})
}
