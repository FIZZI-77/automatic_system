package ticketconsumer

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"

	"sla/models"
)

type testReader struct {
	fetch  func(context.Context) (kafka.Message, error)
	commit func(context.Context, ...kafka.Message) error
}

func (r testReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	return r.fetch(ctx)
}

func (r testReader) CommitMessages(ctx context.Context, messages ...kafka.Message) error {
	return r.commit(ctx, messages...)
}

func (testReader) Close() error { return nil }

type consumeFunc func(context.Context, models.TicketEvent) error

func (f consumeFunc) Consume(ctx context.Context, event models.TicketEvent) error {
	return f(ctx, event)
}

type sendFunc func(context.Context, kafka.Message) error

func (f sendFunc) write(ctx context.Context, message kafka.Message) error { return f(ctx, message) }
func (sendFunc) Close() error                                             { return nil }

// Один сценарий запускает основной цикл до следующего чтения или терминального
// отказа и проверяет порядок всех наблюдаемых действий, а не только счётчики.
func TestRunConfirmsOnlyAfterHandling(t *testing.T) {
	const (
		terminal = `{"event_type":"ticket.completed","event_id":"e1","id":"14957277-d7d5-48ac-9fc5-3ab75db22f8f"}`
		ignored  = `{"event_type":"ticket.feedback_submitted"}`
	)

	cases := []struct {
		name      string
		payload   string
		commits   []error
		writes    []error
		wantError error
		wantSteps []string
	}{
		{"terminal and code 7", terminal, []error{fmt.Errorf("coordinator: %w", kafka.RequestTimedOut), nil}, nil, nil,
			[]string{"fetch", "consume", "commit", "commit", "next"}},
		{"irrelevant and coordinator moved", ignored, []error{kafka.NotCoordinatorForGroup, nil}, nil, nil,
			[]string{"fetch", "commit", "commit", "next"}},
		{"invalid and transient DLQ then commit timeout", "{", []error{context.DeadlineExceeded, nil}, []error{kafka.WriteErrors{kafka.NotLeaderForPartition}, nil}, nil,
			[]string{"fetch", "dlq", "dlq", "commit", "commit", "next"}},
		{"invalid and DLQ forbidden", "{", nil, []error{kafka.TopicAuthorizationFailed}, kafka.TopicAuthorizationFailed,
			[]string{"fetch", "dlq"}},
		{"commit forbidden", terminal, []error{kafka.GroupAuthorizationFailed}, nil, kafka.GroupAuthorizationFailed,
			[]string{"fetch", "consume", "commit"}},
		{"group generation lost", ignored, []error{kafka.IllegalGeneration}, nil, kafka.IllegalGeneration,
			[]string{"fetch", "commit"}},
		{"already in DLQ and group rebalance", "{", []error{kafka.RebalanceInProgress}, []error{nil}, kafka.RebalanceInProgress,
			[]string{"fetch", "dlq", "commit"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				source := kafka.Message{Topic: "tickets", Partition: 2, Offset: 18, Value: []byte(tc.payload)}
				var steps []string
				var commits, writes int

				w := Worker{topic: "tickets", log: zap.NewNop()}
				w.reader = testReader{
					fetch: func(context.Context) (kafka.Message, error) {
						if len(steps) != 0 {
							steps = append(steps, "next")
							cancel()
							return kafka.Message{}, context.Canceled
						}

						steps = append(steps, "fetch")
						return source, nil
					},
					commit: func(attempt context.Context, messages ...kafka.Message) error {
						steps = append(steps, "commit")

						if commits >= len(tc.commits) || len(messages) != 1 || !reflect.DeepEqual(messages[0], source) {
							t.Fatalf("unexpected commit #%d: %+v", commits+1, messages)
						}

						if _, ok := attempt.Deadline(); !ok {
							t.Fatal("commit lacks a deadline")
						}

						commits++
						return tc.commits[commits-1]
					},
				}

				w.s = consumeFunc(func(_ context.Context, ev models.TicketEvent) error {
					steps = append(steps, "consume")

					if ev.EventID != "e1" || ev.EventType != "ticket.completed" {
						t.Fatalf("unexpected event: %+v", ev)
					}

					return nil
				})

				w.writer = sendFunc(func(_ context.Context, m kafka.Message) error {
					steps = append(steps, "dlq")

					if writes >= len(tc.writes) || m.Topic != "tickets.dlq" || header(m, "x-original-offset") != "18" {
						t.Fatalf("unexpected DLQ write #%d: %+v", writes+1, m)
					}

					writes++
					return tc.writes[writes-1]
				})

				err := w.Run(ctx)
				if !errors.Is(err, tc.wantError) || !reflect.DeepEqual(steps, tc.wantSteps) {
					t.Fatalf("got %v, %v; want %v, %v", steps, err, tc.wantSteps, tc.wantError)
				}
			})
		})
	}
}

func TestRunCancelsPendingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var reads, commits int
		worker := Worker{log: zap.NewNop(), reader: testReader{
			fetch: func(context.Context) (kafka.Message, error) {
				reads++
				return kafka.Message{Value: []byte(`{"event_type":"other"}`)}, nil
			},
			commit: func(context.Context, ...kafka.Message) error {
				commits++
				return kafka.RequestTimedOut
			},
		}}

		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()

		synctest.Wait()
		start := time.Now()
		cancel()

		if err := <-done; err != nil || reads != 1 || commits != 1 || time.Since(start) != 0 {
			t.Fatalf("cancel: err=%v reads=%d commits=%d waited=%s", err, reads, commits, time.Since(start))
		}
	})
}

func TestRunFetchTimeoutIsNotShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var reads int
		worker := Worker{log: zap.NewNop(), reader: testReader{
			fetch: func(context.Context) (kafka.Message, error) {
				reads++

				if reads == 1 {
					return kafka.Message{}, context.DeadlineExceeded
				}

				return kafka.Message{}, kafka.GroupAuthorizationFailed
			},
		}}

		if err := worker.Run(context.Background()); !errors.Is(err, kafka.GroupAuthorizationFailed) || reads != 2 {
			t.Fatalf("fetches=%d err=%v", reads, err)
		}
	})
}
