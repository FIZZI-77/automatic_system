package completionconsumer

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"report/models"

	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
)

type scriptedReader struct {
	fetch  func(context.Context) (kafka.Message, error)
	commit func(context.Context, ...kafka.Message) error
}

func (r scriptedReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	return r.fetch(ctx)
}

func (r scriptedReader) CommitMessages(ctx context.Context, messages ...kafka.Message) error {
	return r.commit(ctx, messages...)
}

func (scriptedReader) Close() error { return nil }

type sendFunc func(context.Context, kafka.Message) error

func (f sendFunc) writeMessage(ctx context.Context, message kafka.Message) error {
	return f(ctx, message)
}

func (sendFunc) Close() error { return nil }

type processFunc func(context.Context, models.CompletionReport) (models.CompletionReportResult, error)

func (f processFunc) Process(ctx context.Context, message models.CompletionReport) (models.CompletionReportResult, error) {
	return f(ctx, message)
}

func (processFunc) Compensate(context.Context, models.CompletionCompensation) error {
	panic("unexpected compensation")
}

func completionRequest(payload string) kafka.Message {
	return kafka.Message{
		Topic: "tickets", Partition: 3, Offset: 41,
		Key:     []byte("report"),
		Headers: []kafka.Header{{Key: "event_type", Value: []byte(requestedEvent)}},
		Value:   []byte(payload),
	}
}

// TestRunRetriesSameOffsetAfterCoordinatorChange проверяет полный цикл:
// один PDF и результат, два commit одного offset, затем следующее чтение.
func TestRunRetriesSameOffsetAfterCoordinatorChange(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	msg := completionRequest(`{"work_report_id":"report","requested_by":"requester"}`)
	var calls []string
	var confirmations int

	reader := scriptedReader{
		fetch: func(context.Context) (kafka.Message, error) {
			calls = append(calls, "fetch")

			if len(calls) == 1 {
				return msg, nil
			}

			cancel()
			return kafka.Message{}, context.Canceled
		},
		commit: func(attempt context.Context, messages ...kafka.Message) error {
			calls = append(calls, "commit")

			if len(messages) != 1 || !reflect.DeepEqual(messages[0], msg) {
				t.Fatalf("different offset: %+v", messages)
			}

			if _, ok := attempt.Deadline(); !ok {
				t.Fatal("commit has no deadline")
			}

			confirmations++

			if confirmations == 1 {
				return fmt.Errorf("commit: %w", kafka.NotCoordinatorForGroup)
			}

			return nil
		},
	}

	w := Worker{
		reader: reader, resultTopic: "reports", logger: zap.NewNop(),
		processor: processFunc(func(context.Context, models.CompletionReport) (models.CompletionReportResult, error) {
			calls = append(calls, "generate")
			return models.CompletionReportResult{FileID: "f", Name: "act.pdf"}, nil
		}),
		writer: sendFunc(func(_ context.Context, result kafka.Message) error {
			calls = append(calls, "publish")

			if result.Topic != "reports" || header(result.Headers, "event_type") != "ticket.completion_report.generated.v1" {
				t.Fatalf("wrong result: %+v", result)
			}

			return nil
		}),
	}

	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}

	want := []string{"fetch", "generate", "publish", "commit", "commit", "fetch"}

	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("sequence %v, want %v", calls, want)
	}
}

func TestRunDoesNotAdvanceOnPermanentCommitFailure(t *testing.T) {
	t.Parallel()

	causes := []error{kafka.GroupAuthorizationFailed, kafka.IllegalGeneration, kafka.UnknownMemberId, kafka.RebalanceInProgress}

	for _, cause := range causes {
		t.Run(cause.Error(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			reads, commits := 0, 0
			reader := scriptedReader{
				fetch: func(context.Context) (kafka.Message, error) {
					reads++

					if reads > 1 {
						t.Fatal("advanced past pending offset")
					}

					return kafka.Message{Offset: 15}, nil
				},
				commit: func(context.Context, ...kafka.Message) error {
					commits++
					return cause
				},
			}

			w := Worker{reader: reader, logger: zap.NewNop()}

			if err := w.Run(ctx); !errors.Is(err, cause) || reads != 1 || commits != 1 {
				t.Fatalf("reads=%d commits=%d error=%v", reads, commits, err)
			}
		})
	}
}

func TestRunCancelsUnconfirmedOffset(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{})
	done := make(chan error, 1)
	commits := 0

	reader := scriptedReader{
		fetch: func(context.Context) (kafka.Message, error) {
			return kafka.Message{Offset: 5}, nil
		},
		commit: func(context.Context, ...kafka.Message) error {
			commits++

			if commits == 1 {
				close(started)
			}

			return kafka.GroupCoordinatorNotAvailable
		},
	}

	w := Worker{reader: reader, logger: zap.NewNop()}
	go func() { done <- w.Run(ctx) }()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("commit did not start")
	}

	cancel()

	select {
	case err := <-done:
		if err != nil || commits != 1 {
			t.Fatalf("commits=%d err=%v", commits, err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel blocked")
	}
}

func TestRunRetriesDLQBeforeCommit(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	msg := completionRequest("{")
	var sent []kafka.Message

	reader := scriptedReader{
		fetch: func(context.Context) (kafka.Message, error) { return msg, nil },
		commit: func(_ context.Context, messages ...kafka.Message) error {
			if len(sent) != 2 || len(messages) != 1 || messages[0].Offset != msg.Offset {
				t.Fatal("acknowledged ahead of DLQ")
			}

			cancel()
			return nil
		},
	}

	w := Worker{
		reader: reader, requestTopic: "tickets", logger: zap.NewNop(),
		writer: sendFunc(func(_ context.Context, message kafka.Message) error {
			sent = append(sent, message)

			if len(sent) == 1 {
				return kafka.WriteErrors{kafka.NotEnoughReplicas}
			}

			return nil
		}),
	}

	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}

	if len(sent) != 2 || !reflect.DeepEqual(sent[0], sent[1]) {
		t.Fatalf("changed DLQ payload: %+v", sent)
	}

	if sent[0].Topic != "tickets.dlq" || string(sent[0].Key) != string(msg.Key) || len(sent[0].Headers) != len(msg.Headers)+1 {
		t.Fatalf("invalid DLQ envelope: %+v", sent[0])
	}
}

func TestRunDoesNotPublishFailureDuringShutdown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reader := scriptedReader{
		fetch: func(context.Context) (kafka.Message, error) {
			return completionRequest("{}"), nil
		},
		commit: func(context.Context, ...kafka.Message) error {
			t.Fatal("commit during shutdown")
			return nil
		},
	}

	w := Worker{
		reader: reader, logger: zap.NewNop(),
		processor: processFunc(func(context.Context, models.CompletionReport) (models.CompletionReportResult, error) {
			cancel()
			return models.CompletionReportResult{}, context.Canceled
		}),
		writer: sendFunc(func(context.Context, kafka.Message) error {
			t.Fatal("published failure on shutdown")
			return nil
		}),
	}

	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}
}
