package criticalticket

import (
	"context"
	"strings"

	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
	"testing"
)

func TestDescriptionReportsInspectionPriorityNotOdds(t *testing.T) {
	t.Parallel()
	got := description(criticalRiskPayload{
		AssetID: "lamp-42",
		Prediction: prediction{
			Score:       82.4,
			Probability: 77.6,
			Action:      "inspect now",
			Factors:     []string{"inspection is overdue"},
		},
	})
	for _, want := range []string{"lamp-42", "82.4/100", "inspect now", "inspection is overdue"} {
		if !strings.Contains(got, want) {
			t.Errorf("description() = %q, want %q", got, want)
		}
	}
	if strings.Contains(got, "%") || strings.Contains(got, "77.6") {
		t.Errorf("description() = %q, want no failure-probability estimate", got)
	}
}

// pendingReader отменяет контекст в момент первой выдачи: ошибка обработки не должна
// превратиться в чтение или подтверждение следующего сообщения той же партиции.
type pendingReader struct {
	cancel  context.CancelFunc
	fetched int
	commits int
}

func (r *pendingReader) FetchMessage(context.Context) (kafka.Message, error) {
	r.fetched++
	r.cancel()
	if r.fetched > 1 {
		return kafka.Message{}, context.Canceled
	}
	return kafka.Message{Offset: 3, Value: []byte("malformed")}, nil
}

func (r *pendingReader) CommitMessages(context.Context, ...kafka.Message) error {
	r.commits++
	return nil
}

func (r *pendingReader) Close() error { return nil }

func TestPendingCriticalEventNeverAdvancesOffset(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	reader := &pendingReader{cancel: cancel}
	worker := &Worker{reader: reader, logger: zap.NewNop()}

	if err := worker.Run(ctx); err != nil || reader.fetched != 1 || reader.commits != 0 {
		t.Fatalf("run=%v fetched=%d commits=%d; want one pending event", err, reader.fetched, reader.commits)
	}
}
