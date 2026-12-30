package completionconsumer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"report/models"

	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
)

// TestResultAddressesRequester проверяет одинаковую адресацию успеха и ошибки.
func TestResultAddressesRequester(t *testing.T) {
	input := models.CompletionReport{
		WorkReportID: "report",
		RequestedBy:  "requester",
		Ticket:       models.CompletionTicket{ID: "ticket"},
	}
	result := models.CompletionReportResult{FileID: "file", Name: "act.pdf"}

	for _, tc := range []struct {
		name     string
		cause    error
		wantFile bool
		wantCode string
	}{
		{"generated", nil, true, ""},
		{"failed", errors.New("generation failed"), false, ""},
		{"failed", fmt.Errorf("photos: %w", models.ErrCompletionBudget), false, "COMPLETION_BUDGET_EXCEEDED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event, payload := resultEvent(input, result, tc.cause)
			if event != "ticket.completion_report."+tc.name+".v1" {
				t.Fatalf("unexpected event: %s", event)
			}

			if payload["requested_by"] != input.RequestedBy || payload["ticket_id"] != input.Ticket.ID || payload["work_report_id"] != input.WorkReportID {
				t.Fatalf("missing recipient or resource: %v", payload)
			}

			code, hasCode := payload["failure_code"]
			if hasCode != (tc.wantCode != "") || hasCode && code != tc.wantCode {
				t.Fatalf("unexpected completion failure code: %v", code)
			}

			if tc.cause != nil && payload["error"] != tc.cause.Error() {
				t.Fatal("lost original failure reason")
			}

			_, hasFile := payload["file_id"]
			if hasFile != tc.wantFile {
				t.Fatalf("file disclosure in %s: %v", event, payload)
			}
		})
	}
}

// TestLostAcknowledgementKeepsResult повторяет неопределённую запись без смены файла или event_id.
func TestLostAcknowledgementKeepsResult(t *testing.T) {
	msg := kafka.Message{
		Key:     []byte("report"),
		Value:   []byte(`{"file_id":"first-document"}`),
		Headers: []kafka.Header{{Key: "event_id", Value: []byte("result-event")}},
	}
	attempts := 0
	send := func(_ context.Context, got kafka.Message) error {
		attempts++
		if !bytes.Equal(got.Value, msg.Value) || header(got.Headers, "event_id") != "result-event" {
			t.Fatalf("changed result on attempt %d: %+v", attempts, got)
		}
		if attempts == 1 {
			return errors.New("broker acknowledgement lost")
		}

		return nil
	}

	if err := publishResult(context.Background(), msg, zap.NewNop(), send); err != nil || attempts != 2 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}
