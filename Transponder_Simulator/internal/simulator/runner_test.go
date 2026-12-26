package simulator

import (
	"context"
	"errors"
	"io"
	"log"
	"sync"
	"testing"
	"time"
)

type recordingSender struct {
	mu     sync.Mutex
	events []Event
	err    error
}

func (s *recordingSender) Send(_ context.Context, event Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
	return s.err
}

func TestRunnerSendsRouteOnceInOrder(t *testing.T) {
	sender := &recordingSender{}
	runner := NewRunner(
		Config{VehicleID: "v", BrigadeID: "b", DeviceID: "d", Interval: time.Millisecond,
			ReplayStart: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), DefaultSpeed: 35, SequenceStart: 1},
		Route{Points: []Point{{Latitude: 1}, {Latitude: 2}, {Latitude: 3}}},
		sender, log.New(io.Discard, "", 0),
	)

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(sender.events) != 3 {
		t.Fatalf("events = %d, want 3", len(sender.events))
	}

	first := sender.events[0]
	second := sender.events[1]
	if first.Payload.Sequence != 1 || second.Payload.Sequence != 2 || !first.OccurredAt.Equal(runner.cfg.ReplayStart) {
		t.Fatalf("unexpected device sequence or replay start: %+v, %+v", first, second)
	}

	travel := second.OccurredAt.Sub(first.OccurredAt)
	if travel < 3*time.Hour || travel > 4*time.Hour || second.Payload.SpeedKMH < 34.99 || second.Payload.SpeedKMH > 35.01 {
		t.Fatalf("one degree travelled in %v at %.2f km/h", travel, second.Payload.SpeedKMH)
	}

	for index, event := range sender.events {

		if event.Payload.Sequence == 0 || event.Payload.Latitude != float64(index+1) {
			t.Fatalf("event %d = %+v", index, event.Payload)
		}

		if index > 0 && event.Payload.Sequence <= sender.events[index-1].Payload.Sequence {
			t.Fatalf("event %d sequence = %d, previous = %d", index, event.Payload.Sequence, sender.events[index-1].Payload.Sequence)
		}

	}
}

func TestRunnerStopsOnSenderError(t *testing.T) {
	senderErr := errors.New("send failed")
	runner := NewRunner(
		Config{Interval: time.Millisecond},
		Route{Points: []Point{{}}},
		&recordingSender{err: senderErr}, log.New(io.Discard, "", 0),
	)
	err := runner.Run(context.Background())

	if err == nil || !errors.Is(err, senderErr) {
		t.Fatalf("Run() error = %v", err)
	}

}

func TestRunnerStopsCleanlyOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := NewRunner(
		Config{LoopRoute: true, Interval: time.Hour},
		Route{Points: []Point{{}}},
		&recordingSender{}, log.New(io.Discard, "", 0),
	)

	if err := runner.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

}
