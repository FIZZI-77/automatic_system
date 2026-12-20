package simulator

import (
	"context"
	"fmt"
	"log"
	"time"
)

type Runner struct {
	cfg    Config
	route  Route
	sender Sender
	logger *log.Logger
}

func NewRunner(cfg Config, route Route, sender Sender, logger *log.Logger) *Runner {
	return &Runner{cfg: cfg, route: route, sender: sender, logger: logger}
}

// Run отправляет точки в физическом темпе либо воспроизводит архивные измерения без подмены времени.
func (r *Runner) Run(ctx context.Context) error {
	if err := r.route.Validate(); err != nil {
		return err
	}

	r.logger.Printf("transponder simulator started: %s route=%q points=%d", r.cfg.String(), r.route.Name, len(r.route.Points))

	recorded := now().UTC()
	if !r.cfg.ReplayStart.IsZero() {
		recorded = r.cfg.ReplayStart
	}

	sequence := r.cfg.SequenceStart
	if sequence == 0 {
		sequence = uint64(now().UnixNano())
	}

	var speed float64
	for index := 0; ctx.Err() == nil; index = (index + 1) % len(r.route.Points) {
		point := r.route.Points[index]
		next := r.route.Points[(index+1)%len(r.route.Points)]
		if !r.cfg.ReplayStart.IsZero() && recorded.After(now()) {
			return fmt.Errorf("replay point %d is in the future; choose an earlier REPLAY_START", index)
		}

		event := NewEvent(r.cfg, point, next, sequence, recorded)
		event.Payload.SpeedKMH = speed

		if err := r.sender.Send(ctx, event); err != nil {
			return fmt.Errorf("point %d sequence %d: %w", index, sequence, err)
		}

		r.logger.Printf("position sent: sequence=%d latitude=%.6f longitude=%.6f speed=%.1f", sequence, point.Latitude, point.Longitude, speed)
		if index == len(r.route.Points)-1 && !r.cfg.LoopRoute {
			return nil
		}

		if sequence >= 1<<63-1 {
			return fmt.Errorf("device sequence exhausted")
		}

		arrival, err := r.nextMeasurement(ctx, point, next, recorded)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("route leg after point %d: %w", index, err)
		}

		if !arrival.After(recorded) {
			return fmt.Errorf("measurement clock did not advance after point %d", index)
		}

		speed = distanceKM(point, next) / arrival.Sub(recorded).Hours()
		recorded = arrival
		sequence++
	}

	return nil
}

// nextMeasurement сохраняет физическое время участка и отделяет его от темпа доставки архивных точек.
func (r *Runner) nextMeasurement(ctx context.Context, from, to Point, recorded time.Time) (time.Time, error) {
	travel, err := legDuration(r.cfg, from, to)
	if err != nil {
		return time.Time{}, err
	}

	if !r.cfg.ReplayStart.IsZero() {
		if err := wait(ctx, r.cfg.Interval); err != nil {
			return time.Time{}, err
		}

		return recorded.Add(travel), nil
	}

	if err := wait(ctx, travel); err != nil {
		return time.Time{}, err
	}

	return now().UTC(), nil
}

var now = func() time.Time { return time.Now() }

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
