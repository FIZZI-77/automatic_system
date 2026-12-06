package delivery

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel"
	"go.uber.org/zap"
	"notification/src/core/repository"
	"notification/src/infrastructure/sender"
	"time"
)

type Worker struct {
	repo    *repository.Repository
	senders map[string]sender.Sender
	log     *zap.Logger
}

func New(r *repository.Repository, s map[string]sender.Sender, l *zap.Logger) *Worker {
	return &Worker{repo: r, senders: s, log: l}
}
func (w *Worker) Run(ctx context.Context) error {
	meter := otel.Meter("notification/delivery")
	oldest, err := meter.Float64Gauge("notification_delivery_oldest_seconds")
	if err != nil {
		return err
	}
	dead, err := meter.Int64Gauge("notification_delivery_dead")
	if err != nil {
		return err
	}
	nextInspection := time.Time{}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if now := time.Now(); !now.Before(nextInspection) {
			nextInspection = now.Add(15 * time.Second)
			inspectCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			err := w.repo.ExpireExhaustedDeliveries(inspectCtx)
			if err == nil {
				var age float64
				var count int64
				age, count, err = w.repo.DeliveryQueueStatus(inspectCtx)
				if err == nil {
					oldest.Record(inspectCtx, age)
					dead.Record(inspectCtx, count)
				}
			}
			cancel()
			if err != nil && ctx.Err() == nil {
				w.log.Warn("inspect notification delivery queue", zap.Error(err))
			}
		}
		for range 100 {
			d, n, e := w.repo.ClaimDelivery(ctx)

			if errors.Is(e, pgx.ErrNoRows) {
				break
			}

			if e != nil {
				if ctx.Err() == nil {
					w.log.Warn("claim notification delivery", zap.Error(e))
				}
				break
			}

			s := w.senders[d.Channel]

			if s == nil {
				s = sender.Disabled{Channel: d.Channel}
			}

			sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			provider, e := s.Send(sendCtx, d, n)
			cancel()

			if e == nil {
				e = w.repo.DeliverySent(ctx, d.ID, d.Attempts, provider)
			} else {

				permanent := errors.Is(e, sender.ErrPermanent)
				if permanent && d.Channel == "PUSH" {
					if err := w.repo.DeactivateToken(ctx, d.Recipient); err != nil {
						w.log.Warn("deactivate push token", zap.Error(err))
					}
				}
				e = w.repo.DeliveryFailed(ctx, d, e.Error(), permanent)
			}

			if e != nil {
				w.log.Error("delivery update failed", zap.Error(e))
			}

		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
