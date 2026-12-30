package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"dispatch/models"
	"dispatch/src/core/repository"

	brigadev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/brigade/v1"
	locationv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/location/v1"
	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"go.uber.org/zap"
)

type Dependencies struct {
	Tickets  ticketv1.TicketServiceClient
	Brigades brigadev1.BrigadeServiceClient
	Location locationv1.LocationServiceClient
	Routing  routingv1.RoutingServiceClient
}

type Service struct {
	repo *repository.Repository
	deps Dependencies
	ttl  time.Duration
	log  *zap.Logger
}

// New создаёт сервис диспетчеризации, требуя хранилище и всех клиентов deps.
// Неположительный ttl заменяет на две минуты, nil logger — на журнал без вывода.
func New(repo *repository.Repository, deps Dependencies, ttl time.Duration, logger *zap.Logger) (*Service, error) {

	if repo == nil || deps.Tickets == nil || deps.Brigades == nil || deps.Location == nil || deps.Routing == nil {
		return nil, errors.New("dispatch: all dependencies are required")
	}

	if ttl <= 0 {
		ttl = 2 * time.Minute
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	return &Service{repo: repo, deps: deps, ttl: ttl, log: logger}, nil
}

// Cleanup обрабатывает до 100 компенсаций и просроченных операций.
// Ошибка одной операции не мешает обработке остальных; ошибки объединяются.
func (s *Service) Cleanup(ctx context.Context) error {
	const batchSize = 100
	items, err := s.repo.Expire(ctx, batchSize)

	if err != nil {
		return err
	}

	var cleanupErr error

	for _, item := range items {
		if err := s.cleanupExpired(ctx, item); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("cleanup dispatch %s: %w", item.ID, err))
		}
	}

	return cleanupErr
}

// cleanupExpired проверяет claim под блокировкой на primary. Повтор и ручная
// сверка сохраняются до освобождения блокировки; старый claim не затрёт новый.
func (s *Service) cleanupExpired(ctx context.Context, item *models.Operation) (err error) {
	if item.CleanupClaim == nil {
		return fmt.Errorf("missing cleanup claim for %s", item.ID)
	}

	id, claim := item.ID, *item.CleanupClaim
	releaseLock, acquired, err := s.repo.TryOperationLock(ctx, item.ID)
	if err != nil || !acquired {
		return err
	}

	defer func() { err = errors.Join(err, releaseLock()) }()

	item, err = s.repo.ClaimedCleanup(ctx, id, claim)
	if errors.Is(err, models.ErrNotFound) {
		return s.repo.ReleaseSettledClaim(ctx, id, claim)
	}

	if err != nil {
		return err
	}

	err = s.reconcileExpired(ctx, item)
	failure, review := cleanupDisposition(err)
	recordErr := s.repo.FinishCleanup(ctx, item.ID, claim, failure, review)

	return errors.Join(err, recordErr)
}

// reconcileExpired меняет только подтверждённо принадлежащие операции ресурсы.
// Неоднозначный исход не снимает уникальную блокировку резерва.
func (s *Service) reconcileExpired(ctx context.Context, item *models.Operation) (err error) {
	if err := requireCleanupIdentity(item); err != nil {
		return err
	}

	compensationCtx := compensationContext(ctx, item)

	if item.ReleasePending {
		return s.releaseOperation(compensationCtx, item)
	}

	if item.RouteCleanupID != nil && item.Status != models.StatusConfirming {
		if err = s.cancelOwnedRoute(compensationCtx, item, *item.RouteCleanupID); err != nil {
			return err
		}

		if err = s.repo.CompleteRouteCleanup(ctx, item.ID, *item.RouteCleanupID); err != nil {
			return err
		}
	}

	if time.Now().UTC().Before(item.ExpiresAt) {
		return nil
	}

	switch item.Status {
	case models.StatusConfirming:
		_, _, err = s.resolveConfirmation(compensationCtx, item, item.RequestedBy)

		if err != nil {
			return err
		}

	case models.StatusReserved:

		var expired *models.Operation
		expired, err = s.repo.SetExpired(ctx, item.ID, "dispatch operation expired", item.Version)
		if err == nil && expired.ReleasePending {
			return s.releaseOperation(compensationCtx, expired)
		}
	case models.StatusPending:
		_, err = s.repo.SetExpired(ctx, item.ID, "dispatch operation expired", item.Version)
	}

	if errors.Is(err, models.ErrConflict) {
		return nil
	}

	return err
}
