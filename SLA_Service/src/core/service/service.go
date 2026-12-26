package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"sla/models"
	"sla/src/core/repository"
)

type ruleStore interface {
	CreateRule(context.Context, *models.Rule) (*models.Rule, error)
	GetRule(context.Context, uuid.UUID) (*models.Rule, error)
	UpdateRule(context.Context, *models.Rule) (*models.Rule, error)
	DeleteRule(context.Context, uuid.UUID) (*models.Rule, error)
	ListRules(context.Context, models.RuleFilter) ([]*models.Rule, int64, error)
	MatchRule(context.Context, uuid.UUID, uuid.UUID, models.Priority) (*models.Rule, error)
}

type ticketStore interface {
	GetTicketSLA(context.Context, uuid.UUID) (*models.TicketSLA, error)
	ListSLAs(context.Context, models.SLAFilter) ([]*models.TicketSLA, int64, error)
	ListHistory(context.Context, uuid.UUID, int32, int32) ([]*models.History, int64, error)
	ApplyEvent(context.Context, models.TicketEvent, *models.Rule) error
	CheckDeadlines(context.Context, time.Time) error
}

type store interface {
	ruleStore
	ticketStore
}

var _ store = (*repository.Repository)(nil)

type Service struct{ repo store }

// New создаёт сервис правил и контроля SLA с хранилищем r.
func New(r store) *Service { return &Service{repo: r} }

// CreateRule проверяет правило и сохраняет его; хранилище заполняет ID,
// активность и временные метки в переданном v.
func (s *Service) CreateRule(c context.Context, v *models.Rule) (*models.Rule, error) {

	if e := v.Validate(); e != nil {
		return nil, e
	}

	return s.repo.CreateRule(c, v)
}

// GetRule возвращает правило по ID, включая неактивное, либо ErrNotFound.
func (s *Service) GetRule(c context.Context, id uuid.UUID) (*models.Rule, error) {
	return s.repo.GetRule(c, id)
}

// UpdateRule проверяет и полностью обновляет правило по v.ID.
// Хранилище записывает актуальные временные метки в v; отсутствие даёт ErrNotFound.
func (s *Service) UpdateRule(c context.Context, v *models.Rule) (*models.Rule, error) {

	if e := v.Validate(); e != nil {
		return nil, e
	}

	return s.repo.UpdateRule(c, v)
}

// DeleteRule деактивирует правило без удаления строки и возвращает обновлённое правило.
func (s *Service) DeleteRule(c context.Context, id uuid.UUID) (*models.Rule, error) {
	return s.repo.DeleteRule(c, id)
}

// ListRules возвращает страницу правил по фильтрам и общий счётчик хранилища.
// На пустой странице счётчик равен нулю.
func (s *Service) ListRules(c context.Context, f models.RuleFilter) ([]*models.Rule, int64, error) {
	return s.repo.ListRules(c, f)
}

// GetTicketSLA возвращает состояние SLA по ID заявки либо ErrNotFound.
func (s *Service) GetTicketSLA(c context.Context, id uuid.UUID) (*models.TicketSLA, error) {
	return s.repo.GetTicketSLA(c, id)
}

// ListSLAs возвращает страницу состояний SLA по фильтрам и общий счётчик,
// равный нулю на пустой странице.
func (s *Service) ListSLAs(c context.Context, f models.SLAFilter) ([]*models.TicketSLA, int64, error) {
	return s.repo.ListSLAs(c, f)
}

// ListHistory возвращает страницу истории SLA заявки от новых событий к старым
// и общий счётчик, равный нулю на пустой странице.
func (s *Service) ListHistory(c context.Context, id uuid.UUID, l, o int32) ([]*models.History, int64, error) {
	return s.repo.ListHistory(c, id, l, o)
}

// Consume считает рабочие сроки только для исполнимых карточек. Отсутствие
// норматива не блокирует Kafka: ApplyEvent сохраняет inbox без нового таймера.
// При завершении уже заведённого SLA используется сохранённый снимок правила.
func (s *Service) Consume(ctx context.Context, event models.TicketEvent) error {
	if event.EventID == "" || event.TicketID == uuid.Nil {
		return fmt.Errorf("%w: invalid ticket event", models.ErrInvalidArgument)
	}

	if event.DispatchKind == "REPORT" {
		return nil
	}

	// Старые продюсеры использовали общее событие и для терминальных переходов.
	if event.EventType == "ticket.status_changed" {
		switch event.Status {
		case "DONE":
			event.EventType = "ticket.completed"
		case "CANCELED":
			event.EventType = "ticket.canceled"
		}
	}

	switch event.EventType {
	case "ticket.completed", "ticket.canceled":
		return s.repo.ApplyEvent(ctx, event, nil)
	case "ticket.created", "ticket.updated", "ticket.assigned", "ticket.status_changed":
		// Только эти события описывают жизненный цикл выполняемой работы.
	default:
		return nil
	}

	if event.DispatchKind == "SUMMARY" {
		return nil
	}

	if event.DepartmentID == uuid.Nil || event.CategoryID == uuid.Nil || !event.Priority.Valid() {
		return s.repo.ApplyEvent(ctx, event, nil)
	}

	rule, err := s.repo.MatchRule(ctx, event.DepartmentID, event.CategoryID, event.Priority)
	if errors.Is(err, models.ErrNotFound) {
		return s.repo.ApplyEvent(ctx, event, nil)
	}
	if err != nil {
		return err
	}

	return s.repo.ApplyEvent(ctx, event, rule)
}

// CheckDeadlines фиксирует предупреждения и нарушения сроков активных SLA на момент now.
// Запись истории и событий outbox выполняется хранилищем в одной транзакции.
func (s *Service) CheckDeadlines(c context.Context, now time.Time) error {
	return s.repo.CheckDeadlines(c, now)
}
