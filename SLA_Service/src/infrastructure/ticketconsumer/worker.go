package ticketconsumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"sla/models"
	"sla/pkg/telemetry"
	"sla/src/core/service"

	"github.com/google/uuid"
	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
)

type Worker struct {
	reader *kafka.Reader
	s      *service.Service
	log    *zap.Logger
	group  string
	topic  string
	writer *kafka.Writer
}

func New(brokers []string, topic, group string, s *service.Service, l *zap.Logger) *Worker {
	return &Worker{
		reader: kafka.NewReader(kafka.ReaderConfig{
			Brokers:        brokers,
			Topic:          topic,
			GroupID:        group,
			MinBytes:       1,
			MaxBytes:       10e6,
			CommitInterval: 0,
		}),
		s:     s,
		log:   l,
		group: group,
		topic: topic,
		writer: &kafka.Writer{
			Addr:         kafka.TCP(brokers...),
			RequiredAcks: kafka.RequireAll,
		},
	}
}

func (w *Worker) Close() error {
	return errors.Join(w.reader.Close(), w.writer.Close())
}

type payload struct {
	DispatchKind string    `json:"dispatch_kind"`
	OccurredAt   time.Time `json:"occurred_at"`
	EventID      string    `json:"event_id"`
	EventType    string    `json:"event_type"`
	ID           string    `json:"id"`
	TicketID     string    `json:"ticket_id"`
	DepartmentID string    `json:"department_id"`
	CategoryID   string    `json:"category_id"`
	Priority     string    `json:"priority"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (w *Worker) Run(ctx context.Context) error {
	for {
		m, e := w.reader.FetchMessage(ctx)

		if e != nil {

			if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return nil
			}

			w.log.Warn("fetch ticket event failed; retrying", zap.Error(e))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				continue
			}
		}

		messageCtx, span := telemetry.StartKafkaConsumer(ctx, m, w.group)
		event, relevant, parseErr := decodeTicketEvent(m)
		if parseErr != nil {
			telemetry.End(span, parseErr)
			w.log.Error("invalid ticket event", zap.Error(parseErr))

			if err := w.publishDLQ(messageCtx, m, parseErr); err != nil {
				return err
			}
			if err := w.reader.CommitMessages(ctx, m); err != nil {
				return err
			}

			continue
		}

		if !relevant {
			if err := w.reader.CommitMessages(ctx, m); err != nil {
				telemetry.End(span, err)
				return err
			}

			telemetry.End(span, nil)
			continue
		}

		e = retryCurrent(messageCtx, func() error { return w.s.Consume(messageCtx, event) }, func(attempt int, retryErr error) {
			w.log.Error("ticket event processing failed; retrying current offset", zap.Int("attempt", attempt), zap.Int64("offset", m.Offset), zap.Error(retryErr))
		})

		if e != nil {
			telemetry.End(span, e)
			return nil
		}

		if e = w.reader.CommitMessages(ctx, m); e != nil {
			telemetry.End(span, e)
			return e
		}

		telemetry.End(span, nil)
	}
}

// decodeTicketEvent отделяет рабочие переходы от остальных сообщений общего топика.
// Для закрытия известного таймера достаточно ID заявки: старое событие может
// не содержать ведомство, категорию и данные для повторного подбора правила.
func decodeTicketEvent(message kafka.Message) (models.TicketEvent, bool, error) {
	var p payload
	if err := json.Unmarshal(message.Value, &p); err != nil {
		return models.TicketEvent{}, false, err
	}

	if p.EventType == "" {
		p.EventType = header(message, "event_type")
	}

	switch p.EventType {
	case "ticket.created", "ticket.updated", "ticket.assigned",
		"ticket.status_changed", "ticket.completed", "ticket.canceled":
		// Только эти события описывают жизненный цикл заявки.
	case "":
		return models.TicketEvent{}, false, errors.New("ticket event type is missing")
	default:
		return models.TicketEvent{}, false, nil
	}

	if p.EventID == "" {
		p.EventID = header(message, "event_id")
	}
	if p.EventID == "" {
		return models.TicketEvent{}, false, errors.New("ticket event ID is missing")
	}

	if p.TicketID == "" {
		p.TicketID = p.ID
	}

	ticket, err := uuid.Parse(p.TicketID)
	if err != nil || ticket == uuid.Nil {
		return models.TicketEvent{}, false, fmt.Errorf("invalid ticket ID: %q", p.TicketID)
	}

	department, err := optionalEventUUID(p.DepartmentID)
	if err != nil {
		return models.TicketEvent{}, false, fmt.Errorf("department ID: %w", err)
	}

	category, err := optionalEventUUID(p.CategoryID)
	if err != nil {
		return models.TicketEvent{}, false, fmt.Errorf("category ID: %w", err)
	}

	updated := p.UpdatedAt
	if !p.OccurredAt.IsZero() {
		updated = p.OccurredAt
	}

	event := models.TicketEvent{
		EventID:      p.EventID,
		EventType:    p.EventType,
		TicketID:     ticket,
		DispatchKind: p.DispatchKind,
		DepartmentID: department,
		CategoryID:   category,
		Priority:     models.Priority(strings.ToUpper(p.Priority)),
		Status:       p.Status,
		CreatedAt:    p.CreatedAt,
		UpdatedAt:    updated,
	}
	return event, true, nil
}

// optionalEventUUID разрешает отсутствие критерия старого события,
// но не считает некорректный переданный UUID отсутствующим.
func optionalEventUUID(value string) (uuid.UUID, error) {
	if value == "" {
		return uuid.Nil, nil
	}

	return uuid.Parse(value)
}

func (w *Worker) publishDLQ(ctx context.Context, message kafka.Message, processErr error) error {
	return telemetry.WriteKafka(ctx, w.writer, dlqMessage(w.topic, message, processErr))
}

func dlqMessage(topic string, message kafka.Message, processErr error) kafka.Message {
	errorText := processErr.Error()

	if len(errorText) > 1000 {
		errorText = errorText[:1000]
	}

	headers := append([]kafka.Header{}, message.Headers...)
	headers = append(headers,
		kafka.Header{Key: "x-error", Value: []byte(errorText)},
		kafka.Header{Key: "x-original-topic", Value: []byte(message.Topic)},
		kafka.Header{Key: "x-original-partition", Value: []byte(strconv.Itoa(message.Partition))},
		kafka.Header{Key: "x-original-offset", Value: []byte(strconv.FormatInt(message.Offset, 10))},
	)
	return kafka.Message{
		Topic:   topic + ".dlq",
		Key:     message.Key,
		Value:   message.Value,
		Headers: headers,
		Time:    time.Now().UTC(),
	}
}

func retryCurrent(ctx context.Context, process func() error, onError func(int, error)) error {
	for attempt := 1; ; attempt++ {

		if err := process(); err == nil {
			return nil
		} else {
			onError(attempt, err)
		}

		delay := time.Duration(1<<min(attempt-1, 5)) * time.Second
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func header(m kafka.Message, key string) string {
	for _, h := range m.Headers {

		if strings.EqualFold(h.Key, key) {
			return string(h.Value)
		}

	}
	return ""
}
