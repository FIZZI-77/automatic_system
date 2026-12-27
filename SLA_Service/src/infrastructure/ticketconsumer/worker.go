package ticketconsumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"

	"sla/models"
	"sla/pkg/telemetry"
	"sla/src/core/service"
)

type ticketReader interface {
	FetchMessage(context.Context) (kafka.Message, error)
	CommitMessages(context.Context, ...kafka.Message) error
	Close() error
}

type ticketProcessor interface {
	Consume(context.Context, models.TicketEvent) error
}

type deadLetterWriter interface {
	write(context.Context, kafka.Message) error
	Close() error
}

type tracedWriter struct{ *kafka.Writer }

func (w tracedWriter) write(ctx context.Context, message kafka.Message) error {
	return telemetry.WriteKafka(ctx, w.Writer, message)
}

type Worker struct {
	reader ticketReader
	s      ticketProcessor
	log    *zap.Logger
	group  string
	topic  string
	writer deadLetterWriter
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
		writer: tracedWriter{&kafka.Writer{
			Addr:         kafka.TCP(brokers...),
			RequiredAcks: kafka.RequireAll,
		}},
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

// Run не читает следующее сообщение, пока обработка и commit текущего не завершены.
// На повторном commit не выполняются ни переход SLA, ни запись в DLQ.
func (w *Worker) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		message, err := w.reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			if !temporaryBrokerError(err) || errors.Is(err, io.EOF) {
				return fmt.Errorf("fetch ticket event: %w", err)
			}

			w.log.Warn("fetch ticket event failed; retrying", zap.Error(err))

			if !waitForRetry(ctx, time.Second) {
				return nil
			}

			continue
		}

		err = w.deliver(ctx, message)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			return fmt.Errorf("ticket event %s/%d/%d: %w", message.Topic, message.Partition, message.Offset, err)
		}
	}

	return nil
}

// deliver сохраняет одну трассу от чтения до подтверждения. Некорректный payload
// отмечается как ошибка в трассе даже при успешной записи в DLQ и успешном commit.
func (w *Worker) deliver(ctx context.Context, message kafka.Message) (err error) {
	ctx, span := telemetry.StartKafkaConsumer(ctx, message, w.group)
	event, relevant, parseErr := decodeTicketEvent(message)
	defer func() { telemetry.End(span, errors.Join(parseErr, err)) }()

	switch {
	case parseErr != nil:
		w.log.Error("invalid ticket event", zap.Error(parseErr))
		deadLetter := dlqMessage(w.topic, message, parseErr)

		err = w.retryDelivery(ctx, message, "publish DLQ", func(attempt context.Context) error {
			return w.writer.write(attempt, deadLetter)
		})
	case relevant:
		err = retryCurrent(ctx, func() error {
			return w.s.Consume(ctx, event)
		}, func(attempt int, cause error) {
			w.log.Error("ticket event processing failed; retrying current offset",
				zap.Int("attempt", attempt), zap.Int64("offset", message.Offset), zap.Error(cause))
		})
	}

	if err != nil {
		return err
	}

	return w.retryDelivery(ctx, message, "commit", func(attempt context.Context) error {
		return w.reader.CommitMessages(attempt, message)
	})
}

// retryDelivery повторяет только незавершённый шаг с теми же координатами.
// При потере поколения или прав нельзя подтверждать смещение от старого владельца:
// возвращаем ошибку супервизору, чтобы новая сессия начала с подтверждённого offset.
func (w *Worker) retryDelivery(ctx context.Context, message kafka.Message, operation string, run func(context.Context) error) error {
	const attemptTimeout = 10 * time.Second
	delay := 250 * time.Millisecond

	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := run(attempt)
		cancel()

		if err == nil {
			return nil
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !temporaryBrokerError(err) {
			return fmt.Errorf("%s: %w", operation, err)
		}

		w.log.Warn("retry ticket event delivery",
			zap.String("operation", operation), zap.String("topic", message.Topic),
			zap.Int("partition", message.Partition), zap.Int64("offset", message.Offset),
			zap.Duration("retry_in", delay), zap.Error(err))

		if !waitForRetry(ctx, delay) {
			break
		}

		delay = min(2*delay, 5*time.Second)
	}

	return ctx.Err()
}

func temporaryBrokerError(err error) bool {
	var writes kafka.WriteErrors
	if errors.As(err, &writes) {
		hasError := false

		for _, cause := range writes {
			if cause == nil {
				continue
			}

			if !temporaryBrokerError(cause) {
				return false
			}

			hasError = true
		}

		return hasError
	}

	var brokerErr kafka.Error
	if errors.As(err, &brokerErr) {
		return brokerErr.Temporary()
	}

	var netErr net.Error

	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) ||
		errors.As(err, &netErr) && netErr.Timeout()
}

func waitForRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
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
	for attempt := 1; ctx.Err() == nil; attempt++ {

		if err := process(); err == nil {
			return nil
		} else {
			onError(attempt, err)
		}

		delay := time.Duration(1<<min(attempt-1, 5)) * time.Second
		if !waitForRetry(ctx, delay) {
			break
		}
	}

	return ctx.Err()
}

func header(m kafka.Message, key string) string {
	for _, h := range m.Headers {

		if strings.EqualFold(h.Key, key) {
			return string(h.Value)
		}

	}
	return ""
}
