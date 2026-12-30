package completionconsumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"report/models"
	"report/pkg/telemetry"

	"github.com/google/uuid"
	"github.com/segmentio/kafka-go"
	"go.opentelemetry.io/otel/attribute"
	"go.uber.org/zap"
)

const (
	requestedEvent  = "ticket.completion_report.requested.v1"
	compensateEvent = "ticket.completion_report.compensation_requested.v1"
)

type Processor interface {
	Process(context.Context, models.CompletionReport) (models.CompletionReportResult, error)
	Compensate(context.Context, models.CompletionCompensation) error
}

type requestReader interface {
	FetchMessage(context.Context) (kafka.Message, error)
	CommitMessages(context.Context, ...kafka.Message) error
	Close() error
}

type resultWriter interface {
	writeMessage(context.Context, kafka.Message) error
	Close() error
}

type tracedWriter struct{ *kafka.Writer }

func (w tracedWriter) writeMessage(ctx context.Context, message kafka.Message) error {
	return telemetry.WriteKafka(ctx, w.Writer, message)
}

type Worker struct {
	reader        requestReader
	writer        resultWriter
	processor     Processor
	requestTopic  string
	resultTopic   string
	consumerGroup string
	logger        *zap.Logger
}

func New(
	brokers []string,
	requestTopic string,
	resultTopic string,
	groupID string,
	processor Processor,
	logger *zap.Logger,
) (*Worker, error) {

	if len(brokers) == 0 || strings.TrimSpace(requestTopic) == "" || strings.TrimSpace(resultTopic) == "" || strings.TrimSpace(groupID) == "" || processor == nil {
		return nil, errors.New("completion consumer: brokers, topics, group id and processor are required")
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers:        brokers,
		Topic:          requestTopic,
		GroupID:        groupID,
		CommitInterval: 0,
		MinBytes:       1,
		MaxBytes:       10e6,
	})
	writer := &kafka.Writer{
		Addr:         kafka.TCP(brokers...),
		RequiredAcks: kafka.RequireAll,
	}

	return &Worker{
		reader:        reader,
		writer:        tracedWriter{writer},
		processor:     processor,
		requestTopic:  requestTopic,
		resultTopic:   resultTopic,
		consumerGroup: groupID,
		logger:        logger,
	}, nil
}

func (w *Worker) Close() error {
	return errors.Join(w.reader.Close(), w.writer.Close())
}

// Run читает следующее сообщение только после обработки и подтверждения предыдущего.
func (w *Worker) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		message, err := w.reader.FetchMessage(ctx)

		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			w.logger.Warn("fetch completion request failed; retrying", zap.Error(err))

			if !waitForRetry(ctx, time.Second) {
				return nil
			}

			continue
		}

		if err = telemetry.TraceKafkaConsumer(ctx, message, w.consumerGroup, w.handle); err != nil {
			if ctx.Err() != nil {
				return nil
			}

			return err
		}

		if err = w.commitProcessed(ctx, message); err != nil {
			if ctx.Err() != nil {
				return nil
			}

			return fmt.Errorf("commit completion request %s/%d/%d: %w", message.Topic, message.Partition, message.Offset, err)
		}
	}

	return nil
}

// commitProcessed повторяет только подтверждение того же offset, не генерацию PDF.
// Пока координатор меняется, следующий offset не читается. Ошибки полномочий
// и потеря поколения передаются владельцу воркера, а не маскируются ретраями.
func (w *Worker) commitProcessed(ctx context.Context, message kafka.Message) error {
	const (
		attemptTimeout = 10 * time.Second
		maxDelay       = 5 * time.Second
	)

	delay := 250 * time.Millisecond

	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := w.reader.CommitMessages(attempt, message)
		cancel()

		if err == nil {
			return nil
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !retryableBrokerError(err) {
			return err
		}

		w.logger.Warn(
			"retry completion offset commit",
			zap.String("topic", message.Topic),
			zap.Int("partition", message.Partition),
			zap.Int64("offset", message.Offset),
			zap.Duration("retry_in", delay),
			zap.Error(err),
		)

		if !waitForRetry(ctx, delay) {
			break
		}

		delay = min(2*delay, maxDelay)
	}

	return ctx.Err()
}

func retryableBrokerError(err error) bool {
	var writes kafka.WriteErrors

	if errors.As(err, &writes) {
		hasError := false

		for _, cause := range writes {
			if cause == nil {
				continue
			}

			if !retryableBrokerError(cause) {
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

func (w *Worker) handle(ctx context.Context, message kafka.Message) (err error) {
	eventType := header(message.Headers, "event_type")
	ctx, span := telemetry.Tracer("report/completion-saga").Start(ctx, "CompletionSaga.ProcessRequest")
	defer func() { telemetry.End(span, err) }()
	span.SetAttributes(
		attribute.String("saga.name", "completion_report"),
		attribute.String("messaging.event.type", eventType),
	)

	if eventType == compensateEvent {
		return w.handleCompensation(ctx, message)
	}

	if eventType != requestedEvent {
		return nil
	}

	var input models.CompletionReport

	if err := json.Unmarshal(message.Value, &input); err != nil {
		return w.publishDLQ(ctx, message, fmt.Errorf("decode completion request: %w", err))
	}

	result, processErr := w.processor.Process(ctx, input)

	if ctx.Err() != nil {
		return ctx.Err()
	}

	eventType, payload := resultEvent(input, result, processErr)

	if processErr != nil {
		w.logger.Error(
			"completion report generation failed",
			zap.String("work_report_id", input.WorkReportID),
			zap.Error(processErr),
		)
	}

	return w.publish(ctx, w.resultTopic, eventType, input.WorkReportID, payload, nil)
}

// resultEvent адресует оба исхода автору запроса на акт, а не автору обращения.
// ID заявки служит для навигации и не определяет круг получателей.
func resultEvent(input models.CompletionReport, result models.CompletionReportResult, cause error) (string, map[string]any) {
	payload := map[string]any{
		"work_report_id": input.WorkReportID,
		"ticket_id":      input.Ticket.ID,
		"requested_by":   input.RequestedBy,
		"actor_roles":    input.ActorRoles,
	}

	if cause != nil {
		payload["error"] = truncate(cause.Error(), 2000)

		if errors.Is(cause, models.ErrCompletionBudget) {
			payload["failure_code"] = "COMPLETION_BUDGET_EXCEEDED"
		}

		return "ticket.completion_report.failed.v1", payload
	}

	payload["file_id"] = result.FileID
	payload["name"] = result.Name
	return "ticket.completion_report.generated.v1", payload
}

func (w *Worker) handleCompensation(ctx context.Context, message kafka.Message) (err error) {
	ctx, span := telemetry.Tracer("report/completion-saga").Start(ctx, "CompletionSaga.Compensate")
	defer func() { telemetry.End(span, err) }()
	span.SetAttributes(attribute.String("saga.name", "completion_report"))

	var input models.CompletionCompensation

	if err := json.Unmarshal(message.Value, &input); err != nil {
		return w.publishDLQ(ctx, message, fmt.Errorf("decode completion compensation: %w", err))
	}

	eventType := "ticket.completion_report.compensated.v1"
	payload := map[string]any{
		"work_report_id": input.WorkReportID,
		"file_id":        input.FileID,
		"requested_by":   input.RequestedBy,
		"actor_roles":    input.ActorRoles,
	}

	if err := w.processor.Compensate(ctx, input); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		eventType = "ticket.completion_report.compensation_failed.v1"
		payload["error"] = truncate(err.Error(), 2000)
		w.logger.Error(
			"completion report compensation failed",
			zap.String("work_report_id", input.WorkReportID),
			zap.String("file_id", input.FileID),
			zap.Error(err),
		)
	}

	return w.publish(ctx, w.resultTopic, eventType, input.WorkReportID, payload, nil)
}

func (w *Worker) publishDLQ(ctx context.Context, message kafka.Message, processErr error) (err error) {
	ctx, span := telemetry.Tracer("report/dlq").Start(ctx, "DLQ.Publish")
	defer func() { telemetry.End(span, err) }()
	span.SetAttributes(attribute.String("messaging.destination.name", w.requestTopic+".dlq"))

	headers := append([]kafka.Header(nil), message.Headers...)
	headers = append(headers, kafka.Header{
		Key:   "x-error",
		Value: []byte(truncate(processErr.Error(), 1000)),
	})

	deadLetter := kafka.Message{
		Topic:   w.requestTopic + ".dlq",
		Key:     message.Key,
		Value:   message.Value,
		Headers: headers,
		Time:    time.Now().UTC(),
	}

	for ctx.Err() == nil {
		err := w.writer.writeMessage(ctx, deadLetter)

		if err == nil || !retryableBrokerError(err) {
			return err
		}

		w.logger.Warn(
			"retry completion dead letter publication",
			zap.Int("partition", message.Partition),
			zap.Int64("offset", message.Offset),
			zap.Error(err),
		)

		if !waitForRetry(ctx, time.Second) {
			break
		}
	}

	return ctx.Err()
}

func (w *Worker) publish(ctx context.Context, topic, eventType, key string, payload any, headers []kafka.Header) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	value, err := json.Marshal(payload)

	if err != nil {
		return err
	}

	headers = append(headers,
		kafka.Header{Key: "event_id", Value: []byte(uuid.NewString())},
		kafka.Header{Key: "event_type", Value: []byte(eventType)},
	)
	message := kafka.Message{
		Topic:   topic,
		Key:     []byte(key),
		Value:   value,
		Headers: headers,
		Time:    time.Now().UTC(),
	}

	return publishResult(ctx, message, w.logger, w.writer.writeMessage)
}

// publishResult повторяет тот же event_id до подтверждения или отмены контекста.
// Потеря подтверждения брокера не даёт оснований удалить уже сформированный документ.
func publishResult(ctx context.Context, message kafka.Message, logger *zap.Logger, send func(context.Context, kafka.Message) error) error {
	for {
		err := send(ctx, message)
		if err == nil {
			return nil
		}

		logger.Warn("retry completion result publication", zap.ByteString("work_report_id", message.Key), zap.Error(err))

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func header(headers []kafka.Header, key string) string {
	for _, value := range headers {

		if strings.EqualFold(value.Key, key) {
			return string(value.Value)
		}

	}
	return ""
}

func truncate(value string, maxLen int) string {

	if len(value) <= maxLen {
		return value
	}

	return value[:maxLen]
}
