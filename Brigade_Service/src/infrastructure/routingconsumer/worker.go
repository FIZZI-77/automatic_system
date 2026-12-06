package routingconsumer

import (
	"brigade/pkg/telemetry"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
)

const retryHeader = "x-retry-count"

type Config struct {
	Brokers []string
	Topic   string
	GroupID string
	Workers int
}

type Worker struct {
	db        *pgxpool.Pool
	readers   []*kafka.Reader
	retry     *kafka.Reader
	writer    *kafka.Writer
	topic     string
	logger    *zap.Logger
	closeOnce sync.Once
}

type routeEvent struct {
	ID        string    `json:"id"`
	TicketID  string    `json:"ticket_id"`
	BrigadeID string    `json:"brigade_id"`
	Status    string    `json:"status"`
	Revision  int32     `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

func New(db *pgxpool.Pool, cfg Config, logger *zap.Logger) (*Worker, error) {
	cfg.Brokers = clean(cfg.Brokers)

	if db == nil || len(cfg.Brokers) == 0 || strings.TrimSpace(cfg.Topic) == "" || strings.TrimSpace(cfg.GroupID) == "" {
		return nil, errors.New("routing consumer: db, brokers, topic and group id are required")
	}

	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}

	newReader := func(topic, group string) *kafka.Reader {
		return kafka.NewReader(kafka.ReaderConfig{Brokers: cfg.Brokers, Topic: topic, GroupID: group, MinBytes: 1, MaxBytes: 10e6, CommitInterval: 0})
	}
	w := &Worker{
		db: db, topic: cfg.Topic, logger: logger,
		readers: make([]*kafka.Reader, 0, cfg.Workers),
		retry:   newReader(cfg.Topic+".retry", cfg.GroupID+".retry"),
		writer:  &kafka.Writer{Addr: kafka.TCP(cfg.Brokers...), RequiredAcks: kafka.RequireAll},
	}
	for range cfg.Workers {
		w.readers = append(w.readers, newReader(cfg.Topic, cfg.GroupID))
	}
	return w, nil
}

func (w *Worker) Run(ctx context.Context) error {
	errs := make(chan error, len(w.readers)+1)
	for _, reader := range append(w.readers, w.retry) {
		go func(r *kafka.Reader) { errs <- w.consume(ctx, r) }(reader)
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	}
}

func (w *Worker) Close() error {
	var result error
	w.closeOnce.Do(func() {
		for _, reader := range append(w.readers, w.retry) {
			result = errors.Join(result, reader.Close())
		}
		result = errors.Join(result, w.writer.Close())
	})
	return result
}

func (w *Worker) consume(ctx context.Context, reader *kafka.Reader) error {
	for {
		message, err := reader.FetchMessage(ctx)

		if err != nil {

			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}

			w.logger.Warn("fetch routing event failed; retrying", zap.Error(err))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				continue
			}
		}

		if strings.HasSuffix(message.Topic, ".retry") {
			timer := time.NewTimer(time.Duration(1<<min(retries(message.Headers), 5)) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}

		if err = telemetry.TraceKafkaConsumer(ctx, message, "", w.apply); err != nil {
			w.logger.Error("routing event processing failed", zap.Error(err), zap.Int64("offset", message.Offset))

			if retryErr := w.retryOrDLQ(ctx, message, err); retryErr != nil {
				return errors.Join(err, retryErr)
			}

		}

		if err = reader.CommitMessages(ctx, message); err != nil {
			return fmt.Errorf("commit routing offset: %w", err)
		}

	}
}

func (w *Worker) apply(ctx context.Context, message kafka.Message) error {
	eventID, err := uuid.Parse(header(message.Headers, "event_id"))

	if err != nil {
		return fmt.Errorf("invalid event_id: %w", err)
	}

	eventType := header(message.Headers, "event_type")

	if eventType == "" {
		return errors.New("routing event misses event_type")
	}

	var event routeEvent

	if err = json.Unmarshal(message.Value, &event); err != nil {
		return fmt.Errorf("decode routing event: %w", err)
	}

	routeID, err := uuid.Parse(event.ID)

	if err != nil {
		return fmt.Errorf("invalid route_id: %w", err)
	}

	ticketID, err := uuid.Parse(event.TicketID)

	if err != nil {
		return fmt.Errorf("invalid ticket_id: %w", err)
	}

	brigadeID, err := uuid.Parse(event.BrigadeID)

	if err != nil {
		return fmt.Errorf("invalid brigade_id: %w", err)
	}

	tx, err := w.db.BeginTx(ctx, pgx.TxOptions{})

	if err != nil {
		return err
	}

	defer tx.Rollback(ctx)
	var inserted uuid.UUID
	err = tx.QueryRow(ctx, `INSERT INTO routing_inbox_events(event_id,event_type,topic,partition_id,message_offset,payload)
		VALUES($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT DO NOTHING RETURNING event_id`,
		eventID, eventType, message.Topic, message.Partition, message.Offset, message.Value).Scan(&inserted)

	if errors.Is(err, pgx.ErrNoRows) {
		return tx.Commit(ctx)
	}

	if err != nil {
		return err
	}

	if event.UpdatedAt.IsZero() {
		return errors.New("routing event misses updated_at")
	}

	var appliesToReservation bool
	err = tx.QueryRow(ctx, `SELECT dispatch_ticket_id IS NULL OR dispatch_ticket_id=$2
		FROM brigades WHERE id=$1 FOR UPDATE`, brigadeID, ticketID).Scan(&appliesToReservation)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !appliesToReservation) {
		return tx.Commit(ctx)
	}
	if err != nil {
		return err
	}

	tag, err := tx.Exec(ctx, `INSERT INTO brigade_route_projection(brigade_id,route_id,ticket_id,route_status,revision,source_updated_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT(brigade_id) DO UPDATE SET route_id=EXCLUDED.route_id,ticket_id=EXCLUDED.ticket_id,
			route_status=EXCLUDED.route_status,revision=EXCLUDED.revision,source_updated_at=EXCLUDED.source_updated_at,updated_at=now()
		WHERE brigade_route_projection.source_updated_at < EXCLUDED.source_updated_at
			OR (brigade_route_projection.source_updated_at = EXCLUDED.source_updated_at
				AND brigade_route_projection.revision <= EXCLUDED.revision)`, brigadeID, routeID, ticketID, event.Status, event.Revision, event.UpdatedAt)

	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx)
	}

	target := ""
	switch event.Status {
	case "ACTIVE":
		target = "ON_ROUTE"
	case "COMPLETED":
		target = "ON_SITE"
	case "CANCELLED":
		target = "AVAILABLE"
	}

	if target != "" {
		var previous string
		err = tx.QueryRow(ctx, `WITH current AS (
			SELECT id,status,dispatch_operation_id FROM brigades WHERE id=$1
		), changed AS (
			UPDATE brigades b SET status=$2,updated_at=now() FROM current c
			WHERE b.id=c.id AND c.status<>$2
			AND NOT EXISTS (
				SELECT 1 FROM ticket_inbox_events t
				WHERE t.event_type IN ('ticket.completed','ticket.canceled')
				  AND COALESCE(t.payload->>'ticket_id',t.payload->>'id')=$3::uuid::text
			)
			AND (($2='ON_ROUTE' AND c.status IN ('ACTIVE','AVAILABLE','BUSY'))
			 OR ($2='ON_SITE' AND c.status='ON_ROUTE')
			 OR ($2='AVAILABLE' AND c.dispatch_operation_id IS NULL AND c.status IN ('ON_ROUTE','BUSY')))
			RETURNING c.status
		) SELECT status FROM changed`, brigadeID, target, ticketID).Scan(&previous)

		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		if err == nil {

			if _, err = tx.Exec(ctx, `INSERT INTO brigade_status_history(brigade_id,from_status,to_status,reason)
				VALUES($1,$2,$3,$4)`, brigadeID, previous, target, "routing event "+eventType); err != nil {
				return err
			}

			_, err = tx.Exec(ctx, `INSERT INTO outbox_events(aggregate_type,aggregate_id,event_type,payload)
				SELECT 'brigade',id,'BrigadeStatusChanged',to_jsonb(brigades) FROM brigades WHERE id=$1`, brigadeID)

			if err != nil {
				return err
			}

		}

	}

	return tx.Commit(ctx)
}

func (w *Worker) retryOrDLQ(ctx context.Context, message kafka.Message, processErr error) error {
	attempt := retries(message.Headers) + 1
	topic := w.topic + ".retry"

	if attempt > 5 {
		topic = w.topic + ".dlq"
	}

	return telemetry.WriteKafka(ctx, w.writer, kafka.Message{
		Topic:   topic,
		Key:     message.Key,
		Value:   message.Value,
		Headers: withHeaders(message.Headers, attempt, processErr),
		Time:    time.Now().UTC(),
	})
}

func header(headers []kafka.Header, key string) string {
	for _, value := range headers {

		if strings.EqualFold(value.Key, key) {
			return string(value.Value)
		}

	}
	return ""
}

func retries(headers []kafka.Header) int {
	value, _ := strconv.Atoi(header(headers, retryHeader))
	return max(value, 0)
}

func withHeaders(headers []kafka.Header, attempt int, processErr error) []kafka.Header {
	result := make([]kafka.Header, 0, len(headers)+2)
	for _, value := range headers {

		if !strings.EqualFold(value.Key, retryHeader) && !strings.EqualFold(value.Key, "x-error") {
			result = append(result, value)
		}

	}
	message := processErr.Error()

	if len(message) > 1000 {
		message = message[:1000]
	}

	return append(result, kafka.Header{Key: retryHeader, Value: []byte(strconv.Itoa(attempt))}, kafka.Header{Key: "x-error", Value: []byte(message)})
}

func clean(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {

		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}

	}
	return result
}
