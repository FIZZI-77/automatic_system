package telemetry

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

const (
	ticketStatusSnapshotInterval = time.Minute
	ticketStatusSnapshotTimeout  = 2 * time.Second

	ticketStatusSQL = `
		SELECT status, count(*)
		FROM public.tickets
		GROUP BY status
	`
)

var (
	ticketStatusCountDesc = prometheus.NewDesc(
		"ticket_current_status_count",
		"Number of stored tickets in each state in the last successful snapshot.",
		[]string{"status"}, nil,
	)
	ticketStatusTimestampDesc = prometheus.NewDesc(
		"ticket_current_status_snapshot_timestamp_seconds",
		"Unix time when the last successful ticket state snapshot began.",
		nil, nil,
	)
)

type ticketStatusSnapshot struct {
	sampledAt time.Time
	counts    map[string]int64
}

type ticketStatusCollector struct {
	latest atomic.Pointer[ticketStatusSnapshot]
}

// StartTicketStatusSnapshot запускает фоновый срез из основной БД Ticket.
// Endpoint метрик читает только готовый срез, а не обращается к PostgreSQL.
// Возвращённая функция останавливает сбор до закрытия пула.
func (p *Providers) StartTicketStatusSnapshot(db *pgxpool.Pool, logger *zap.Logger) (func(), error) {
	collector := &ticketStatusCollector{}

	if err := p.metricsRegistry.Register(collector); err != nil {
		return nil, fmt.Errorf("register ticket status snapshot collector: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		// Разносим первый замер реплик, чтобы они не запускали полный обход одновременно.
		first := time.NewTimer(2*time.Second + rand.N(8*time.Second))
		defer first.Stop()

		select {
		case <-ctx.Done():
			return
		case <-first.C:
		}

		collector.run(ctx, func(ctx context.Context) (map[string]int64, error) {
			return queryTicketStatusCounts(ctx, db)
		}, logger)
	}()

	return func() {
		cancel()
		<-done
		p.metricsRegistry.Unregister(collector)
	}, nil
}

// Describe сообщает Prometheus две метрики: количества заявок и время среза.
func (c *ticketStatusCollector) Describe(out chan<- *prometheus.Desc) {
	out <- ticketStatusCountDesc
	out <- ticketStatusTimestampDesc
}

// Collect публикует количества и время из одного неизменяемого среза.
// До первого успеха срез отсутствует; пустая БД и ошибка запроса различаются.
func (c *ticketStatusCollector) Collect(out chan<- prometheus.Metric) {
	snapshot := c.latest.Load()

	if snapshot == nil {
		return
	}

	out <- prometheus.MustNewConstMetric(ticketStatusTimestampDesc, prometheus.GaugeValue, float64(snapshot.sampledAt.UnixMilli())/1000)

	for status, count := range snapshot.counts {
		out <- prometheus.MustNewConstMetric(ticketStatusCountDesc, prometheus.GaugeValue, float64(count), status)
	}
}

// run выполняет не более одного запроса за интервал в каждом процессе;
// ошибки не заменяют последний успешный срез нулевыми значениями.
func (c *ticketStatusCollector) run(ctx context.Context, query func(context.Context) (map[string]int64, error), logger *zap.Logger) {
	ticker := time.NewTicker(ticketStatusSnapshotInterval)
	defer ticker.Stop()

	for ctx.Err() == nil {
		sampledAt := time.Now()

		queryCtx, cancel := context.WithTimeout(ctx, ticketStatusSnapshotTimeout)
		counts, err := query(queryCtx)

		if err == nil {
			err = queryCtx.Err()
		}

		cancel()

		switch {
		case err == nil:
			c.latest.Store(&ticketStatusSnapshot{sampledAt: sampledAt, counts: counts})
		case ctx.Err() == nil:
			logger.Warn("failed to sample ticket statuses", zap.Error(err))
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// queryTicketStatusCounts считает каждую текущую строку tickets один раз.
// Лимит сервера освобождает ресурсы, даже если отмена от клиента запоздает.
func queryTicketStatusCounts(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
	tx, err := db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})

	if err != nil {
		return nil, fmt.Errorf("begin ticket status snapshot: %w", err)
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()

	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '1s'"); err != nil {
		return nil, fmt.Errorf("set ticket status snapshot timeout: %w", err)
	}

	rows, err := tx.Query(ctx, ticketStatusSQL)

	if err != nil {
		return nil, fmt.Errorf("query ticket status counts: %w", err)
	}

	defer rows.Close()

	// Ограничение chk_ticket_status в БД задаёт этот конечный набор меток.
	counts := map[string]int64{
		"NEW": 0, "ASSIGNED": 0, "IN_PROGRESS": 0, "DONE": 0, "CANCELED": 0, "ARCHIVED": 0,
	}

	for rows.Next() {
		var status string
		var count int64

		if err := rows.Scan(&status, &count); err != nil {
			return nil, fmt.Errorf("scan ticket status count: %w", err)
		}

		if _, known := counts[status]; !known {
			return nil, fmt.Errorf("ticket status outside the expected states")
		}

		counts[status] = count
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read ticket status counts: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("finish ticket status snapshot: %w", err)
	}

	return counts, nil
}
