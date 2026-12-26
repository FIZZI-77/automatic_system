package integration

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.uber.org/zap"

	"ticket/models"
	"ticket/src/core/repository"
	"ticket/src/core/service"
)

type testApp struct {
	db      *pgxpool.Pool
	repo    *repository.Repository
	service *service.Service
	cleanup func()
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()

	ctx := context.Background()

	// Явно выбранный Citus-образ прогоняет те же сценарии на распределённых таблицах.
	citusImage := strings.TrimSpace(os.Getenv("TICKET_TEST_CITUS_IMAGE"))
	image := "postgres:16-alpine"

	if citusImage != "" {
		image = citusImage
	}

	options := []testcontainers.ContainerCustomizer{
		postgres.WithDatabase("ticket_test"),
		postgres.WithUsername("test"),
		postgres.WithPassword("test"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60 * time.Second),
		),
	}

	if citusImage != "" {
		options = append(options,
			testcontainers.WithEntrypoint("/usr/local/bin/docker-entrypoint.sh"),
			testcontainers.WithCmd("postgres", "-c", "shared_preload_libraries=citus"),
		)
	}

	container, err := postgres.Run(ctx, image, options...)

	if err != nil {

		if isDockerProviderUnavailable(err) {
			t.Skipf("skipping ticket integration tests: %v", err)
		}

		t.Fatalf("failed to start postgres container: %v", err)
	}

	cleanup := func() {
		_ = container.Terminate(ctx)
	}

	connStr, err := container.ConnectionString(ctx, "sslmode=disable")

	if err != nil {
		cleanup()
		t.Fatalf("failed to get connection string: %v", err)
	}

	db, err := sql.Open("pgx", connStr)

	if err != nil {
		cleanup()
		t.Fatalf("failed to open db: %v", err)
	}

	cleanup = func() {
		_ = db.Close()
		_ = container.Terminate(ctx)
	}

	waitForDB(t, ctx, db)
	runGooseMigrations(t, db)

	if citusImage != "" {
		if err := configureTicketTestCitus(ctx, db); err != nil {
			cleanup()
			t.Fatalf("distribute ticket tables on disposable Citus: %v", err)
		}
	}

	pool, err := pgxpool.New(ctx, connStr)

	if err != nil {
		cleanup()
		t.Fatalf("failed to create pgx pool: %v", err)
	}

	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		cleanup()
		t.Fatalf("failed to ping pgx pool: %v", err)
	}

	repo := repository.NewRepository(repository.DBPools{Write: pool, Read: pool})

	cleanup = func() {
		pool.Close()
		_ = db.Close()
		_ = container.Terminate(ctx)
	}

	return &testApp{
		db:      pool,
		repo:    repo,
		service: service.NewService(repo, zap.NewNop()),
		cleanup: cleanup,
	}
}

// configureTicketTestCitus воспроизводит схему распределения Ticket на одном узле.
func configureTicketTestCitus(ctx context.Context, db *sql.DB) error {
	statements := []string{
		"CREATE EXTENSION IF NOT EXISTS citus",
		"SELECT citus_set_coordinator_host('localhost', 5432)",
		"SELECT citus_set_node_property('localhost', 5432, 'shouldhaveshards', true)",
		"ALTER TABLE tickets DROP CONSTRAINT tickets_category_id_fkey",
		"ALTER TABLE ticket_status_history DROP CONSTRAINT ticket_status_history_ticket_fkey",
		"ALTER TABLE ticket_reports DROP CONSTRAINT ticket_reports_ticket_fkey",
		"ALTER TABLE ticket_report_files DROP CONSTRAINT ticket_report_files_report_fkey",
		"SELECT create_reference_table('ticket_categories')",
		"SELECT create_distributed_table('tickets', 'department_id')",
		"SELECT create_distributed_table('ticket_status_history', 'department_id', colocate_with => 'tickets')",
		"SELECT create_distributed_table('ticket_reports', 'department_id', colocate_with => 'tickets')",
		"SELECT create_distributed_table('ticket_report_files', 'department_id', colocate_with => 'tickets')",
		"ALTER TABLE tickets ADD CONSTRAINT tickets_category_id_fkey FOREIGN KEY (category_id) REFERENCES ticket_categories(id)",
		"ALTER TABLE ticket_status_history ADD CONSTRAINT ticket_status_history_ticket_fkey FOREIGN KEY (department_id, ticket_id) REFERENCES tickets(department_id, id) ON DELETE CASCADE",
		"ALTER TABLE ticket_reports ADD CONSTRAINT ticket_reports_ticket_fkey FOREIGN KEY (department_id, ticket_id) REFERENCES tickets(department_id, id) ON DELETE CASCADE",
		"ALTER TABLE ticket_report_files ADD CONSTRAINT ticket_report_files_report_fkey FOREIGN KEY (department_id, report_id) REFERENCES ticket_reports(department_id, id) ON DELETE CASCADE",
	}

	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}

	return nil
}

func runGooseMigrations(t *testing.T, db *sql.DB) {
	t.Helper()

	migrationsDir := filepath.Clean("../../scheme")

	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("failed to set goose dialect: %v", err)
	}

	if err := goose.Up(db, migrationsDir); err != nil {
		t.Fatalf("failed to apply goose migrations from %s: %v", migrationsDir, err)
	}

}

func waitForDB(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()

	var err error
	for i := 0; i < 30; i++ {
		err = db.PingContext(ctx)

		if err == nil {
			return
		}

		time.Sleep(time.Second)
	}

	t.Fatalf("failed to ping db: %v", err)
}

func isDockerProviderUnavailable(err error) bool {
	message := err.Error()
	return strings.Contains(message, "Docker is not supported") ||
		strings.Contains(message, "Cannot connect to the Docker daemon") ||
		strings.Contains(message, "failed to create Docker provider") ||
		strings.Contains(message, "docker daemon")
}

func uniqueCode(prefix string) string {
	return fmt.Sprintf("%s-%s", prefix, uuid.NewString()[:8])
}

func stringPtr(value string) *string {
	return &value
}

func boolPtr(value bool) *bool {
	return &value
}

func adminRoles() []string {
	return []string{"admin"}
}

func dispatcherRoles() []string {
	return []string{"dispatcher"}
}

func createIntegrationCategory(t *testing.T, app *testApp) *models.TicketCategory {
	t.Helper()

	res, err := app.service.CreateCategory(context.Background(), &models.CreateCategoryInput{
		Code:        uniqueCode("integration-category"),
		Name:        "Integration category",
		Description: stringPtr("Created by integration test"),
		ActorRoles:  adminRoles(),
	})

	if err != nil {
		t.Fatalf("create category failed: %v", err)
	}

	return res.Category
}

func createIntegrationTicket(t *testing.T, app *testApp, categoryID uuid.UUID, userID uuid.UUID) *models.Ticket {
	t.Helper()

	departmentID := uuid.New()

	res, err := app.service.CreateTicket(context.Background(), &models.CreateTicketInput{
		DepartmentID: departmentID,
		CategoryID:   categoryID,
		UserID:       userID,
		Title:        "Street light outage",
		Description:  "Street light is not working near the main entrance",
		Priority:     models.TicketPriorityHigh,
		Address:      "Integration street 1",
		Latitude:     55.751244,
		Longitude:    37.618423,
		ActorUserID:  &userID,
	})

	if err != nil {
		t.Fatalf("create ticket failed: %v", err)
	}

	return res.Ticket
}
