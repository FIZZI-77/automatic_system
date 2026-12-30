package service

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"dispatch/models"
	"dispatch/src/core/repository"

	brigadev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/brigade/v1"
	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCleanupHoldsUnownedOperationsWithoutRemoteCalls(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	svc := &Service{repo: repo} // nil clients make any accidental remote mutation fail the test.
	ctx := t.Context()

	cases := []struct {
		state  string
		reason string
	}{
		{"EXPIRED", "LEGACY_RESERVATION_OWNER_UNKNOWN"},
		{"CONFIRMING", "CONFIRMING_WITHOUT_BRIGADE"},
	}

	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			op := reservedOperation(t, repo, uuid.New(), uuid.New(), uuid.New())
			const fixture = `
				UPDATE dispatch_operations
				SET status = $2::varchar, reservation_owned = false, expires_at = now() - interval '1 day',
				    release_pending = ($2::varchar = 'EXPIRED'),
				    brigade_id = CASE WHEN $2::varchar = 'EXPIRED' THEN brigade_id END,
				    route_id = CASE WHEN $2::varchar = 'EXPIRED' THEN id END
				WHERE id = $1
			`

			if _, err := pool.Exec(ctx, fixture, op.ID, tc.state); err != nil {
				t.Fatal(err)
			}

			firstErr := svc.Cleanup(ctx)
			var held cleanupReviewError
			if !errors.As(firstErr, &held) || held.reason != tc.reason {
				t.Fatalf("Cleanup(%s) = %v, want review %s", tc.state, firstErr, tc.reason)
			}

			if err := svc.Cleanup(ctx); err != nil {
				t.Fatalf("Cleanup(already held %s) = %v, want no work", tc.state, err)
			}

			var reason, state string
			var pending bool
			var attempts int
			err := pool.QueryRow(ctx, `SELECT status, release_pending, cleanup_review_reason,
				cleanup_attempts FROM dispatch_operations WHERE id = $1`, op.ID).Scan(&state, &pending, &reason, &attempts)
			if err != nil || state != tc.state || pending != (tc.state == "EXPIRED") || reason != tc.reason || attempts != 1 {
				t.Fatalf("held row = (%s, %t, %s, %d), err=%v; want original state and one recorded review", state, pending, reason, attempts, err)
			}

			_, err = repo.Create(ctx, models.CreateOperationInput{
				TicketID: op.TicketID, DepartmentID: uuid.New(), CategoryID: uuid.New(),
				Mode: models.ModeManual, RequestedBy: uuid.New(), TTL: time.Minute,
			})
			if !errors.Is(err, models.ErrConflict) {
				t.Fatalf("Create(held ticket) = %v, want existing reservation guard", err)
			}
		})
	}
}

func TestCleanupLeaseAndRetryBudget(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	actor := uuid.New()
	op := reservedOperation(t, repo, actor, uuid.New(), uuid.New())

	if _, err := repo.Cancel(ctx, op.ID, actor, "fixture", op.Version); err != nil {
		t.Fatal(err)
	}

	claim := func() uuid.UUID {
		t.Helper()
		ops, err := repo.Expire(ctx, 1)
		if err != nil || len(ops) != 1 || ops[0].CleanupClaim == nil {
			t.Fatalf("Expire(due operation) = %+v, %v; want one fenced claim", ops, err)
		}

		return *ops[0].CleanupClaim
	}

	makeDue := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE dispatch_operations SET cleanup_next_at = now() - interval '1 second' WHERE id = $1`, op.ID); err != nil {
			t.Fatal(err)
		}
	}

	old := claim()
	makeDue()
	active := claim()

	if old == active {
		t.Fatal("reclaimed operation received the old fence")
	}

	if _, err := repo.ClaimedCleanup(ctx, op.ID, old); !errors.Is(err, models.ErrNotFound) {
		t.Fatalf("ClaimedCleanup(stale claim) = %v, want not found", err)
	}

	if err := repo.FinishCleanup(ctx, op.ID, old, "stale", "STALE"); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.ClaimedCleanup(ctx, op.ID, active); err != nil {
		t.Fatalf("ClaimedCleanup(replacement claim) = %v, want still held", err)
	}

	for attempt := 1; attempt <= 10; attempt++ {
		if err := repo.FinishCleanup(ctx, op.ID, active, "Unavailable", ""); err != nil {
			t.Fatal(err)
		}

		ops, err := repo.Expire(ctx, 1)
		if err != nil || len(ops) != 0 {
			t.Fatalf("Expire(after failed attempt %d) = %+v, %v; want no immediate retry", attempt, ops, err)
		}

		if attempt < 10 {
			makeDue()
			active = claim()
		}
	}

	var reason string
	var due, pending bool
	err := pool.QueryRow(ctx, `SELECT cleanup_review_reason, cleanup_next_at IS NOT NULL, release_pending
		FROM dispatch_operations WHERE id = $1`, op.ID).Scan(&reason, &due, &pending)
	if err != nil || reason != "RETRY_BUDGET_EXHAUSTED" || due || !pending {
		t.Fatalf("exhausted cleanup = (%q, %t, %t), %v; want held with release_pending", reason, due, pending, err)
	}

	migration, err := os.ReadFile("../../../scheme/20261230000100_add_cleanup_schedule.sql")
	if err != nil {
		t.Fatal(err)
	}

	down := strings.Split(string(migration), "-- +goose Down")[1]
	if _, err := pool.Exec(ctx, down); err == nil {
		t.Fatal("rollback discarded active reconciliation evidence")
	}
}

func TestCleanupDisposition(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		code   codes.Code
		review string
	}{
		{codes.PermissionDenied, "COMPENSATION_ACCESS_DENIED"},
		{codes.Unauthenticated, "COMPENSATION_ACCESS_DENIED"},
		{codes.NotFound, ""},
		{codes.FailedPrecondition, ""},
		{codes.DeadlineExceeded, ""},
	} {
		failure, review := cleanupDisposition(status.Error(tc.code, "dependency error"))
		if failure != tc.code.String() || review != tc.review {
			t.Errorf("cleanupDisposition(%s) = (%s, %s), want (%s, %s)", tc.code, failure, review, tc.code, tc.review)
		}
	}
}

func TestCleanupRecordsRecoveryNotAssignmentFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		releaseErr error
	}{
		{"fully compensated", nil},
		{"release unavailable", status.Error(codes.Unavailable, "test outage")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := recoveryPool(t)
			repo := repository.New(pool, pool)
			ctx := t.Context()
			actor, brigade := uuid.New(), uuid.New()
			op, err := repo.Create(ctx, models.CreateOperationInput{
				TicketID: uuid.New(), DepartmentID: uuid.New(), CategoryID: uuid.New(),
				RequestedBy: actor, Mode: models.ModeAutomatic, TTL: time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}

			op, err = repo.SetReserved(ctx, op.ID, brigade, op.Version)
			if err != nil {
				t.Fatal(err)
			}

			op, err = repo.BeginConfirmWithoutRoute(ctx, op.ID, op.Version)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := pool.Exec(ctx, "UPDATE dispatch_operations SET expires_at=now() WHERE id=$1", op.ID); err != nil {
				t.Fatal(err)
			}

			tickets := &fallbackTickets{ticket: &ticketv1.Ticket{Id: op.TicketID.String()}, assignErr: status.Error(codes.PermissionDenied, "cannot assign")}
			brigades := &releaseClient{setStatus: func(context.Context, *brigadev1.SetBrigadeStatusRequest) error { return tc.releaseErr }}
			svc := &Service{repo: repo, deps: Dependencies{Tickets: tickets, Brigades: brigades}, log: zap.NewNop()}
			err = svc.Cleanup(ctx)

			if status.Code(err) != status.Code(tc.releaseErr) {
				t.Fatalf("Cleanup(%s) = %v, want recovery code %s", tc.name, err, status.Code(tc.releaseErr))
			}

			var state, last, review string
			var pending, scheduled bool
			err = pool.QueryRow(ctx, `SELECT status, release_pending, COALESCE(cleanup_last_error, ''),
				COALESCE(cleanup_review_reason, ''), cleanup_next_at IS NOT NULL FROM dispatch_operations WHERE id=$1`, op.ID).
				Scan(&state, &pending, &last, &review, &scheduled)
			wantPending := tc.releaseErr != nil
			wantLast := ""
			if wantPending {
				wantLast = codes.Unavailable.String()
			}

			if err != nil || state != "FAILED" || review != "" || pending != wantPending || scheduled != wantPending || last != wantLast {
				t.Fatalf("recovery after denied assignment = (%s,%v,%s,%s,%v), %v", state, pending, last, review, scheduled, err)
			}
		})
	}
}

func TestCleanupDiscardsSettledClaims(t *testing.T) {
	for _, tc := range []string{"queued worker", "crashed worker"} {
		t.Run(tc, func(t *testing.T) {
			pool := recoveryPool(t)
			repo := repository.New(pool, pool)
			ctx := t.Context()
			op := reservedOperation(t, repo, uuid.New(), uuid.New(), uuid.New())

			if _, err := repo.Cancel(ctx, op.ID, op.RequestedBy, "fixture", op.Version); err != nil {
				t.Fatal(err)
			}
			ops, err := repo.Expire(ctx, 1)
			if err != nil || len(ops) != 1 {
				t.Fatalf("claim = %+v,%v", ops, err)
			}
			if err = repo.CompleteRelease(ctx, op.ID); err != nil {
				t.Fatal(err)
			}

			switch tc {
			case "queued worker":
				svc := &Service{repo: repo}
				err = svc.cleanupExpired(ctx, ops[0])
			case "crashed worker":
				if _, err = pool.Exec(ctx, "UPDATE dispatch_operations SET cleanup_next_at=now() WHERE id=$1", op.ID); err != nil {
					t.Fatal(err)
				}
				_, err = repo.Expire(ctx, 1)
			}
			if err != nil {
				t.Fatal(err)
			}

			var outstanding bool
			err = pool.QueryRow(ctx, "SELECT cleanup_claim IS NOT NULL OR cleanup_next_at IS NOT NULL FROM dispatch_operations WHERE id=$1", op.ID).Scan(&outstanding)
			if err != nil || outstanding {
				t.Fatalf("settled claim outstanding=%t, err=%v; want false", outstanding, err)
			}
		})
	}
}

func TestRejectedDegradedAssignmentWaitsForLateRouteBeforeRelease(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	actor, brigade := uuid.New(), uuid.New()
	op, err := repo.Create(ctx, models.CreateOperationInput{
		TicketID: uuid.New(), DepartmentID: uuid.New(), CategoryID: uuid.New(),
		RequestedBy: actor, Mode: models.ModeAutomatic, TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	op, err = repo.SetReserved(ctx, op.ID, brigade, op.Version)
	if err != nil {
		t.Fatal(err)
	}

	// CreateRoute потерял ответ; его детерминированный ID записан до вызова RPC.
	if err := repo.RecordRouteAttempt(ctx, op.ID, op.ID, op.Version); err != nil {
		t.Fatal(err)
	}

	op, err = repo.BeginConfirmWithoutRoute(ctx, op.ID, op.Version)
	if err != nil {
		t.Fatal(err)
	}

	tickets := &fallbackTickets{ticket: &ticketv1.Ticket{Id: op.TicketID.String()},
		assignErr: status.Error(codes.FailedPrecondition, "assignment rejected")}
	routes := &routeCancellationCounter{}
	released := 0
	brigades := &releaseClient{setStatus: func(context.Context, *brigadev1.SetBrigadeStatusRequest) error {
		if routes.route.GetStatus() != routingv1.RouteStatus_ROUTE_STATUS_CANCELLED {
			t.Fatalf("brigade released while late route status=%s", routes.route.GetStatus())
		}

		released++
		return nil
	}}
	deps := Dependencies{Tickets: tickets, Routing: routes, Brigades: brigades}
	svc := &Service{repo: repo, deps: deps, log: zap.NewNop()}

	if _, err := svc.finishConfirm(ctx, op, actor); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("finishConfirm(degraded rejection) = %v, want original rejection", err)
	}

	stored, err := repo.Get(ctx, op.ID)
	if err != nil || stored.Status != models.StatusFailed || !stored.ReleasePending || stored.RouteCleanupID == nil || *stored.RouteCleanupID != op.ID || released != 0 || routes.calls != 0 {
		t.Fatalf("after lost CreateRoute reply = %+v, releases=%d, cancels=%d, err=%v; want untouched resources", stored, released, routes.calls, err)
	}

	routes.route = &routingv1.Route{Id: op.ID.String(), TicketId: op.TicketID.String(), BrigadeId: brigade.String(), Status: routingv1.RouteStatus_ROUTE_STATUS_PLANNED}
	restarted := &Service{repo: repository.New(pool, pool), deps: deps, log: zap.NewNop()}
	if err := restarted.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}

	stored, err = repo.Get(ctx, op.ID)
	if err != nil || stored.Status != models.StatusFailed || stored.ReleasePending || stored.RouteCleanupID != nil || released != 1 || routes.calls != 1 {
		t.Fatalf("after restart = %+v, releases=%d, cancels=%d, err=%v; want failed with confirmed compensation", stored, released, routes.calls, err)
	}
}
