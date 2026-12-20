package main

import (
	"context"
	"fmt"
	"time"

	departmentv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/department/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"ticket/models"
	"ticket/pkg/closer"
	"ticket/pkg/telemetry"
	"ticket/src/core/repository"
)

// departmentAdmission создаёт ленивый клиент: запуск Ticket и чтение истории
// не зависят от доступности Department. Только новый приём ждёт проверки статуса.
func departmentAdmission(deps *closer.Closer) (repository.DepartmentAdmission, error) {
	addr := envRouting("DEPARTMENT_GRPC_ADDR", "department-service:50053")
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()), telemetry.GRPCClientOption())
	if err != nil {
		return nil, fmt.Errorf("initialize department client: %w", err)
	}

	deps.Add("department client", conn.Close)
	return checkDepartment(departmentv1.NewDepartmentServiceClient(conn)), nil
}

// checkDepartment различает запрет по состоянию и временный отказ справочника.
// Некорректный ответ не считается подтверждением активности, даже при успешном RPC.
func checkDepartment(client departmentv1.DepartmentServiceClient) repository.DepartmentAdmission {
	return func(ctx context.Context, id uuid.UUID) error {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		resp, err := client.GetDepartmentByID(callCtx, &departmentv1.GetDepartmentByIDRequest{Id: id.String()})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if status.Code(err) == codes.NotFound {
				return fmt.Errorf("department %s: %w", id, models.ErrNotFound)
			}

			return fmt.Errorf("get department %s: %w", id, models.ErrDepartmentUnavailable)
		}

		department := resp.GetDepartment()
		if department.GetId() != id.String() {
			return models.ErrDepartmentUnavailable
		}

		switch department.GetStatus() {
		case departmentv1.DepartmentStatus_DEPARTMENT_STATUS_ACTIVE:
			return nil
		case departmentv1.DepartmentStatus_DEPARTMENT_STATUS_INACTIVE, departmentv1.DepartmentStatus_DEPARTMENT_STATUS_ARCHIVED:
			return models.ErrDepartmentInactive
		default:
			return models.ErrDepartmentUnavailable
		}
	}
}
