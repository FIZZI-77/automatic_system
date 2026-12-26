package main

import (
	"context"
	"errors"
	"testing"

	departmentv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/department/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"ticket/models"
	"ticket/src/core/handler"
	"ticket/src/core/repository"
	"ticket/src/core/service"
)

type admissionClientStub struct {
	departmentv1.DepartmentServiceClient
	response *departmentv1.GetDepartmentByIDResponse
	err      error
}

func (s admissionClientStub) GetDepartmentByID(context.Context, *departmentv1.GetDepartmentByIDRequest, ...grpc.CallOption) (*departmentv1.GetDepartmentByIDResponse, error) {
	return s.response, s.err
}

func TestDepartmentAdmissionAtTicketEntry(t *testing.T) {
	id := uuid.New()
	user := uuid.New()
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-actor-user-id", user.String(), "x-actor-roles", "user"))
	latitude, longitude := 55.0, 37.0

	for _, tc := range []struct {
		name   string
		dep    *departmentv1.Department
		rpcErr error
		want   codes.Code
	}{
		{"archived", &departmentv1.Department{Id: id.String(), Status: departmentv1.DepartmentStatus_DEPARTMENT_STATUS_ARCHIVED}, nil, codes.FailedPrecondition},
		{"inactive", &departmentv1.Department{Id: id.String(), Status: departmentv1.DepartmentStatus_DEPARTMENT_STATUS_INACTIVE}, nil, codes.FailedPrecondition},
		{"missing", nil, status.Error(codes.NotFound, "missing"), codes.NotFound},
		{"offline", nil, status.Error(codes.Unavailable, "offline"), codes.Unavailable},
		{"invalid directory response", nil, nil, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := admissionClientStub{response: &departmentv1.GetDepartmentByIDResponse{Department: tc.dep}, err: tc.rpcErr}
			repo := repository.NewRepositoryWithAdmission(repository.DBPools{}, checkDepartment(client))
			logger := zap.NewNop()
			endpoint := handler.NewTicketHandler(service.NewService(repo, logger), logger)
			category := uuid.NewString()

			_, err := endpoint.CreateRequest(ctx, &ticketv1.CreateRequestRequest{
				DepartmentId: id.String(), CategoryId: category, UserId: user.String(),
				Title: "Repair", Description: "Road repair", Address: "Street 1",
				Priority: ticketv1.TicketPriority_TICKET_PRIORITY_HIGH, Latitude: latitude, Longitude: longitude,
			})
			if status.Code(err) != tc.want {
				t.Fatalf("CreateRequest: got %v, want %s", err, tc.want)
			}

			_, err = endpoint.CreateTicket(ctx, &ticketv1.CreateTicketRequest{
				DepartmentId: id.String(), CategoryId: category, UserId: user.String(),
				Title: "Repair", Description: "Road repair", Address: "Street 1",
				Priority: ticketv1.TicketPriority_TICKET_PRIORITY_HIGH, Latitude: &latitude, Longitude: &longitude,
			})
			if status.Code(err) != tc.want {
				t.Fatalf("CreateTicket: got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestDepartmentAdmissionRequiresMatchingActiveDepartment(t *testing.T) {
	id := uuid.New()
	dep := &departmentv1.Department{Id: id.String(), Status: departmentv1.DepartmentStatus_DEPARTMENT_STATUS_ACTIVE}
	check := checkDepartment(admissionClientStub{response: &departmentv1.GetDepartmentByIDResponse{Department: dep}})

	if err := check(context.Background(), id); err != nil {
		t.Fatalf("active department: %v", err)
	}

	if err := check(context.Background(), uuid.New()); !errors.Is(err, models.ErrDepartmentUnavailable) {
		t.Fatalf("unrelated department must not grant admission: %v", err)
	}
}
