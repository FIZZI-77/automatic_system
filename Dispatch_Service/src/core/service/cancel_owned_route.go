package service

import (
	"context"

	"dispatch/models"

	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// cancelOwnedRoute отменяет только маршрут, относящийся к заявке и бригаде операции.
// Отсутствие маршрута не подтверждает отмену: CreateRoute ещё может завершиться,
// а Routing возвращает NotFound и для заявок, недоступных через Ticket.
func (s *Service) cancelOwnedRoute(ctx context.Context, operation *models.Operation, routeID uuid.UUID) error {
	if operation == nil || operation.TicketID == uuid.Nil || operation.BrigadeID == nil ||
		*operation.BrigadeID == uuid.Nil || routeID == uuid.Nil {
		return cleanupReviewError{reason: "ROUTE_IDENTITY_MISMATCH"}
	}

	if (operation.RouteID == nil || *operation.RouteID != routeID) &&
		(operation.RouteCleanupID == nil || *operation.RouteCleanupID != routeID) {
		return cleanupReviewError{reason: "ROUTE_IDENTITY_MISMATCH"}
	}

	read := func() (*routingv1.Route, error) {
		response, err := s.deps.Routing.GetRoute(ctx, &routingv1.GetRouteRequest{Id: routeID.String()})
		if err != nil {
			return nil, err
		}

		route := response.GetRoute()
		if !matchesOwnedRoute(operation, routeID, route) {
			return nil, cleanupReviewError{reason: "ROUTE_IDENTITY_MISMATCH"}
		}

		return route, nil
	}

	route, err := read()
	if err != nil {
		return err
	}

	switch route.GetStatus() {
	case routingv1.RouteStatus_ROUTE_STATUS_CANCELLED:
		return nil
	case routingv1.RouteStatus_ROUTE_STATUS_PLANNED, routingv1.RouteStatus_ROUTE_STATUS_ACTIVE:
		// Освобождение резерва допустимо только после подтверждения отмены.
	default:
		return cleanupReviewError{reason: "ROUTE_NOT_CANCELLABLE"}
	}

	response, cancelErr := s.deps.Routing.SetRouteStatus(ctx, &routingv1.SetRouteStatusRequest{
		Id:     routeID.String(),
		Status: routingv1.RouteStatus_ROUTE_STATUS_CANCELLED,
	})

	if cancelErr == nil {
		if result := response.GetRoute(); result != nil {
			if !matchesOwnedRoute(operation, routeID, result) {
				return cleanupReviewError{reason: "ROUTE_IDENTITY_MISMATCH"}
			}

			if result.GetStatus() == routingv1.RouteStatus_ROUTE_STATUS_CANCELLED {
				return nil
			}
		}
	} else {
		switch status.Code(cancelErr) {
		case codes.AlreadyExists, codes.FailedPrecondition, codes.Aborted,
			codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.Unknown, codes.Internal:
			// Конфликт или потерянный ответ могут означать, что отмена уже записана.
		default:
			return cancelErr
		}
	}

	route, err = read()
	if err != nil {
		return err
	}

	switch route.GetStatus() {
	case routingv1.RouteStatus_ROUTE_STATUS_CANCELLED:
		return nil
	case routingv1.RouteStatus_ROUTE_STATUS_PLANNED, routingv1.RouteStatus_ROUTE_STATUS_ACTIVE:
		if cancelErr != nil {
			return cancelErr
		}

		return status.Errorf(codes.Aborted, "route %s cancellation is not confirmed", routeID)
	default:
		return cleanupReviewError{reason: "ROUTE_NOT_CANCELLABLE"}
	}
}

// matchesOwnedRoute сверяет все три идентификатора, чтобы не отменить чужой маршрут.
func matchesOwnedRoute(operation *models.Operation, routeID uuid.UUID, route *routingv1.Route) bool {
	id, idErr := uuid.Parse(route.GetId())
	ticket, ticketErr := uuid.Parse(route.GetTicketId())
	brigade, brigadeErr := uuid.Parse(route.GetBrigadeId())

	return idErr == nil && ticketErr == nil && brigadeErr == nil &&
		id == routeID && ticket == operation.TicketID && brigade == *operation.BrigadeID
}
