package ticketconsumer

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

const (
	ticketCompleted     = "ticket.completed"
	ticketCanceled      = "ticket.canceled"
	ticketStatusChanged = "ticket.status_changed"
)

// terminalTicket хранит один канонический тип для обновления маршрута и индекса inbox.
type terminalTicket struct {
	ticketID    uuid.UUID
	eventType   string
	routeStatus string
}

// decodeTerminalTicket распознаёт новые финальные события и старый снимок статуса.
// Пустой результат означает обычное событие, которое Routing подтверждает без изменения маршрута.
func decodeTerminalTicket(eventType string, payload []byte) (terminalTicket, error) {
	switch eventType {
	case "":
		return terminalTicket{}, errors.New("ticket event misses event_type")
	case ticketCompleted, ticketCanceled, ticketStatusChanged:
	default:
		return terminalTicket{}, nil
	}

	var snapshot struct {
		ID       string `json:"id"`
		TicketID string `json:"ticket_id"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(payload, &snapshot); err != nil {
		return terminalTicket{}, fmt.Errorf("decode ticket event: %w", err)
	}

	if eventType == ticketStatusChanged {
		switch snapshot.Status {
		case "DONE":
			eventType = ticketCompleted
		case "CANCELED":
			eventType = ticketCanceled
		default:
			return terminalTicket{}, nil
		}
	}

	id := snapshot.TicketID
	if id == "" {
		id = snapshot.ID
	}

	ticketID, err := uuid.Parse(id)
	if err != nil {
		return terminalTicket{}, fmt.Errorf("invalid ticket_id: %w", err)
	}

	routeStatus := "COMPLETED"
	if eventType == ticketCanceled {
		routeStatus = "CANCELLED"
	}

	return terminalTicket{ticketID: ticketID, eventType: eventType, routeStatus: routeStatus}, nil
}
