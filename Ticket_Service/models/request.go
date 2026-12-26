package models

import (
	"time"

	"github.com/google/uuid"
)

const (
	DuplicateRadiusMeters = 100.0
	DuplicateWindow       = 24 * time.Hour
)

// TicketType задаёт тип доменной модели.
type TicketType string

const (
	TicketTypeIncident TicketType = "INCIDENT"
	TicketTypeRequest  TicketType = "REQUEST"
)

// IsValid сообщает, является ли тип записи обращением REQUEST или инцидентом INCIDENT.
func (t TicketType) IsValid() bool {
	switch t {
	case TicketTypeIncident, TicketTypeRequest:
		return true
	default:
		return false
	}
}

// DispatchKind определяет, является ли карточка сообщением, работой или сводкой.
type DispatchKind string

const (
	DispatchLegacy       DispatchKind = "LEGACY"
	DispatchReport       DispatchKind = "REPORT"
	DispatchWorkPart     DispatchKind = "WORK_PART"
	DispatchIncidentWork DispatchKind = "INCIDENT_WORK"
	DispatchSummary      DispatchKind = "SUMMARY"
)

// RequiresDispatch разрешает автоподбор для работ, но не для сводок и сообщений.
// Для исторической карточки сохраняется прежнее правило создания.
func (kind DispatchKind) RequiresDispatch(fromRequest bool) bool {
	switch kind {
	case DispatchWorkPart, DispatchIncidentWork:
		return true
	case DispatchLegacy, "":
		return !fromRequest
	default:
		return false
	}
}

// CreateRequestInput задаёт входные данные операции.
type CreateRequestInput struct {
	// ActorUserID берётся из контекста; интеграция может не иметь пользователя-исполнителя.
	ActorUserID *uuid.UUID `json:"-"`

	// ReportOnly вычисляется по контексту исполнителя, а не берётся из тела запроса.
	ReportOnly   bool   `json:"-"`
	IntakeKind   string `json:"intake_kind,omitempty"`
	DepartmentID uuid.UUID
	CategoryID   uuid.UUID
	UserID       uuid.UUID

	Title       string
	Description string
	Priority    TicketPriority

	Address   string
	Latitude  float64
	Longitude float64
	AssetID   *uuid.UUID

	ExternalSystemID *uuid.UUID
	ExternalID       *string
}

// ResolveDispatchKinds определяет роли родителя и обращения. Повторное сообщение
// не создаёт ещё одну работу без явного выбора диспетчера.
func (in *CreateRequestInput) ResolveDispatchKinds(existing *Ticket) (DispatchKind, DispatchKind, error) {
	if in.IntakeKind == "WORK_PART" && in.ReportOnly {
		return "", "", ErrPermissionDenied
	}

	if existing != nil {
		if in.IntakeKind != "WORK_PART" {
			return existing.DispatchKind, DispatchReport, nil
		}

		if existing.DispatchKind != DispatchSummary {
			return "", "", ErrInvalidTicketRelation
		}

		return DispatchSummary, DispatchWorkPart, nil
	}

	if in.ReportOnly || in.IntakeKind == "REPORT" {
		return DispatchIncidentWork, DispatchReport, nil
	}

	return DispatchSummary, DispatchWorkPart, nil
}

// CreateRequestResult содержит результат операции.
type CreateRequestResult struct {
	Request          *Ticket
	Incident         *Ticket
	DuplicateMatched bool
}

// AttachRequestInput задаёт входные данные операции.
type AttachRequestInput struct {
	IncidentID uuid.UUID
	RequestID  uuid.UUID
	ChangedBy  uuid.UUID
	Reason     string

	ActorDepartmentID *uuid.UUID
	ActorRoles        []string
}

// DetachRequestInput задаёт входные данные операции.
type DetachRequestInput struct {
	RequestID uuid.UUID
	ChangedBy uuid.UUID
	Reason    string

	ActorDepartmentID *uuid.UUID
	ActorRoles        []string
}

// ListIncidentRequestsInput задаёт входные данные операции.
type ListIncidentRequestsInput struct {
	IncidentID uuid.UUID
	Limit      int32
	Offset     int32

	ActorDepartmentID *uuid.UUID
	ActorRoles        []string
}
