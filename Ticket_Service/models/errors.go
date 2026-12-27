package models

import "errors"

var (
	ErrValidation       = errors.New("validation failed")
	ErrNotFound         = errors.New("not found")
	ErrAlreadyExists    = errors.New("already exists")
	ErrPermissionDenied = errors.New("permission denied")
	// ErrDepartmentInactive запрещает создание новых заявок в неактивном ведомстве.
	ErrDepartmentInactive = errors.New("department is not active")
	// ErrDepartmentUnavailable сообщает, что актуальный статус не подтверждён.
	ErrDepartmentUnavailable   = errors.New("department status is unavailable")
	ErrCategoryInactive        = errors.New("category is not active")
	ErrInvalidStatusTransition = errors.New("invalid status transition")
	ErrTicketTerminalState     = errors.New("ticket is already in terminal state")
	ErrBrigadeBusy             = errors.New("brigade already has an active ticket")
	ErrIdempotencyConflict     = errors.New("idempotency key reused with different request")
	ErrIdempotencyInProgress   = errors.New("idempotent operation is still processing")
	ErrIdempotencyFailed       = errors.New("idempotent operation failed previously")
	// ErrCommitUnconfirmed означает потерю подтверждения COMMIT, а не доказанный откат.
	ErrCommitUnconfirmed       = errors.New("transaction commit outcome not confirmed")
	ErrInvalidTicketType       = errors.New("invalid ticket type")
	ErrInvalidTicketRelation   = errors.New("invalid ticket relation")
	ErrRequestAlreadyAttached  = errors.New("request is already attached to incident")
	ErrIncidentPartsIncomplete = errors.New("incident has incomplete requests")
	ErrIntegrationInactive     = errors.New("integration is inactive")
	ErrIntegrationCredentials  = errors.New("invalid integration credentials")
)
