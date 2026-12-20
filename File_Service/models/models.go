package models

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrValidation       = errors.New("validation failed")
	ErrPermissionDenied = errors.New("permission denied")

	// ErrLinkedEvidence не позволяет удалить или перенести уже привязанный к акту файл.
	ErrLinkedEvidence = errors.New("linked work-report evidence cannot be removed or reassigned")

	// ErrReportBundleConflict сообщает, что не все файлы можно закрепить за актом.
	ErrReportBundleConflict = errors.New("work-report document or attachment unavailable for linking")
)

// Status задаёт допустимое состояние модели.
type Status string

const (
	StatusPendingUpload Status = "PENDING_UPLOAD"
	StatusUploaded      Status = "UPLOADED"
	StatusLinked        Status = "LINKED"
	StatusDeleted       Status = "DELETED"
	StatusQuarantined   Status = "QUARANTINED"
)

// File описывает метаданные хранимого файла.
type File struct {
	ID           uuid.UUID  `json:"id"`
	OwnerUserID  uuid.UUID  `json:"owner_user_id"`
	ResourceType *string    `json:"resource_type,omitempty"`
	ResourceID   *uuid.UUID `json:"resource_id,omitempty"`
	Name         string     `json:"name"`
	ContentType  string     `json:"content_type"`
	Size         int64      `json:"size"`
	Checksum     string     `json:"checksum"`
	ObjectKey    string     `json:"-"`
	Status       Status     `json:"status"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// CreateInput задаёт входные данные операции.
type CreateInput struct {
	OwnerUserID     uuid.UUID `json:"owner_user_id"`
	Name            string    `json:"name"`
	ContentType     string    `json:"content_type"`
	Size            int64     `json:"size"`
	Checksum        string    `json:"checksum"`
	UploadExpiresAt time.Time `json:"-"`
}

// LinkInput задаёт входные данные операции.
type LinkInput struct {
	ResourceType string    `json:"resource_type"`
	ResourceID   uuid.UUID `json:"resource_id"`
}

// PresignedFile описывает доменную модель.
type PresignedFile struct {
	File      *File     `json:"file"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}
