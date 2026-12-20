package service

import (
	"context"
	"errors"
	"testing"

	"notification/models"
)

// TestSMSUnavailable проверяет отказ до записи настройки, которую нельзя исполнить.
func TestSMSUnavailable(t *testing.T) {
	_, err := new(Service).SavePreferences(context.Background(), &models.Preferences{SMS: true})
	if !errors.Is(err, ErrSMSUnavailable) {
		t.Fatalf("enable unsupported SMS: %v", err)
	}
}
