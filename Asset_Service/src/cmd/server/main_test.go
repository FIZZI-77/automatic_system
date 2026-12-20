package main

import (
	"testing"

	"github.com/google/uuid"
)

func TestDisabledProducerKeepsPreventiveHistorySource(t *testing.T) {
	category, requester := uuid.New(), uuid.New()
	t.Setenv("CRITICAL_RISK_TICKET_CATEGORY_ID", category.String())
	t.Setenv("CRITICAL_RISK_TICKET_REQUESTER_ID", requester.String())
	t.Setenv("CRITICAL_RISK_TICKET_ENABLED", "false")

	if criticalTicketWorkerEnabled() {
		t.Fatal("configured history source enabled the producer")
	}

	source := readPreventiveSource()
	if source.CategoryID != category || source.RequesterID != requester {
		t.Fatalf("disabled producer removed history source: %+v", source)
	}

	t.Setenv("CRITICAL_RISK_TICKET_ENABLED", "true")
	if !criticalTicketWorkerEnabled() {
		t.Fatal("explicitly enabled producer was disabled")
	}
}
