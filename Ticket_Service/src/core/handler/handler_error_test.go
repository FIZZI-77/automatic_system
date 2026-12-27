package handler

import (
	"context"
	"fmt"
	"testing"

	"ticket/models"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestTicketErrorCode_ContextErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{
			name: "deadline exceeded",
			err:  fmt.Errorf("repository query: %w", context.DeadlineExceeded),
			want: codes.DeadlineExceeded,
		},
		{
			name: "canceled",
			err:  fmt.Errorf("repository query: %w", context.Canceled),
			want: codes.Canceled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := ticketErrorCode(tt.err); got != tt.want {
				t.Fatalf("ticketErrorCode() = %s, want %s", got, tt.want)
			}

		})
	}
}

func TestTicketStatusErrorMarksUnconfirmedCommit(t *testing.T) {
	err := fmt.Errorf("%w: %w", models.ErrCommitUnconfirmed, context.Canceled)
	st := status.Convert(ticketStatusError("CreateRequest", err))

	if st.Code() != codes.Unknown || len(st.Details()) != 1 {
		t.Fatalf("unconfirmed commit returned %v", st)
	}

	info, ok := st.Details()[0].(*errdetails.ErrorInfo)

	if !ok || info.GetDomain() != "ticket" || info.GetReason() != "COMMIT_OUTCOME_UNKNOWN" {
		t.Fatalf("unexpected details: %v", st.Details())
	}
}
