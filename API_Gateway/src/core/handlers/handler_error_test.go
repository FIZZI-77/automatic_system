package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestHandleGRPCErrorFailedPreconditionReturnsConflict(t *testing.T) {
	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)

	handleGRPCError(context, status.Error(codes.FailedPrecondition, "terminal state conflict"))

	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusConflict)
	}

	var payload map[string]string

	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if payload["code"] != "INVALID_STATE" || payload["error"] != "Действие невозможно в текущем состоянии" {
		t.Fatalf("unexpected payload: %#v", payload)
	}

	if payload["error"] == "terminal state conflict" {
		t.Fatal("internal gRPC message leaked to the client")
	}

}

func TestHandleGRPCErrorPermissionDeniedIsUserFriendly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	handleGRPCError(context, status.Error(codes.PermissionDenied, "failed ChangeTicketStatus: service: permission denied"))
	var payload map[string]string

	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if recorder.Code != http.StatusForbidden || payload["code"] != "PERMISSION_DENIED" || payload["error"] != "Недостаточно прав для выполнения действия" {
		t.Fatalf("unexpected response: status=%d payload=%#v", recorder.Code, payload)
	}

}

func TestHandleGRPCErrorLostWriteResponse(t *testing.T) {
	uncertain, err := status.New(codes.Unknown, "private diagnostic").WithDetails(&errdetails.ErrorInfo{
		Domain: "ticket",
		Reason: "COMMIT_OUTCOME_UNKNOWN",
	})

	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"raw deadline", context.DeadlineExceeded, 504, "UPSTREAM_TIMEOUT"},
		{"wrapped canceled", fmt.Errorf("private: %w", context.Canceled), 408, "REQUEST_CANCELED"},
		{"commit unknown", uncertain.Err(), 503, "COMMIT_OUTCOME_UNKNOWN"},
		{"unrelated grpc unknown", status.Error(codes.Unknown, "private"), 500, "INTERNAL_ERROR"},
		{"unrelated raw error", fmt.Errorf("private"), 500, "INTERNAL_ERROR"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			handleGRPCError(ctx, test.err)

			var body map[string]string

			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}

			if recorder.Code != test.status || body["code"] != test.code {
				t.Fatalf("response: %d %v; want %d %s", recorder.Code, body, test.status, test.code)
			}
		})
	}
}
