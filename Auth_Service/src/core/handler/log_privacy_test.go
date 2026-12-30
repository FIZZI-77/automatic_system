package handler

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"auth/models"
	"auth/pkg"
	"auth/src/core/service"

	v1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/auth/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRegisterRPCLogsKeepCodeNotRequestData(t *testing.T) {
	var output bytes.Buffer
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	logger := zap.New(zapcore.NewCore(encoder, zapcore.AddSync(&output), zap.DebugLevel))

	mock := &mockAuthService{registerFunc: func(context.Context, models.RegisterInput) (*models.RegisterResult, error) {
		return nil, errors.New("fixture-remote-error")
	}}

	h := NewAuthHandler(&service.Service{AuthService: mock}, logger)
	ctx := pkg.WithRequestID(context.Background(), "fixture-id")
	req := &v1.RegisterRequest{Email: "fixture-email@example.invalid", Username: "fixture-user"}
	info := &grpc.UnaryServerInfo{FullMethod: "/auth.v1.AuthService/Register"}

	_, err := pkg.AccessLogUnaryServerInterceptor(logger)(ctx, req, info, func(ctx context.Context, _ any) (any, error) {
		return h.Register(ctx, req)
	})

	if status.Code(err) != codes.Internal || strings.Contains(status.Convert(err).Message(), "fixture-remote-error") {
		t.Fatal("expected a generic Internal response")
	}

	logs := output.String()

	for _, want := range []string{"gRPC request failed", "gRPC request completed", "Internal", "fixture-id"} {
		if !strings.Contains(logs, want) {
			t.Errorf("missing diagnostic: %s", want)
		}
	}

	for _, private := range []string{req.Email, req.Username, "fixture-remote-error"} {
		if strings.Contains(logs, private) {
			t.Error("unexpected fixture data in operational logs")
		}
	}
}
