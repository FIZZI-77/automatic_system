package service

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"auth/models"
	"auth/pkg"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestAuthLogsExcludePrivateInputs(t *testing.T) {
	var output bytes.Buffer
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	logger := zap.New(zapcore.NewCore(encoder, zapcore.AddSync(&output), zap.DebugLevel))

	const requestID = "fixture-request-id"
	ctx := pkg.WithRequestID(context.Background(), requestID)
	auth := &AuthServiceStruct{logger: logger}

	_, err := auth.Login(ctx, models.LoginInput{
		Email:     "fixture-person@example.invalid",
		ClientID:  "fixture-client",
		IP:        "192.0.2.15",
		UserAgent: "fixture-browser",
	})

	if err == nil {
		t.Fatal("expected validation failure")
	}

	_, err = auth.Register(ctx, models.RegisterInput{
		Email:    "fixture-person@example.invalid",
		Username: "fixture-login",
	})

	if err == nil {
		t.Fatal("expected validation failure")
	}

	mailer, err := NewSMTPMailService(validSMTPMailConfig(), logger)

	if err != nil {
		t.Fatal(err)
	}

	link, err := mailer.buildURL(ctx, "/verify", map[string]string{"token": "fixture-link-token"})

	if err != nil || !strings.Contains(link, "fixture-link-token") {
		t.Fatal("expected a usable verification link")
	}

	logs := output.String()

	for _, want := range []string{"login validation failed", "registration validation failed", "build url successfully", requestID} {
		if !strings.Contains(logs, want) {
			t.Errorf("missing diagnostic: %s", want)
		}
	}

	for _, private := range []string{"fixture-person", "fixture-login", "fixture-client", "192.0.2.15", "fixture-browser", "fixture-link-token"} {
		if strings.Contains(logs, private) {
			t.Error("unexpected fixture data in operational logs")
		}
	}
}
