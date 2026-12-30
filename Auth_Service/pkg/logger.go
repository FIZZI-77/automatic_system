package pkg

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/textproto"

	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func NewLogger() (*zap.Logger, error) {
	rawJSON := []byte(`{
	  "level": "debug",
	  "encoding": "json",
	  "outputPaths": ["stdout", "/tmp/logs"],
	  "errorOutputPaths": ["stderr"],
	  "initialFields": {"jwt": "auth"},
	  "encoderConfig": {
	    "messageKey": "message",
	    "levelKey": "level",
	    "levelEncoder": "lowercase"
	  }
	}`)

	var cfg zap.Config

	if err := json.Unmarshal(rawJSON, &cfg); err != nil {
		return nil, err
	}

	logger, err := cfg.Build(zap.AddCaller(), zap.AddCallerSkip(2))

	if err != nil {
		return nil, err
	}

	return logger, nil
}

// ErrorClassField keeps diagnostic categories without serializing request data or remote error messages.
func ErrorClassField(err error) zap.Field {
	if err == nil {
		return zap.Skip()
	}

	var networkErr net.Error
	var smtpErr *textproto.Error
	var postgresErr *pgconn.PgError

	class := "internal"

	switch {
	case errors.Is(err, context.Canceled):
		class = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		class = "timeout"
	case errors.As(err, &smtpErr):
		class = "smtp"
	case errors.As(err, &postgresErr):
		class = "database"
	case errors.As(err, &networkErr):
		class = "network"
	case status.Code(err) != codes.Unknown:
		class = status.Code(err).String()
	}

	return zap.String("error_class", class)
}
