package streamrelay

import (
	"testing"

	"github.com/redis/go-redis/v9"
)

func TestMeasurementSourcePreservesUnknownAndFalse(t *testing.T) {
	for _, test := range []struct {
		name      string
		values    map[string]any
		present   bool
		want      bool
		wantError bool
	}{
		{name: "legacy"},
		{name: "simulated", values: map[string]any{"simulated": "true"}, present: true, want: true},
		{name: "real", values: map[string]any{"simulated": "false"}, present: true},
		{name: "malformed", values: map[string]any{"simulated": "?"}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]any{}
			err := copyMeasurementSource(redis.XMessage{Values: test.values}, payload)
			if (err != nil) != test.wantError {
				t.Fatalf("err = %v", err)
			}

			got, present := payload["simulated"].(bool)
			if present != test.present || got != test.want {
				t.Fatalf("got %#v, present=%t", got, present)
			}
		})
	}
}
