package fileclient

import (
	"context"
	"errors"
	"testing"

	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type captureReadGrant struct {
	filev1.FileServiceClient
	metadata metadata.MD
}

func (f *captureReadGrant) GetDownloadURL(ctx context.Context, _ *filev1.GetDownloadURLRequest, _ ...grpc.CallOption) (*filev1.GetDownloadURLResponse, error) {
	f.metadata, _ = metadata.FromOutgoingContext(ctx)
	return nil, errors.New("unit-test boundary")
}

func TestInternalReadGrantsAreBoundToOneResource(t *testing.T) {
	actor, resource, file := uuid.New(), uuid.New(), uuid.New()
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"x-authorized-work-report-id", uuid.NewString(), "x-authorized-export-file-id", uuid.NewString(),
	))

	for _, tc := range []struct {
		name, want, absent, value string
	}{
		{"act retry", "x-authorized-work-report-id", "x-authorized-export-file-id", resource.String()},
		{"completed export", "x-authorized-export-file-id", "x-authorized-work-report-id", file.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &captureReadGrant{}
			client := New(api, "", "unit-test-token")

			if tc.name == "act retry" {
				_, _ = client.DownloadImages(ctx, resource, []uuid.UUID{file}, actor, []string{"worker"})
			} else {
				_, _, _ = client.Download(ctx, file, actor, []string{"dispatcher"})
			}

			got := api.metadata.Get(tc.want)
			if len(got) != 1 || got[0] != tc.value || len(api.metadata.Get(tc.absent)) != 0 {
				t.Errorf("%s: incorrect grant or inherited second scope", tc.name)
			}

			token := api.metadata.Get("x-report-link-token")
			if len(token) != 1 || token[0] != "unit-test-token" {
				t.Error("missing authenticated caller")
			}
		})
	}
}
