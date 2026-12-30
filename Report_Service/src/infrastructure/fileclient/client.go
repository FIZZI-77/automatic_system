package fileclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"report/models"

	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type Client struct {
	api              filev1.FileServiceClient
	http             *http.Client
	internalEndpoint string
	linkToken        string
}

func New(api filev1.FileServiceClient, internal string, linkToken ...string) *Client {
	token := ""
	if len(linkToken) > 0 {
		token = strings.TrimSpace(linkToken[0])
	}
	return &Client{
		linkToken: token,
		api:       api,
		http: &http.Client{
			Timeout: 30 * time.Second,
		},
		internalEndpoint: strings.TrimRight(internal, "/"),
	}
}

// Upload сохраняет и привязывает отдельный аналитический отчёт.
func (c *Client) Upload(ctx context.Context, reportID, owner uuid.UUID, roles []string, artifact models.Artifact) (uuid.UUID, error) {
	file, err := c.uploadArtifact(ctx, owner, roles, artifact)
	if err != nil {
		return uuid.Nil, err
	}

	_, err = c.api.LinkFile(c.linkContext(ctx), &filev1.LinkFileRequest{
		FileId:       file.String(),
		ResourceType: "report",
		ResourceId:   reportID.String(),
		ActorUserId:  owner.String(),
		ActorRoles:   roles,
	})
	return file, err
}

// UploadWorkReport сначала загружает PDF, затем закрепляет сразу весь набор.
// Старый File Service не знает work_report_bundle и отклонит запрос без частичной привязки.
func (c *Client) UploadWorkReport(ctx context.Context, reportID, owner uuid.UUID, roles []string, attachments []uuid.UUID, artifact models.Artifact) (uuid.UUID, error) {
	file, err := c.uploadArtifact(ctx, owner, roles, artifact)
	if err != nil {
		return uuid.Nil, err
	}

	ctx = c.linkContext(ctx)
	md, _ := metadata.FromOutgoingContext(ctx)
	values := make([]string, 0, len(attachments))
	for _, id := range attachments {
		values = append(values, id.String())
	}

	md.Set("x-work-report-attachment-id", values...)
	ctx = metadata.NewOutgoingContext(ctx, md)
	_, err = c.api.LinkFile(ctx, &filev1.LinkFileRequest{
		FileId:       file.String(),
		ResourceType: "work_report_bundle",
		ResourceId:   reportID.String(),
		ActorUserId:  owner.String(),
		ActorRoles:   roles,
	})
	return file, err
}

// uploadArtifact подтверждает содержимое в хранилище, пока документ ещё не привязан.
func (c *Client) uploadArtifact(ctx context.Context, owner uuid.UUID, roles []string, artifact models.Artifact) (uuid.UUID, error) {
	sum := sha256.Sum256(artifact.Data)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	created, err := c.api.CreateUpload(ctx, &filev1.CreateUploadRequest{
		OwnerUserId: owner.String(),
		Name:        artifact.Name,
		ContentType: artifact.ContentType,
		Size:        int64(len(artifact.Data)),
		Checksum:    checksum,
	})
	if err != nil {
		return uuid.Nil, err
	}

	file, err := uuid.Parse(created.GetFile().GetId())
	if err != nil {
		return uuid.Nil, fmt.Errorf("invalid artifact file ID: %w", err)
	}

	original, err := url.Parse(created.GetUploadUrl())
	if err != nil {
		return uuid.Nil, err
	}

	target := c.internalURL(created.GetUploadUrl())
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(artifact.Data))
	if err != nil {
		return uuid.Nil, err
	}

	req.Header.Set("Content-Type", artifact.ContentType)
	req.Header.Set("x-amz-checksum-sha256", checksum)
	req.Host = original.Host
	resp, err := c.http.Do(req)
	if err != nil {
		return uuid.Nil, err
	}

	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return uuid.Nil, fmt.Errorf("file upload returned %s", resp.Status)
	}

	_, err = c.api.ConfirmUpload(ctx, &filev1.ConfirmUploadRequest{
		FileId:      file.String(),
		ActorUserId: owner.String(),
		ActorRoles:  roles,
	})
	if err != nil {
		return uuid.Nil, err
	}

	return file, nil
}

func (c *Client) linkContext(ctx context.Context) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	md.Delete("x-authorized-work-report-id")
	md.Delete("x-authorized-export-file-id")
	md.Set("x-report-link-token", c.linkToken)
	return metadata.NewOutgoingContext(ctx, md)
}

// CompensateWorkReport удаляет файл только в области конкретной саги акта.
func (c *Client) CompensateWorkReport(ctx context.Context, reportID, fileID, actor uuid.UUID, roles []string) error {
	ctx = metadata.AppendToOutgoingContext(c.linkContext(ctx), "x-compensate-work-report-id", reportID.String())
	_, err := c.api.DeleteFile(ctx, &filev1.DeleteFileRequest{
		FileId:      fileID.String(),
		ActorUserId: actor.String(),
		ActorRoles:  roles,
	})

	if status.Code(err) == codes.NotFound {
		return nil
	}

	return err
}

func (c *Client) DownloadImages(ctx context.Context, reportID uuid.UUID, ids []uuid.UUID, actor uuid.UUID, roles []string) ([]models.EmbeddedImage, error) {
	if reportID == uuid.Nil {
		return nil, fmt.Errorf("missing work report ID")
	}

	// При повторной обработке вложения уже могут быть привязаны к этому акту.
	md, _ := metadata.FromOutgoingContext(c.linkContext(ctx))
	md.Set("x-authorized-work-report-id", reportID.String())
	return c.downloadImages(metadata.NewOutgoingContext(ctx, md), ids, actor, roles, models.MaxCompletionPhotoBytes)
}

// downloadImages списывает фактически прочитанные байты, даже если размер в метаданных меньше.
func (c *Client) downloadImages(ctx context.Context, ids []uuid.UUID, actor uuid.UUID, roles []string, remaining int64) ([]models.EmbeddedImage, error) {
	result := make([]models.EmbeddedImage, 0, len(ids))

	for _, id := range ids {
		item, err := c.api.GetDownloadURL(ctx, &filev1.GetDownloadURLRequest{
			FileId:      id.String(),
			ActorUserId: actor.String(),
			ActorRoles:  roles,
		})

		if err != nil {
			return nil, err
		}

		file := item.GetFile()

		if file == nil {
			return nil, fmt.Errorf("attachment %s has no metadata", id)
		}

		if !strings.HasPrefix(strings.ToLower(file.GetContentType()), "image/") {
			continue
		}

		if file.GetSize() > remaining {
			return nil, fmt.Errorf("%w: недостаточно остатка для фотоматериалов (%d байт)", models.ErrCompletionBudget, remaining)
		}

		target := c.internalURL(item.GetDownloadUrl())
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)

		if err != nil {
			return nil, err
		}

		if original, parseErr := url.Parse(item.GetDownloadUrl()); parseErr == nil {
			request.Host = original.Host
		}

		data, err := c.downloadPhoto(request, remaining)

		if err != nil {
			return nil, err
		}

		remaining -= int64(len(data))
		result = append(result, models.EmbeddedImage{
			Name:        file.GetName(),
			ContentType: file.GetContentType(),
			Data:        data,
		})
	}

	return result, nil
}

// downloadPhoto закрывает ответ и не доверяет Content-Length для потоков без указанного размера.
func (c *Client) downloadPhoto(request *http.Request, remaining int64) (data []byte, err error) {
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}

	defer func() {
		if closeErr := response.Body.Close(); err == nil && closeErr != nil {
			data, err = nil, closeErr
		}
	}()

	if response.StatusCode/100 != 2 {
		return nil, fmt.Errorf("file download returned %s", response.Status)
	}

	if response.ContentLength > remaining {
		return nil, fmt.Errorf("%w: недостаточно остатка для фотоматериалов (%d байт)", models.ErrCompletionBudget, remaining)
	}

	data, err = io.ReadAll(io.LimitReader(response.Body, remaining+1))
	if err != nil {
		return nil, err
	}

	if int64(len(data)) > remaining {
		return nil, fmt.Errorf("%w: недостаточно остатка для фотоматериалов (%d байт)", models.ErrCompletionBudget, remaining)
	}

	return data, nil
}

func (c *Client) Download(ctx context.Context, id, actor uuid.UUID, roles []string) (string, time.Time, error) {
	// Report уже проверил доступ к завершённому экспорту и взял FileID из своей записи.
	md, _ := metadata.FromOutgoingContext(c.linkContext(ctx))
	md.Set("x-authorized-export-file-id", id.String())
	x, e := c.api.GetDownloadURL(metadata.NewOutgoingContext(ctx, md), &filev1.GetDownloadURLRequest{
		FileId:      id.String(),
		ActorUserId: actor.String(),
		ActorRoles:  roles,
	})

	if e != nil {
		return "", time.Time{}, e
	}

	return x.DownloadUrl, x.ExpiresAt.AsTime(), nil
}

func (c *Client) internalURL(raw string) string {

	if c.internalEndpoint == "" {
		return raw
	}

	u, e := url.Parse(raw)
	base, e2 := url.Parse(c.internalEndpoint)

	if e == nil && e2 == nil {
		u.Scheme = base.Scheme
		u.Host = base.Host
		return u.String()
	}

	return raw
}
