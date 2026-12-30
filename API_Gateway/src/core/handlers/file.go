package handlers

import (
	"context"
	"net/http"
	"time"

	"gateway/models"

	brigadev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/brigade/v1"
	filev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/file/v1"
	profilev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/profile/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/metadata"
)

type FileHandler struct {
	client        filev1.FileServiceClient
	tickets       ticketv1.TicketServiceClient
	profiles      profilev1.ProfileServiceClient
	brigades      brigadev1.BrigadeServiceClient
	internalToken string
}

// NewFileHandler создаёт HTTP-обработчик файлов с переданным gRPC-клиентом.
func NewFileHandler(client filev1.FileServiceClient, tickets ticketv1.TicketServiceClient, profiles profilev1.ProfileServiceClient, brigades brigadev1.BrigadeServiceClient, internalToken string) *FileHandler {
	return &FileHandler{client: client, tickets: tickets, profiles: profiles, brigades: brigades, internalToken: internalToken}
}

// CreateUpload разбирает JSON метаданных и запрашивает загрузку у File Service
// с таймаутом 5 секунд, подставляя владельца из контекста авторизации.
// При успехе возвращает HTTP 201 с файлом, URL и сроком действия.
func (h *FileHandler) CreateUpload(c *gin.Context) {
	var req models.CreateFileUploadRequest

	if !bindJSON(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	res, err := h.client.CreateUpload(ctx, &filev1.CreateUploadRequest{
		OwnerUserId: c.GetString("user_id"),
		Name:        req.Name,
		ContentType: req.ContentType,
		Size:        req.Size,
		Checksum:    req.Checksum,
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"file":       fromProtoFile(res.GetFile()),
		"upload_url": res.GetUploadUrl(),
		"expires_at": protoTime(res.GetExpiresAt()),
	})
}

// ConfirmUpload разбирает ID файла из JSON и передаёт подтверждение с пользователем
// и ролями из Gin-контекста сервису с таймаутом 5 секунд; возвращает HTTP 200 с файлом.
func (h *FileHandler) ConfirmUpload(c *gin.Context) {
	var req models.FileIDRequest

	if !bindJSON(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	res, err := h.client.ConfirmUpload(ctx, &filev1.ConfirmUploadRequest{
		FileId:      req.FileID,
		ActorUserId: c.GetString("user_id"),
		ActorRoles:  actorRoles(c),
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"file": fromProtoFile(res.GetFile())})
}

// LinkFile разбирает JSON связи файла с ресурсом и передаёт её с контекстом
// пользователя сервису с таймаутом 5 секунд; возвращает HTTP 200 с файлом.
func (h *FileHandler) LinkFile(c *gin.Context) {
	var req models.LinkFileRequest

	if !bindJSON(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	res, err := h.client.LinkFile(ctx, &filev1.LinkFileRequest{
		FileId:       req.FileID,
		ResourceType: req.ResourceType,
		ResourceId:   req.ResourceID,
		ActorUserId:  c.GetString("user_id"),
		ActorRoles:   actorRoles(c),
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"file": fromProtoFile(res.GetFile())})
}

// GetDownloadURL разбирает ID файла и передаёт пользователя и роли сервису
// с таймаутом 5 секунд; возвращает HTTP 200 с файлом, ссылкой и сроком действия.
func (h *FileHandler) GetDownloadURL(c *gin.Context) {
	var req models.FileDownloadRequest

	if !bindQuery(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	ctx, ok := h.workReportReadContext(ctx, c, req.TicketID, req.WorkReportID)
	if !ok {
		return
	}

	res, err := h.client.GetDownloadURL(ctx, &filev1.GetDownloadURLRequest{
		FileId:      req.FileID,
		ActorUserId: c.GetString("user_id"),
		ActorRoles:  actorRoles(c),
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"file":         fromProtoFile(res.GetFile()),
		"download_url": res.GetDownloadUrl(),
		"expires_at":   protoTime(res.GetExpiresAt()),
	})
}

// ListResourceFiles разбирает тип и ID ресурса и запрашивает файлы с данными
// пользователя и ролями, ограничивая RPC пятью секундами; возвращает HTTP 200 со списком.
func (h *FileHandler) ListResourceFiles(c *gin.Context) {
	var req models.ListResourceFilesRequest

	if !bindQuery(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if req.ResourceType == "work_report" || actorHasRole(c, "admin") {
		var ok bool
		ctx, ok = h.workReportReadContext(ctx, c, req.TicketID, req.ResourceID)
		if !ok {
			return
		}
	}

	res, err := h.client.ListResourceFiles(ctx, &filev1.ListResourceFilesRequest{
		ResourceType: req.ResourceType,
		ResourceId:   req.ResourceID,
		ActorUserId:  c.GetString("user_id"),
		ActorRoles:   actorRoles(c),
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	files := make([]*models.File, 0, len(res.GetFiles()))
	for _, file := range res.GetFiles() {
		files = append(files, fromProtoFile(file))
	}
	c.JSON(http.StatusOK, gin.H{"files": files})
}

// DeleteFile разбирает ID файла и передаёт удаление с пользователем и ролями
// сервису с таймаутом 5 секунд; при успехе возвращает HTTP 200 и deleted=true.
func (h *FileHandler) DeleteFile(c *gin.Context) {
	var req models.FileIDRequest

	if !bindQuery(c, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	_, err := h.client.DeleteFile(ctx, &filev1.DeleteFileRequest{
		FileId:      req.FileID,
		ActorUserId: c.GetString("user_id"),
		ActorRoles:  actorRoles(c),
	})

	if err != nil {
		handleGRPCError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// workReportReadContext разрешает один акт, только если Ticket вернул его в доступной
// текущему пользователю заявке. Клиентские идентификаторы служат для поиска, не для авторизации.
func (h *FileHandler) workReportReadContext(ctx context.Context, c *gin.Context, ticketID, reportID string) (context.Context, bool) {
	if actorHasRole(c, "admin") {
		return h.attestFileRead(ctx, c, "")
	}

	if ticketID == "" && reportID == "" {
		return ctx, true
	}

	if ticketID == "" || reportID == "" {
		writeAPIError(c, http.StatusBadRequest, "VALIDATION_ERROR", "Для доступа к акту нужны ticket_id и work_report_id")
		return ctx, false
	}

	actorCtx, ok := ticketScopeContext(ctx, c, h.profiles, h.brigades)
	if !ok {
		return ctx, false
	}

	response, err := h.tickets.ListWorkReports(actorCtx, &ticketv1.ListWorkReportsRequest{TicketId: ticketID})
	if err != nil {
		handleGRPCError(c, err)
		return ctx, false
	}

	for _, report := range response.GetReports() {
		if report.GetTicketId() != ticketID || report.GetId() != reportID {
			continue
		}

		return h.attestFileRead(ctx, c, reportID)
	}

	writeAPIError(c, http.StatusNotFound, "NOT_FOUND", "Акт по заявке не найден")
	return ctx, false
}

// attestFileRead добавляет служебное подтверждение только в RPC к File.
func (h *FileHandler) attestFileRead(ctx context.Context, c *gin.Context, reportID string) (context.Context, bool) {
	if h.internalToken == "" {
		writeAPIError(c, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Проверка доступа к файлу недоступна")
		return ctx, false
	}

	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	md.Delete("x-authorized-export-file-id")
	md.Delete("x-authorized-work-report-id")
	md.Set("x-report-link-token", h.internalToken)

	if reportID != "" {
		md.Set("x-authorized-work-report-id", reportID)
	}

	return metadata.NewOutgoingContext(ctx, md), true
}

// actorRoles возвращает roles из Gin-контекста как []string;
// отсутствующее значение или иной тип дают nil.
func actorRoles(c *gin.Context) []string {
	roles, _ := c.Get("roles")
	result, _ := roles.([]string)
	return result
}

// protoTime преобразует корректное protobuf-время в указатель time.Time;
// nil или невалидное значение даёт nil.
func protoTime(value interface {
	// AsTime возвращает представление timestamp как time.Time.
	AsTime() time.Time
	// IsValid сообщает, соответствует ли timestamp допустимому диапазону protobuf.
	IsValid() bool
}) *time.Time {

	if value == nil || !value.IsValid() {
		return nil
	}

	parsed := value.AsTime()
	return &parsed
}

// fromProtoFile преобразует файл в HTTP-модель с необязательной связью ресурса
// и датами; статус сохраняет как полное имя enum, nil файл — как nil.
func fromProtoFile(file *filev1.File) *models.File {

	if file == nil {
		return nil
	}

	return &models.File{
		ID:           file.GetId(),
		OwnerUserID:  file.GetOwnerUserId(),
		ResourceType: file.ResourceType,
		ResourceID:   file.ResourceId,
		Name:         file.GetName(),
		ContentType:  file.GetContentType(),
		Size:         file.GetSize(),
		Checksum:     file.GetChecksum(),
		Status:       file.GetStatus().String(),
		CreatedAt:    protoTime(file.GetCreatedAt()),
		UpdatedAt:    protoTime(file.GetUpdatedAt()),
	}
}
