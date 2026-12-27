package handler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"ticket/pkg"

	"go.uber.org/zap"

	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"ticket/models"
	"ticket/src/core/service"
)

// setDispatchKinds передаёт роль каждой карточки одним байтом в порядке ответа.
// Заголовок обеспечивает совместимость до добавления поля во внешний protobuf.
func setDispatchKinds(ctx context.Context, tickets []*models.Ticket) {
	if len(tickets) == 0 || len(tickets) > 1000 || grpc.ServerTransportStreamFromContext(ctx) == nil {
		return
	}

	kinds := make([]byte, len(tickets))
	for i, t := range tickets {
		kinds[i] = 'L'
		if t == nil {
			continue
		}
		switch t.DispatchKind {
		case models.DispatchReport:
			kinds[i] = 'R'
		case models.DispatchWorkPart:
			kinds[i] = 'W'
		case models.DispatchIncidentWork:
			kinds[i] = 'I'
		case models.DispatchSummary:
			kinds[i] = 'S'
		}
	}

	_ = grpc.SetHeader(ctx, metadata.Pairs("x-ticket-dispatch-kinds", string(kinds)))
}

type TicketHandler struct {
	ticketv1.UnimplementedTicketServiceServer
	service *service.Service
	logger  *zap.Logger
}

// NewTicketHandler создаёт gRPC-обработчик заявок с сервисом и журналом запросов.
func NewTicketHandler(service *service.Service, logger *zap.Logger) *TicketHandler {
	return &TicketHandler{service: service, logger: logger}
}

type actorContext struct {
	UserID       *uuid.UUID
	BrigadeID    *uuid.UUID
	DepartmentID *uuid.UUID
	Roles        []string
}

// SubmitTicketFeedback разбирает UUID заявки и требует UUID пользователя из метаданных,
// затем передаёт оценку, решение проблемы и комментарий сервису. Отсутствие пользователя
// даёт PermissionDenied; остальные проверки доступа выполняются в сервисе.
func (t *TicketHandler) SubmitTicketFeedback(ctx context.Context, req *ticketv1.SubmitTicketFeedbackRequest) (*ticketv1.SubmitTicketFeedbackResponse, error) {
	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		return nil, ticketStatusError("SubmitTicketFeedback", fmt.Errorf("%w: invalid ticket_id", models.ErrValidation))
	}

	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("SubmitTicketFeedback", models.ErrPermissionDenied)
	}

	feedback, err := t.service.SubmitTicketFeedback(ctx, &models.SubmitTicketFeedbackInput{
		TicketID: ticketID, UserID: *actor.UserID, Rating: req.GetRating(),
		ProblemResolved: req.GetProblemResolved(), Comment: req.GetComment(),
	})

	if err != nil {
		return nil, ticketStatusError("SubmitTicketFeedback", err)
	}

	return &ticketv1.SubmitTicketFeedbackResponse{Feedback: toProtoFeedback(feedback)}, nil
}

// GetTicketFeedback разбирает UUID заявки и требует пользователя из метаданных;
// передаёт сервису его ID и признак роли admin или dispatcher для проверки доступа.
func (t *TicketHandler) GetTicketFeedback(ctx context.Context, req *ticketv1.GetTicketFeedbackRequest) (*ticketv1.GetTicketFeedbackResponse, error) {
	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		return nil, ticketStatusError("GetTicketFeedback", fmt.Errorf("%w: invalid ticket_id", models.ErrValidation))
	}

	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("GetTicketFeedback", models.ErrPermissionDenied)
	}

	privileged := containsRole(actor.Roles, "admin") || containsRole(actor.Roles, "dispatcher")
	feedback, err := t.service.GetTicketFeedback(ctx, &models.GetTicketFeedbackInput{
		TicketID: ticketID, ActorID: *actor.UserID, Privileged: privileged,
	})

	if err != nil {
		return nil, ticketStatusError("GetTicketFeedback", err)
	}

	return &ticketv1.GetTicketFeedbackResponse{Feedback: toProtoFeedback(feedback)}, nil
}

// toProtoFeedback преобразует ненулевой отзыв с оценкой, комментарием,
// признаком решения проблемы и датами в protobuf.
func toProtoFeedback(value *models.TicketFeedback) *ticketv1.TicketFeedback {
	return &ticketv1.TicketFeedback{
		TicketId: value.TicketID.String(), UserId: value.UserID.String(), Rating: value.Rating,
		ProblemResolved: value.ProblemResolved, Comment: value.Comment,
		CreatedAt: ToProtoTimestamp(value.CreatedAt), UpdatedAt: ToProtoTimestamp(value.UpdatedAt),
	}
}

// CreateWorkReport проверяет UUID заявки, автора и файлов и разрешает запрос
// самому автору либо admin или dispatcher при наличии пользователя в метаданных.
// Передаёт сервису отчёт, контекст доступа, ключ идемпотентности и данные завершения.
func (t *TicketHandler) CreateWorkReport(ctx context.Context, req *ticketv1.CreateWorkReportRequest) (*ticketv1.CreateWorkReportResponse, error) {
	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		return nil, ticketStatusError("CreateWorkReport", fmt.Errorf("%w: invalid ticket_id", models.ErrValidation))
	}

	authorID, err := uuid.Parse(req.GetAuthorUserId())

	if err != nil {
		return nil, ticketStatusError("CreateWorkReport", fmt.Errorf("%w: invalid author_user_id", models.ErrValidation))
	}

	fileIDs := make([]uuid.UUID, 0, len(req.GetFileIds()))
	for _, raw := range req.GetFileIds() {
		id, parseErr := uuid.Parse(raw)

		if parseErr != nil {
			return nil, ticketStatusError("CreateWorkReport", fmt.Errorf("%w: invalid file_id", models.ErrValidation))
		}

		fileIDs = append(fileIDs, id)
	}
	actor := actorFromContext(ctx)

	if actor.UserID == nil || (*actor.UserID != authorID && !containsRole(actor.Roles, "admin") && !containsRole(actor.Roles, "dispatcher")) {
		return nil, ticketStatusError("CreateWorkReport", models.ErrPermissionDenied)
	}

	var completion *models.CompletionReportInput

	if req.GetCompletion() != nil {
		completion = &models.CompletionReportInput{
			RequestedBy: req.GetCompletion().GetRequestedBy(),
			ActorRoles:  req.GetCompletion().GetActorRoles(),
			OpenedBy:    req.GetCompletion().GetOpenedBy(),
			Brigade: models.CompletionBrigadeInput{
				ID:   req.GetCompletion().GetBrigade().GetId(),
				Name: req.GetCompletion().GetBrigade().GetName(),
			},
		}
		for _, member := range req.GetCompletion().GetBrigade().GetMembers() {
			completion.Brigade.Members = append(completion.Brigade.Members, models.CompletionBrigadeMemberInput{UserID: member.GetUserId(), FullName: member.GetFullName(), Role: member.GetRole()})
		}
	}

	report, err := t.service.CreateWorkReport(ctx, &models.CreateWorkReportInput{
		TicketID:          ticketID,
		AuthorUserID:      authorID,
		Description:       req.GetDescription(),
		FileIDs:           fileIDs,
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
		IdempotencyKey:    req.GetIdempotencyKey(),
		Completion:        completion,
	})

	if err != nil {
		return nil, ticketStatusError("CreateWorkReport", err)
	}

	return &ticketv1.CreateWorkReportResponse{Report: toProtoWorkReport(report)}, nil
}

// ListWorkReports разбирает UUID заявки, требует пользователя из метаданных
// и передаёт проверку доступа по бригаде, ведомству и ролям сервису.
func (t *TicketHandler) ListWorkReports(ctx context.Context, req *ticketv1.ListWorkReportsRequest) (*ticketv1.ListWorkReportsResponse, error) {
	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		return nil, ticketStatusError("ListWorkReports", fmt.Errorf("%w: invalid ticket_id", models.ErrValidation))
	}

	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("ListWorkReports", models.ErrPermissionDenied)
	}

	reports, err := t.service.ListWorkReports(ctx, ticketID, *actor.UserID, actor.BrigadeID, actor.DepartmentID, actor.Roles)

	if err != nil {
		return nil, ticketStatusError("ListWorkReports", err)
	}

	result := make([]*ticketv1.WorkReport, 0, len(reports))
	for _, report := range reports {
		result = append(result, toProtoWorkReport(report))
	}
	return &ticketv1.ListWorkReportsResponse{Reports: result}, nil
}

// containsRole проверяет точное наличие wanted без нормализации регистра и пробелов.
func containsRole(roles []string, wanted string) bool {
	for _, role := range roles {

		if role == wanted {
			return true
		}

	}
	return false
}

// toProtoWorkReport преобразует отчёт и UUID файлов в protobuf; nil сохраняет
// как nil, отсутствующий файл завершения даёт пустую строку.
func toProtoWorkReport(report *models.WorkReport) *ticketv1.WorkReport {

	if report == nil {
		return nil
	}

	files := make([]string, 0, len(report.FileIDs))
	for _, id := range report.FileIDs {
		files = append(files, id.String())
	}
	fileID := ""

	if report.CompletionFileID != nil {
		fileID = report.CompletionFileID.String()
	}

	return &ticketv1.WorkReport{
		Id:               report.ID.String(),
		TicketId:         report.TicketID.String(),
		AuthorUserId:     report.AuthorUserID.String(),
		Description:      report.Description,
		FileIds:          files,
		CreatedAt:        ToProtoTimestamp(report.CreatedAt),
		UpdatedAt:        ToProtoTimestamp(report.UpdatedAt),
		CompletionStatus: report.CompletionStatus,
		CompletionFileId: fileID,
		CompletionError:  report.CompletionError,
	}
}

// CreateTicket проверяет UUID ведомства, категории и пользователя и наличие обеих
// координат, затем передаёт создание с контекстом пользователя сервису.
// Неверный необязательный AssetId пропускает; ошибки формата дают InvalidArgument.
func (t *TicketHandler) CreateTicket(ctx context.Context, req *ticketv1.CreateTicketRequest) (*ticketv1.CreateTicketResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "CreateTicket"),
		zap.String("user_id", req.UserId),
		zap.String("department_id", req.DepartmentId),
		zap.String("category_id", req.CategoryId),
	)

	departmentID, err := uuid.Parse(req.GetDepartmentId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CreateTicket", fmt.Errorf("%w: invalid department_id: %v", models.ErrValidation, err))
	}

	categoryID, err := uuid.Parse(req.GetCategoryId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CreateTicket", fmt.Errorf("%w: invalid category_id: %v", models.ErrValidation, err))
	}

	userID, err := uuid.Parse(req.GetUserId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CreateTicket", fmt.Errorf("%w: invalid user_id: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)

	if req.Latitude == nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
		)
		return nil, ticketStatusError("CreateTicket", fmt.Errorf("%w: latitude is required", models.ErrValidation))
	}

	if req.Longitude == nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
		)
		return nil, ticketStatusError("CreateTicket", fmt.Errorf("%w: longitude is required", models.ErrValidation))
	}

	in := &models.CreateTicketInput{
		DepartmentID: departmentID,
		CategoryID:   categoryID,
		UserID:       userID,
		Title:        req.GetTitle(),
		Description:  req.GetDescription(),
		Priority:     FromProtoPriority(req.GetPriority()),
		Address:      req.GetAddress(),
		Latitude:     req.GetLatitude(),
		Longitude:    req.GetLongitude(),
		ActorUserID:  actor.UserID,
		ActorRoles:   actor.Roles,
		AssetID:      optionalParsedUUID(req.AssetId),
	}

	res, err := t.service.CreateTicket(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateTicket"),
			zap.String("user_id", req.UserId),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CreateTicket", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "CreateTicket"),
		zap.String("user_id", req.UserId),
		zap.String("ticket_id", res.Ticket.ID.String()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.CreateTicketResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// GetTicket разбирает UUID заявки и передаёт пользователя, бригаду, ведомство
// и роли из метаданных сервису для проверки доступа; возвращает заявку в protobuf.
func (t *TicketHandler) GetTicket(ctx context.Context, req *ticketv1.GetTicketRequest) (*ticketv1.GetTicketResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "GetTicket"),
		zap.String("ticket_id", req.GetTicketId()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetTicket", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.GetTicketInput{
		TicketID:          ticketID,
		ActorUserID:       actor.UserID,
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.GetTicket(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetTicket", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "GetTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("status", string(res.Ticket.Status)),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	setDispatchKinds(ctx, []*models.Ticket{res.Ticket})

	// Передаём только публичный статус ремонта, не атрибуты чужого сообщения.
	if res.WorkStatus != "" && grpc.ServerTransportStreamFromContext(ctx) != nil {
		_ = grpc.SetHeader(ctx, metadata.Pairs("x-ticket-work-status", string(res.WorkStatus)))
	}

	return &ticketv1.GetTicketResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// ListTickets проверяет необязательные UUID фильтров, преобразует даты, сортировку
// и пагинацию и передаёт контекст доступа сервису. UNSPECIFIED-статус и приоритет
// пропускает; возвращает страницу заявок с общим счётчиком.
func (t *TicketHandler) ListTickets(ctx context.Context, req *ticketv1.ListTicketsRequest) (*ticketv1.ListTicketsResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "ListTickets"),
		zap.String("department_id", req.GetDepartmentId()),
		zap.String("user_id", req.GetUserId()),
		zap.String("brigade_id", req.GetBrigadeId()),
		zap.String("category_id", req.GetCategoryId()),
	)

	departmentID, err := parseOptionalUUIDPtr(req.DepartmentId, "department_id")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListTickets"),
			zap.String("department_id", req.GetDepartmentId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListTickets", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	userID, err := parseOptionalUUIDPtr(req.UserId, "user_id")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListTickets"),
			zap.String("user_id", req.GetUserId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListTickets", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	brigadeID, err := parseOptionalUUIDPtr(req.BrigadeId, "brigade_id")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListTickets"),
			zap.String("brigade_id", req.GetBrigadeId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListTickets", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	categoryID, err := parseOptionalUUIDPtr(req.CategoryId, "category_id")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListTickets"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListTickets", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	var ticketStatus *models.TicketStatus

	if req.Status != nil && req.GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_UNSPECIFIED {
		v := FromProtoStatus(req.GetStatus())
		ticketStatus = &v
	}

	var priority *models.TicketPriority

	if req.Priority != nil && req.GetPriority() != ticketv1.TicketPriority_TICKET_PRIORITY_UNSPECIFIED {
		v := FromProtoPriority(req.GetPriority())
		priority = &v
	}

	actor := actorFromContext(ctx)
	in := &models.ListTicketsInput{
		DepartmentID:      departmentID,
		UserID:            userID,
		BrigadeID:         brigadeID,
		CategoryID:        categoryID,
		Status:            ticketStatus,
		Priority:          priority,
		CreatedFrom:       FromProtoTimestamp(req.GetCreatedFrom()),
		CreatedTo:         FromProtoTimestamp(req.GetCreatedTo()),
		Limit:             req.GetLimit(),
		Offset:            req.GetOffset(),
		SortBy:            FromProtoSortBy(req.GetSortBy()),
		SortOrder:         FromProtoSortOrder(req.GetSortOrder()),
		ActorUserID:       actor.UserID,
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.ListTickets(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListTickets"),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListTickets", err)
	}

	tickets := make([]*ticketv1.Ticket, 0, len(res.Tickets))
	for _, ticket := range res.Tickets {
		tickets = append(tickets, ToProtoTicket(ticket))
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "ListTickets"),
		zap.Int("count", len(tickets)),
		zap.Int64("total", res.Total),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	setDispatchKinds(ctx, res.Tickets)
	return &ticketv1.ListTicketsResponse{
		Tickets: tickets,
		Total:   res.Total,
	}, nil
}

// UpdateTicket проверяет UUID заявки и заданных категории, автора и объекта,
// сохраняет необязательность полей и координат и передаёт обновление сервису
// с бригадой, ведомством и ролями из метаданных.
func (t *TicketHandler) UpdateTicket(ctx context.Context, req *ticketv1.UpdateTicketRequest) (*ticketv1.UpdateTicketResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "UpdateTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("updated_by", req.GetUpdatedBy()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateTicket", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	categoryID, err := parseOptionalUUIDPtr(req.CategoryId, "category_id")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateTicket"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateTicket", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	updatedBy, err := parseOptionalUUID(req.GetUpdatedBy(), "updated_by")

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateTicket"),
			zap.String("updated_by", req.GetUpdatedBy()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateTicket", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	assetID, err := parseOptionalUUID(req.GetAssetId(), "asset_id")

	if err != nil {
		logger.Warn("gRPC request failed", zap.String("method", "UpdateTicket"), zap.Error(err))
		return nil, ticketStatusError("UpdateTicket", fmt.Errorf("%w: %v", models.ErrValidation, err))
	}

	var priority *models.TicketPriority

	if req.Priority != nil && req.GetPriority() != ticketv1.TicketPriority_TICKET_PRIORITY_UNSPECIFIED {
		v := FromProtoPriority(req.GetPriority())
		priority = &v
	}

	actor := actorFromContext(ctx)
	in := &models.UpdateTicketInput{
		TicketID:          ticketID,
		Title:             req.Title,
		Description:       req.Description,
		CategoryID:        categoryID,
		Priority:          priority,
		Address:           req.Address,
		UpdatedBy:         updatedBy,
		AssetID:           assetID,
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	if req.Latitude != nil {
		lat := req.GetLatitude()
		in.Latitude = &lat
	}

	if req.Longitude != nil {
		lon := req.GetLongitude()
		in.Longitude = &lon
	}

	res, err := t.service.UpdateTicket(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateTicket", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "UpdateTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.UpdateTicketResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// ChangeTicketStatus разбирает UUID заявки и автора и преобразует целевой статус;
// передаёт проверку перехода и доступа сервису с контекстом метаданных.
// Пустой комментарий заменяет на nil.
func (t *TicketHandler) ChangeTicketStatus(ctx context.Context, req *ticketv1.ChangeTicketStatusRequest) (*ticketv1.ChangeTicketStatusResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "ChangeTicketStatus"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("new_status", req.GetNewStatus().String()),
		zap.String("changed_by", req.GetChangedBy()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ChangeTicketStatus"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ChangeTicketStatus", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	changedBy, err := uuid.Parse(req.GetChangedBy())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ChangeTicketStatus"),
			zap.String("changed_by", req.GetChangedBy()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ChangeTicketStatus", fmt.Errorf("%w: invalid changed_by: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.ChangeTicketStatusInput{
		TicketID:          ticketID,
		NewStatus:         FromProtoStatus(req.GetNewStatus()),
		ChangedBy:         changedBy,
		Comment:           optionalString(req.GetComment()),
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.ChangeTicketStatus(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ChangeTicketStatus"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.String("new_status", req.GetNewStatus().String()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ChangeTicketStatus", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "ChangeTicketStatus"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("new_status", req.GetNewStatus().String()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.ChangeTicketStatusResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// AssignBrigade проверяет UUID заявки, бригады и назначающего пользователя
// и передаёт назначение с комментарием, ведомством и ролями сервису.
// Ошибки UUID даёт как InvalidArgument; ограничения назначения проверяет сервис.
func (t *TicketHandler) AssignBrigade(ctx context.Context, req *ticketv1.AssignBrigadeRequest) (*ticketv1.AssignBrigadeResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "AssignBrigade"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("brigade_id", req.GetBrigadeId()),
		zap.String("assigned_by", req.GetAssignedBy()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "AssignBrigade"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("AssignBrigade", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	brigadeID, err := uuid.Parse(req.GetBrigadeId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "AssignBrigade"),
			zap.String("brigade_id", req.GetBrigadeId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("AssignBrigade", fmt.Errorf("%w: invalid brigade_id: %v", models.ErrValidation, err))
	}

	assignedBy, err := uuid.Parse(req.GetAssignedBy())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "AssignBrigade"),
			zap.String("assigned_by", req.GetAssignedBy()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("AssignBrigade", fmt.Errorf("%w: invalid assigned_by: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.AssignBrigadeInput{
		TicketID:          ticketID,
		BrigadeID:         brigadeID,
		AssignedBy:        assignedBy,
		Comment:           optionalString(req.GetComment()),
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.AssignBrigade(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "AssignBrigade"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.String("brigade_id", req.GetBrigadeId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("AssignBrigade", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "AssignBrigade"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("brigade_id", req.GetBrigadeId()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.AssignBrigadeResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// CancelTicket разбирает UUID заявки и автора отмены и передаёт причину,
// ведомство и роли сервису; возвращает обновлённую заявку в protobuf.
func (t *TicketHandler) CancelTicket(ctx context.Context, req *ticketv1.CancelTicketRequest) (*ticketv1.CancelTicketResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "CancelTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("canceled_by", req.GetCanceledBy()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CancelTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CancelTicket", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	canceledBy, err := uuid.Parse(req.GetCanceledBy())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CancelTicket"),
			zap.String("canceled_by", req.GetCanceledBy()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CancelTicket", fmt.Errorf("%w: invalid canceled_by: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.CancelTicketInput{
		TicketID:          ticketID,
		CanceledBy:        canceledBy,
		Reason:            req.GetReason(),
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.CancelTicket(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CancelTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CancelTicket", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "CancelTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.CancelTicketResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// CompleteTicket разбирает UUID заявки и автора завершения и передаёт завершение
// с комментарием и контекстом бригады, ведомства и ролей сервису.
func (t *TicketHandler) CompleteTicket(ctx context.Context, req *ticketv1.CompleteTicketRequest) (*ticketv1.CompleteTicketResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "CompleteTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.String("completed_by", req.GetCompletedBy()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CompleteTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CompleteTicket", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	completedBy, err := uuid.Parse(req.GetCompletedBy())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CompleteTicket"),
			zap.String("completed_by", req.GetCompletedBy()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CompleteTicket", fmt.Errorf("%w: invalid completed_by: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.CompleteTicketInput{
		TicketID:          ticketID,
		CompletedBy:       completedBy,
		Comment:           optionalString(req.GetComment()),
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.CompleteTicket(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CompleteTicket"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CompleteTicket", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "CompleteTicket"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.CompleteTicketResponse{
		Ticket: ToProtoTicket(res.Ticket),
	}, nil
}

// GetTicketStatusHistory проверяет UUID заявки и передаёт пагинацию и контекст
// доступа сервису; возвращает страницу переходов статуса с общим счётчиком.
func (t *TicketHandler) GetTicketStatusHistory(ctx context.Context, req *ticketv1.GetTicketStatusHistoryRequest) (*ticketv1.GetTicketStatusHistoryResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "GetTicketStatusHistory"),
		zap.String("ticket_id", req.GetTicketId()),
	)

	ticketID, err := uuid.Parse(req.GetTicketId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetTicketStatusHistory"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetTicketStatusHistory", fmt.Errorf("%w: invalid ticket_id: %v", models.ErrValidation, err))
	}

	actor := actorFromContext(ctx)
	in := &models.GetTicketStatusHistoryInput{
		TicketID:          ticketID,
		Limit:             req.GetLimit(),
		Offset:            req.GetOffset(),
		ActorUserID:       actor.UserID,
		ActorBrigadeID:    actor.BrigadeID,
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	}

	res, err := t.service.GetTicketStatusHistory(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetTicketStatusHistory"),
			zap.String("ticket_id", req.GetTicketId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetTicketStatusHistory", err)
	}

	history := make([]*ticketv1.TicketStatusHistory, 0, len(res.History))
	for _, item := range res.History {
		history = append(history, toProtoStatusHistory(item))
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "GetTicketStatusHistory"),
		zap.String("ticket_id", req.GetTicketId()),
		zap.Int("count", len(history)),
		zap.Int64("total", res.Total),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.GetTicketStatusHistoryResponse{
		History: history,
		Total:   res.Total,
	}, nil
}

// CreateCategory передаёт код, имя, необязательное описание и роли из метаданных
// сервису создания категории; пустое описание заменяет на nil.
func (t *TicketHandler) CreateCategory(ctx context.Context, req *ticketv1.CreateCategoryRequest) (*ticketv1.CreateCategoryResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "CreateCategory"),
		zap.String("code", req.GetCode()),
		zap.String("name", req.GetName()),
	)

	in := &models.CreateCategoryInput{
		Code:        req.GetCode(),
		Name:        req.GetName(),
		Description: optionalString(req.GetDescription()),
		ActorRoles:  actorFromContext(ctx).Roles,
	}

	res, err := t.service.CreateCategory(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "CreateCategory"),
			zap.String("code", req.GetCode()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("CreateCategory", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "CreateCategory"),
		zap.String("category_id", res.Category.ID.String()),
		zap.String("code", req.GetCode()),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.CreateCategoryResponse{
		Category: toProtoCategory(res.Category),
	}, nil
}

// GetCategory разбирает UUID категории и возвращает результат сервиса в protobuf;
// неверный UUID даёт InvalidArgument, отсутствие категории — NotFound.
func (t *TicketHandler) GetCategory(ctx context.Context, req *ticketv1.GetCategoryRequest) (*ticketv1.GetCategoryResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "GetCategory"),
		zap.String("category_id", req.GetCategoryId()),
	)

	categoryID, err := uuid.Parse(req.GetCategoryId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetCategory", fmt.Errorf("%w: invalid category_id: %v", models.ErrValidation, err))
	}

	in := &models.GetCategoryInput{
		CategoryID: categoryID,
	}

	res, err := t.service.GetCategory(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "GetCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("GetCategory", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "GetCategory"),
		zap.String("category_id", req.GetCategoryId()),
		zap.String("code", res.Category.Code),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.GetCategoryResponse{
		Category: toProtoCategory(res.Category),
	}, nil
}

// ListCategories передаёт фильтр активности и пагинацию сервису и возвращает
// страницу категорий с общим счётчиком без самостоятельной проверки ролей.
func (t *TicketHandler) ListCategories(ctx context.Context, req *ticketv1.ListCategoriesRequest) (*ticketv1.ListCategoriesResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "ListCategories"),
		zap.Bool("only_active", req.GetOnlyActive()),
	)

	in := &models.ListCategoriesInput{
		OnlyActive: req.GetOnlyActive(),
		Limit:      req.GetLimit(),
		Offset:     req.GetOffset(),
	}

	res, err := t.service.ListCategories(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "ListCategories"),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("ListCategories", err)
	}

	categories := make([]*ticketv1.TicketCategory, 0, len(res.Categories))
	for _, category := range res.Categories {
		categories = append(categories, toProtoCategory(category))
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "ListCategories"),
		zap.Int("count", len(categories)),
		zap.Int64("total", res.Total),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.ListCategoriesResponse{
		Categories: categories,
		Total:      res.Total,
	}, nil
}

// UpdateCategory разбирает UUID, сохраняет необязательность имени и описания
// и передаёт роли сервису. Активность включает в изменение только при наличии
// поля is_active по protobuf reflection.
func (t *TicketHandler) UpdateCategory(ctx context.Context, req *ticketv1.UpdateCategoryRequest) (*ticketv1.UpdateCategoryResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "UpdateCategory"),
		zap.String("category_id", req.GetCategoryId()),
		zap.String("name", req.GetName()),
	)

	categoryID, err := uuid.Parse(req.GetCategoryId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateCategory", fmt.Errorf("%w: invalid category_id: %v", models.ErrValidation, err))
	}

	in := &models.UpdateCategoryInput{
		CategoryID:  categoryID,
		Name:        req.Name,
		Description: req.Description,
		ActorRoles:  actorFromContext(ctx).Roles,
	}

	if protoHasField(req, "is_active") {
		isActive := req.GetIsActive()
		in.IsActive = &isActive
	}

	res, err := t.service.UpdateCategory(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "UpdateCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("UpdateCategory", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "UpdateCategory"),
		zap.String("category_id", req.GetCategoryId()),
		zap.String("code", res.Category.Code),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.UpdateCategoryResponse{
		Category: toProtoCategory(res.Category),
	}, nil
}

// DeleteCategory разбирает UUID и передаёт удаление с ролями из метаданных сервису;
// возвращает категорию из результата, ошибки преобразует через ticketStatusError.
func (t *TicketHandler) DeleteCategory(ctx context.Context, req *ticketv1.DeleteCategoryRequest) (*ticketv1.DeleteCategoryResponse, error) {
	start := time.Now()
	logger := t.logger.With(pkg.RequestIDField(ctx))

	logger.Info("gRPC request received",
		zap.String("method", "DeleteCategory"),
		zap.String("category_id", req.GetCategoryId()),
	)

	categoryID, err := uuid.Parse(req.GetCategoryId())

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "DeleteCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("DeleteCategory", fmt.Errorf("%w: invalid category_id: %v", models.ErrValidation, err))
	}

	in := &models.DeleteCategoryInput{
		CategoryID: categoryID,
		ActorRoles: actorFromContext(ctx).Roles,
	}

	res, err := t.service.DeleteCategory(ctx, in)

	if err != nil {
		logger.Warn("gRPC request failed",
			zap.String("method", "DeleteCategory"),
			zap.String("category_id", req.GetCategoryId()),
			zap.Int64("duration", time.Since(start).Milliseconds()),
			zap.Error(err),
		)
		return nil, ticketStatusError("DeleteCategory", err)
	}

	logger.Info("gRPC request succeeded",
		zap.String("method", "DeleteCategory"),
		zap.String("category_id", req.GetCategoryId()),
		zap.String("code", res.Category.Code),
		zap.Int64("duration", time.Since(start).Milliseconds()),
	)

	return &ticketv1.DeleteCategoryResponse{
		Category: toProtoCategory(res.Category),
	}, nil
}

// CreateRequest требует пользователя из метаданных и проверяет UUID ведомства,
// категории, автора и необязательного объекта. Создание от чужого имени разрешает
// только admin или dispatcher; возвращает обращение, инцидент и признак совпадения.
func (t *TicketHandler) CreateRequest(
	ctx context.Context,
	req *ticketv1.CreateRequestRequest,
) (*ticketv1.CreateRequestResponse, error) {
	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("CreateRequest", models.ErrPermissionDenied)
	}

	departmentID, err := parseRequestUUID(req.GetDepartmentId(), "department_id")

	if err != nil {
		return nil, ticketStatusError("CreateRequest", err)
	}

	categoryID, err := parseRequestUUID(req.GetCategoryId(), "category_id")

	if err != nil {
		return nil, ticketStatusError("CreateRequest", err)
	}

	userID, err := parseRequestUUID(req.GetUserId(), "user_id")

	if err != nil {
		return nil, ticketStatusError("CreateRequest", err)
	}

	isAdmin := containsRole(actor.Roles, "admin")
	managesDepartment := isAdmin || (containsRole(actor.Roles, "dispatcher") && actor.DepartmentID != nil && *actor.DepartmentID == departmentID)

	if userID != *actor.UserID && !managesDepartment {
		return nil, ticketStatusError("CreateRequest", models.ErrPermissionDenied)
	}

	assetID, err := parseOptionalRequestUUID(req.AssetId, "asset_id")

	if err != nil {
		return nil, ticketStatusError("CreateRequest", err)
	}

	intake := metadata.ValueFromIncomingContext(ctx, "x-ticket-intake-kind")
	kind := ""
	if len(intake) > 0 {
		kind = intake[0]
	}

	if kind != "" && kind != "REPORT" && kind != "WORK_PART" {
		return nil, ticketStatusError("CreateRequest", models.ErrValidation)
	}

	if kind == "WORK_PART" && !managesDepartment {
		return nil, ticketStatusError("CreateRequest", models.ErrPermissionDenied)
	}

	result, err := t.service.CreateRequest(ctx, &models.CreateRequestInput{
		ActorUserID:  actor.UserID,
		IntakeKind:   kind,
		ReportOnly:   kind == "REPORT" || !managesDepartment,
		DepartmentID: departmentID,
		CategoryID:   categoryID,
		UserID:       userID,
		Title:        req.GetTitle(),
		Description:  req.GetDescription(),
		Priority:     FromProtoPriority(req.GetPriority()),
		Address:      req.GetAddress(),
		Latitude:     req.GetLatitude(),
		Longitude:    req.GetLongitude(),
		AssetID:      assetID,
	})

	if err != nil {
		return nil, ticketStatusError("CreateRequest", err)
	}

	setDispatchKinds(ctx, []*models.Ticket{result.Request, result.Incident})
	return &ticketv1.CreateRequestResponse{
		Request:          ToProtoTicket(result.Request),
		Incident:         ToProtoTicket(result.Incident),
		DuplicateMatched: result.DuplicateMatched,
	}, nil
}

// AttachRequest требует пользователя из метаданных и проверяет UUID инцидента
// и обращения; передаёт привязку с автором, причиной, ведомством и ролями сервису.
func (t *TicketHandler) AttachRequest(
	ctx context.Context,
	req *ticketv1.AttachRequestRequest,
) (*ticketv1.AttachRequestResponse, error) {
	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("AttachRequest", models.ErrPermissionDenied)
	}

	incidentID, err := parseRequestUUID(req.GetIncidentId(), "incident_id")

	if err != nil {
		return nil, ticketStatusError("AttachRequest", err)
	}

	requestID, err := parseRequestUUID(req.GetRequestId(), "request_id")

	if err != nil {
		return nil, ticketStatusError("AttachRequest", err)
	}

	request, err := t.service.AttachRequest(ctx, &models.AttachRequestInput{
		IncidentID:        incidentID,
		RequestID:         requestID,
		ChangedBy:         *actor.UserID,
		Reason:            req.GetReason(),
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	})

	if err != nil {
		return nil, ticketStatusError("AttachRequest", err)
	}

	return &ticketv1.AttachRequestResponse{Request: ToProtoTicket(request)}, nil
}

// DetachRequest требует пользователя из метаданных, разбирает UUID обращения
// и передаёт отвязку с причиной и контекстом доступа сервису.
func (t *TicketHandler) DetachRequest(
	ctx context.Context,
	req *ticketv1.DetachRequestRequest,
) (*ticketv1.DetachRequestResponse, error) {
	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("DetachRequest", models.ErrPermissionDenied)
	}

	requestID, err := parseRequestUUID(req.GetRequestId(), "request_id")

	if err != nil {
		return nil, ticketStatusError("DetachRequest", err)
	}

	request, err := t.service.DetachRequest(ctx, &models.DetachRequestInput{
		RequestID:         requestID,
		ChangedBy:         *actor.UserID,
		Reason:            req.GetReason(),
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	})

	if err != nil {
		return nil, ticketStatusError("DetachRequest", err)
	}

	return &ticketv1.DetachRequestResponse{Request: ToProtoTicket(request)}, nil
}

// ListIncidentRequests требует пользователя из метаданных и UUID инцидента;
// передаёт проверку доступа по ведомству и ролям сервису и возвращает страницу
// связанных обращений с общим счётчиком.
func (t *TicketHandler) ListIncidentRequests(
	ctx context.Context,
	req *ticketv1.ListIncidentRequestsRequest,
) (*ticketv1.ListIncidentRequestsResponse, error) {
	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("ListIncidentRequests", models.ErrPermissionDenied)
	}

	incidentID, err := parseRequestUUID(req.GetIncidentId(), "incident_id")

	if err != nil {
		return nil, ticketStatusError("ListIncidentRequests", err)
	}

	requests, total, err := t.service.ListIncidentRequests(ctx, &models.ListIncidentRequestsInput{
		IncidentID:        incidentID,
		Limit:             req.GetLimit(),
		Offset:            req.GetOffset(),
		ActorDepartmentID: actor.DepartmentID,
		ActorRoles:        actor.Roles,
	})

	if err != nil {
		return nil, ticketStatusError("ListIncidentRequests", err)
	}

	response := make([]*ticketv1.Ticket, 0, len(requests))

	for _, request := range requests {
		response = append(response, ToProtoTicket(request))
	}

	setDispatchKinds(ctx, requests)
	return &ticketv1.ListIncidentRequestsResponse{
		Requests: response,
		Total:    total,
	}, nil
}

// RegisterIntegration требует пользователя из метаданных и проверяет необязательный
// UUID разрешённого ведомства; передаёт создание с ролями сервису и возвращает
// данные интеграции вместе с выданным секретом.
func (t *TicketHandler) RegisterIntegration(
	ctx context.Context,
	req *ticketv1.RegisterIntegrationRequest,
) (*ticketv1.RegisterIntegrationResponse, error) {
	actor := actorFromContext(ctx)

	if actor.UserID == nil {
		return nil, ticketStatusError("RegisterIntegration", models.ErrPermissionDenied)
	}

	allowedDepartmentID, err := parseOptionalRequestUUID(req.AllowedDepartmentId, "allowed_department_id")

	if err != nil {
		return nil, ticketStatusError("RegisterIntegration", err)
	}

	result, err := t.service.RegisterIntegration(ctx, &models.RegisterIntegrationInput{
		Name:                req.GetName(),
		ClientID:            req.GetClientId(),
		AllowedDepartmentID: allowedDepartmentID,
		CreatedBy:           *actor.UserID,
		ActorRoles:          actor.Roles,
	})

	if err != nil {
		return nil, ticketStatusError("RegisterIntegration", err)
	}

	return &ticketv1.RegisterIntegrationResponse{
		Integration: toProtoTicketIntegration(result.Integration),
		Secret:      result.Secret,
	}, nil
}

// ListIntegrations передаёт пагинацию и роли из метаданных сервису для проверки
// доступа и возвращает страницу интеграций с общим счётчиком без самих секретов.
func (t *TicketHandler) ListIntegrations(
	ctx context.Context,
	req *ticketv1.ListIntegrationsRequest,
) (*ticketv1.ListIntegrationsResponse, error) {
	actor := actorFromContext(ctx)
	result, err := t.service.ListIntegrations(ctx, &models.ListIntegrationsInput{
		Limit:      req.GetLimit(),
		Offset:     req.GetOffset(),
		ActorRoles: actor.Roles,
	})
	if err != nil {
		return nil, ticketStatusError("ListIntegrations", err)
	}

	integrations := make([]*ticketv1.TicketIntegration, 0, len(result.Integrations))
	for _, integration := range result.Integrations {
		integrations = append(integrations, toProtoTicketIntegration(integration))
	}

	return &ticketv1.ListIntegrationsResponse{
		Integrations: integrations,
		Total:        result.Total,
	}, nil
}

// SetIntegrationActive разбирает UUID интеграции и передаёт флаг активности
// с ролями из метаданных сервису; возвращает обновлённые данные в protobuf.
func (t *TicketHandler) SetIntegrationActive(
	ctx context.Context,
	req *ticketv1.SetIntegrationActiveRequest,
) (*ticketv1.SetIntegrationActiveResponse, error) {
	integrationID, err := parseRequestUUID(req.GetIntegrationId(), "integration_id")
	if err != nil {
		return nil, ticketStatusError("SetIntegrationActive", err)
	}

	integration, err := t.service.SetIntegrationActive(ctx, &models.SetIntegrationActiveInput{
		IntegrationID: integrationID,
		IsActive:      req.GetIsActive(),
		ActorRoles:    actorFromContext(ctx).Roles,
	})
	if err != nil {
		return nil, ticketStatusError("SetIntegrationActive", err)
	}

	return &ticketv1.SetIntegrationActiveResponse{
		Integration: toProtoTicketIntegration(integration),
	}, nil
}

// RotateIntegrationSecret разбирает UUID интеграции и передаёт смену секрета
// с ролями из метаданных сервису; возвращает интеграцию и новый секрет.
func (t *TicketHandler) RotateIntegrationSecret(
	ctx context.Context,
	req *ticketv1.RotateIntegrationSecretRequest,
) (*ticketv1.RotateIntegrationSecretResponse, error) {
	integrationID, err := parseRequestUUID(req.GetIntegrationId(), "integration_id")
	if err != nil {
		return nil, ticketStatusError("RotateIntegrationSecret", err)
	}

	result, err := t.service.RotateIntegrationSecret(ctx, &models.RotateIntegrationSecretInput{
		IntegrationID: integrationID,
		ActorRoles:    actorFromContext(ctx).Roles,
	})
	if err != nil {
		return nil, ticketStatusError("RotateIntegrationSecret", err)
	}

	return &ticketv1.RotateIntegrationSecretResponse{
		Integration: toProtoTicketIntegration(result.Integration),
		Secret:      result.Secret,
	}, nil
}

// CreateExternalRequest проверяет UUID входных связей и передаёт обращение,
// client ID, секрет и внешний ID сервису проверки интеграции. Возвращает обращение,
// инцидент и признак совпадения; неверные учётные данные дают Unauthenticated.
func (t *TicketHandler) CreateExternalRequest(
	ctx context.Context,
	req *ticketv1.CreateExternalRequestRequest,
) (*ticketv1.CreateExternalRequestResponse, error) {
	departmentID, err := parseRequestUUID(req.GetDepartmentId(), "department_id")

	if err != nil {
		return nil, ticketStatusError("CreateExternalRequest", err)
	}

	categoryID, err := parseRequestUUID(req.GetCategoryId(), "category_id")

	if err != nil {
		return nil, ticketStatusError("CreateExternalRequest", err)
	}

	userID, err := parseRequestUUID(req.GetUserId(), "user_id")

	if err != nil {
		return nil, ticketStatusError("CreateExternalRequest", err)
	}

	assetID, err := parseOptionalRequestUUID(req.AssetId, "asset_id")

	if err != nil {
		return nil, ticketStatusError("CreateExternalRequest", err)
	}

	result, err := t.service.CreateExternalRequest(ctx, &models.CreateExternalRequestInput{
		ClientID:   req.GetClientId(),
		Secret:     req.GetSecret(),
		ExternalID: req.GetExternalId(),
		Request: models.CreateRequestInput{
			ReportOnly:   true,
			DepartmentID: departmentID,
			CategoryID:   categoryID,
			UserID:       userID,
			Title:        req.GetTitle(),
			Description:  req.GetDescription(),
			Priority:     FromProtoPriority(req.GetPriority()),
			Address:      req.GetAddress(),
			Latitude:     req.GetLatitude(),
			Longitude:    req.GetLongitude(),
			AssetID:      assetID,
		},
	})

	if err != nil {
		return nil, ticketStatusError("CreateExternalRequest", err)
	}

	return &ticketv1.CreateExternalRequestResponse{
		Request:          ToProtoTicket(result.Request),
		Incident:         ToProtoTicket(result.Incident),
		DuplicateMatched: result.DuplicateMatched,
	}, nil
}

// parseRequestUUID разбирает UUID либо возвращает uuid.Nil и ErrValidation
// с именем поля, сохраняя возможность проверки через errors.Is.
func parseRequestUUID(value string, field string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(value)

	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: invalid %s", models.ErrValidation, field)
	}

	return parsed, nil
}

// parseOptionalRequestUUID возвращает nil для nil или пустой строки;
// иначе разбирает UUID, возвращая ErrValidation при неверном формате.
func parseOptionalRequestUUID(value *string, field string) (*uuid.UUID, error) {

	if value == nil || *value == "" {
		return nil, nil
	}

	parsed, err := parseRequestUUID(*value, field)

	if err != nil {
		return nil, err
	}

	return &parsed, nil
}

// toProtoTicketIntegration преобразует интеграцию в protobuf с префиксом секрета,
// ограничением ведомства и датами, не включая сам секрет; nil сохраняет как nil.
func toProtoTicketIntegration(integration *models.TicketIntegration) *ticketv1.TicketIntegration {

	if integration == nil {
		return nil
	}

	return &ticketv1.TicketIntegration{
		Id:                  integration.ID.String(),
		Name:                integration.Name,
		ClientId:            integration.ClientID,
		SecretPrefix:        integration.SecretPrefix,
		AllowedDepartmentId: uuidStringPtr(integration.AllowedDepartmentID),
		IsActive:            integration.IsActive,
		CreatedBy:           integration.CreatedBy.String(),
		CreatedAt:           ToProtoTimestamp(integration.CreatedAt),
		UpdatedAt:           ToProtoTimestamp(integration.UpdatedAt),
		LastUsedAt:          ToProtoTimestampPtr(integration.LastUsedAt),
	}
}

// parseOptionalUUID возвращает nil для пустой строки; иначе разбирает UUID
// и добавляет имя поля к ошибке формата без обёртки ErrValidation.
func parseOptionalUUID(value string, field string) (*uuid.UUID, error) {

	if value == "" {
		return nil, nil
	}

	parsed, err := uuid.Parse(value)

	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", field, err)
	}

	return &parsed, nil
}

// parseOptionalUUIDPtr сохраняет nil и передаёт непустой указатель parseOptionalUUID;
// пустая строка также даёт nil без ошибки.
func parseOptionalUUIDPtr(value *string, field string) (*uuid.UUID, error) {

	if value == nil {
		return nil, nil
	}

	return parseOptionalUUID(*value, field)
}

// optionalString возвращает указатель на непустую строку; пустую заменяет на nil.
func optionalString(value string) *string {

	if value == "" {
		return nil
	}

	return &value
}

// optionalParsedUUID разбирает необязательный UUID; nil и неверный формат
// возвращают nil без сообщения об ошибке.
func optionalParsedUUID(value *string) *uuid.UUID {

	if value == nil {
		return nil
	}

	v, e := uuid.Parse(*value)

	if e != nil {
		return nil
	}

	return &v
}

// actorFromContext читает пользователя, бригаду, ведомство и роли из метаданных.
// Неверные UUID пропускает; роли разделяет запятыми, обрезает пробелы и удаляет
// пустые элементы, сохраняя регистр и повторы.
func actorFromContext(ctx context.Context) actorContext {
	md, ok := metadata.FromIncomingContext(ctx)

	if !ok {
		return actorContext{}
	}

	var actor actorContext

	if values := md.Get("x-actor-user-id"); len(values) > 0 && values[0] != "" {

		if parsed, err := uuid.Parse(values[0]); err == nil {
			actor.UserID = &parsed
		}

	}

	if values := md.Get("x-actor-brigade-id"); len(values) > 0 && values[0] != "" {

		if parsed, err := uuid.Parse(values[0]); err == nil {
			actor.BrigadeID = &parsed
		}

	}

	if values := md.Get("x-actor-department-id"); len(values) > 0 && values[0] != "" {
		if parsed, err := uuid.Parse(values[0]); err == nil {
			actor.DepartmentID = &parsed
		}
	}

	if values := md.Get("x-actor-roles"); len(values) > 0 {
		for _, value := range values {
			for _, role := range strings.Split(value, ",") {
				role = strings.TrimSpace(role)

				if role != "" {
					actor.Roles = append(actor.Roles, role)
				}

			}
		}
	}

	return actor
}

// protoHasField проверяет наличие поля в protobuf-сообщении через дескриптор;
// неизвестное имя поля даёт false.
func protoHasField(message interface {
	// ProtoReflect возвращает отражённое protobuf-сообщение для проверки наличия полей.
	ProtoReflect() protoreflect.Message
}, fieldName protoreflect.Name) bool {
	field := message.ProtoReflect().Descriptor().Fields().ByName(fieldName)

	if field == nil {
		return false
	}

	return message.ProtoReflect().Has(field)
}

// ticketStatusError формирует gRPC-ошибку с доменным кодом, именем метода
// и исходным текстом; предназначена для ненулевой ошибки.
func ticketStatusError(method string, err error) error {
	if errors.Is(err, models.ErrCommitUnconfirmed) {
		unknown := status.New(codes.Unknown, "result of the ticket command is unconfirmed")
		detail, detailErr := unknown.WithDetails(&errdetails.ErrorInfo{
			Domain: "ticket",
			Reason: "COMMIT_OUTCOME_UNKNOWN",
		})

		if detailErr == nil {
			return detail.Err()
		}

		return unknown.Err()
	}

	return status.Errorf(ticketErrorCode(err), "failed %s: %v", method, err)
}

// ticketErrorCode сопоставляет отмену, таймаут и доменные ошибки кодам gRPC.
// Валидация даёт InvalidArgument, конфликт идемпотентности — AlreadyExists,
// незавершённая операция — Aborted, ограничения состояния — FailedPrecondition;
// неверные учётные данные интеграции — Unauthenticated, неизвестная ошибка — Internal.
func ticketErrorCode(err error) codes.Code {

	if err == nil {
		return codes.OK
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return codes.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return codes.Canceled
	case errors.Is(err, models.ErrValidation):
		return codes.InvalidArgument
	case errors.Is(err, models.ErrNotFound):
		return codes.NotFound
	case errors.Is(err, models.ErrAlreadyExists):
		return codes.AlreadyExists
	case errors.Is(err, models.ErrIdempotencyConflict):
		return codes.AlreadyExists
	case errors.Is(err, models.ErrIdempotencyInProgress):
		return codes.Aborted
	case errors.Is(err, models.ErrIdempotencyFailed):
		return codes.FailedPrecondition
	case errors.Is(err, models.ErrPermissionDenied):
		return codes.PermissionDenied
	case errors.Is(err, models.ErrIntegrationCredentials):
		return codes.Unauthenticated
	case errors.Is(err, models.ErrIntegrationInactive),
		errors.Is(err, models.ErrInvalidTicketType),
		errors.Is(err, models.ErrInvalidTicketRelation),
		errors.Is(err, models.ErrRequestAlreadyAttached),
		errors.Is(err, models.ErrIncidentPartsIncomplete):
		return codes.FailedPrecondition
	case errors.Is(err, models.ErrDepartmentUnavailable):
		return codes.Unavailable
	case errors.Is(err, models.ErrDepartmentInactive),
		errors.Is(err, models.ErrCategoryInactive),
		errors.Is(err, models.ErrInvalidStatusTransition),
		errors.Is(err, models.ErrTicketTerminalState),
		errors.Is(err, models.ErrBrigadeBusy):
		return codes.FailedPrecondition
	default:
		return codes.Internal
	}
}

// toProtoCategory преобразует категорию с кодом, активностью и датами в protobuf;
// для nil возвращает nil.
func toProtoCategory(category *models.TicketCategory) *ticketv1.TicketCategory {

	if category == nil {
		return nil
	}

	return &ticketv1.TicketCategory{
		Id:          category.ID.String(),
		Code:        category.Code,
		Name:        category.Name,
		Description: category.Description,
		IsActive:    category.IsActive,
		CreatedAt:   ToProtoTimestamp(category.CreatedAt),
		UpdatedAt:   ToProtoTimestamp(category.UpdatedAt),
	}
}

// toProtoStatusHistory преобразует переход статуса в protobuf; отсутствующий
// прежний статус даёт UNSPECIFIED, автор и комментарий — пустые строки, nil запись — nil.
func toProtoStatusHistory(item *models.TicketStatusHistory) *ticketv1.TicketStatusHistory {

	if item == nil {
		return nil
	}

	oldStatus := ticketv1.TicketStatus_TICKET_STATUS_UNSPECIFIED

	if item.OldStatus != nil {
		oldStatus = ToProtoStatus(*item.OldStatus)
	}

	changedBy := ""

	if item.ChangedBy != nil {
		changedBy = item.ChangedBy.String()
	}

	comment := ""

	if item.Comment != nil {
		comment = *item.Comment
	}

	return &ticketv1.TicketStatusHistory{
		Id:        item.ID.String(),
		TicketId:  item.TicketID.String(),
		OldStatus: oldStatus,
		NewStatus: ToProtoStatus(item.NewStatus),
		ChangedBy: changedBy,
		Comment:   comment,
		CreatedAt: ToProtoTimestamp(item.CreatedAt),
	}
}
