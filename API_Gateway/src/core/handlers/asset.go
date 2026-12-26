package handlers

import (
	"context"
	"net/http"
	"strings"
	"time"

	"gateway/models"

	assetv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/asset/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type AssetHandler struct {
	c           assetv1.AssetServiceClient
	tickets     ticketv1.TicketServiceClient
	historyURL  string
	historyHTTP *http.Client
}

// NewAssetHandler создаёт HTTP-обработчик объектов и их истории.
func NewAssetHandler(c assetv1.AssetServiceClient, tickets ticketv1.TicketServiceClient, historyURL string) *AssetHandler {
	return &AssetHandler{
		c: c, tickets: tickets, historyURL: strings.TrimRight(historyURL, "/"),
		historyHTTP: &http.Client{Timeout: 6 * time.Second},
	}
}

// Create преобразует JSON характеристик объекта и добавляет пользователя и роли
// из контекста; вызывает Asset Service и возвращает HTTP 201 при успехе.
func (h *AssetHandler) Create(c *gin.Context) {
	var v models.CreateAssetRequest

	if !bindJSON(c, &v) {
		return
	}

	u, r := principal(c)
	q := &assetv1.CreateAssetRequest{
		ActorUserId:            u,
		ActorRoles:             r,
		ExternalId:             v.ExternalID,
		DepartmentId:           v.DepartmentID,
		Type:                   v.Type,
		Name:                   v.Name,
		Address:                v.Address,
		District:               v.District,
		Municipality:           v.Municipality,
		GeometryGeoJson:        v.GeometryGeoJSON,
		Model:                  v.Model,
		SerialNumber:           v.SerialNumber,
		InstallationYear:       v.InstallationYear,
		ServiceLifeYears:       v.ServiceLifeYears,
		Owner:                  v.Owner,
		ServiceOrganization:    v.ServiceOrganization,
		Contractor:             v.Contractor,
		InspectionIntervalDays: v.InspectionIntervalDays,
		ResponseNormMinutes:    v.ResponseNormMinutes,
		RepairNormMinutes:      v.RepairNormMinutes,
		Criticality:            v.Criticality,
	}
	x, e := h.c.CreateAsset(dispatchContext(c), q)
	dispatchResponse(c, http.StatusCreated, e, x)
}

// Get разбирает ID объекта из строки запроса и запрашивает объект у Asset Service;
// успешный ответ возвращает с HTTP 200 через dispatchResponse.
func (h *AssetHandler) Get(c *gin.Context) {
	var v models.AssetIDRequest

	if !bindQuery(c, &v) {
		return
	}

	x, e := h.c.GetAsset(dispatchContext(c), &assetv1.GetAssetRequest{
		AssetId: v.AssetID,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// Resolve ищет идентификатор из строки запроса по ID, внешнему ID или серийному номеру
// без учёта регистра, перебирая страницы Asset Service по 500 записей.
// Первое совпадение возвращает с HTTP 200, отсутствие — с HTTP 404.
func (h *AssetHandler) Resolve(c *gin.Context) {
	var v models.ResolveAssetRequest

	if !bindQuery(c, &v) {
		return
	}

	identifier := strings.TrimSpace(v.Identifier)
	const pageSize int32 = 500

	for offset := int32(0); ; offset += pageSize {
		result, err := h.c.ListAssets(dispatchContext(c), &assetv1.ListAssetsRequest{
			Limit:  pageSize,
			Offset: offset,
		})

		if err != nil {
			dispatchResponse(c, http.StatusOK, err, nil)
			return
		}

		for _, asset := range result.GetAssets() {
			idMatches := strings.EqualFold(asset.GetId(), identifier)
			externalIDMatches := strings.EqualFold(asset.GetExternalId(), identifier)
			serialNumberMatches := strings.EqualFold(asset.GetSerialNumber(), identifier)

			if idMatches || externalIDMatches || serialNumberMatches {
				c.JSON(http.StatusOK, &assetv1.AssetResponse{
					Asset: asset,
				})
				return
			}

		}

		if len(result.GetAssets()) < int(pageSize) {
			break
		}

	}

	c.JSON(http.StatusNotFound, gin.H{"error": "asset not found"})
}

// Update передаёт заданные поля объекта из JSON и пользователя с ролями
// Asset Service; при успехе возвращает HTTP 200 с ответом сервиса.
func (h *AssetHandler) Update(c *gin.Context) {
	var v models.UpdateAssetRequest

	if !bindJSON(c, &v) {
		return
	}

	u, r := principal(c)
	x, e := h.c.UpdateAsset(dispatchContext(c), &assetv1.UpdateAssetRequest{
		AssetId:         v.AssetID,
		ActorUserId:     u,
		ActorRoles:      r,
		Name:            v.Name,
		Address:         v.Address,
		GeometryGeoJson: v.GeometryGeoJSON,
		Contractor:      v.Contractor,
		Criticality:     v.Criticality,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// ChangeStatus преобразует статус без учёта регистра и передаёт изменение
// с причиной, пользователем и ролями сервису; неизвестный статус даёт нулевой enum.
func (h *AssetHandler) ChangeStatus(c *gin.Context) {
	var v models.ChangeAssetStatusRequest

	if !bindJSON(c, &v) {
		return
	}

	u, r := principal(c)
	st := assetv1.AssetStatus(assetv1.AssetStatus_value["ASSET_STATUS_"+strings.ToUpper(v.Status)])
	x, e := h.c.ChangeAssetStatus(dispatchContext(c), &assetv1.ChangeAssetStatusRequest{
		AssetId:     v.AssetID,
		Status:      st,
		ActorUserId: u,
		ActorRoles:  r,
		Reason:      v.Reason,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// List преобразует необязательные статус и риск, сохраняет фильтры ведомства,
// типа и района и передаёт пагинацию Asset Service; успех даёт HTTP 200.
func (h *AssetHandler) List(c *gin.Context) {
	var v models.ListAssetsRequest

	if !bindQuery(c, &v) {
		return
	}

	q := &assetv1.ListAssetsRequest{
		DepartmentId: v.DepartmentID,
		Type:         v.Type,
		District:     v.District,
		Limit:        v.Limit,
		Offset:       v.Offset,
	}

	if v.Status != nil {
		x := assetv1.AssetStatus(assetv1.AssetStatus_value["ASSET_STATUS_"+strings.ToUpper(*v.Status)])
		q.Status = &x
	}

	if v.RiskLevel != nil {
		x := assetv1.RiskLevel(assetv1.RiskLevel_value["RISK_LEVEL_"+strings.ToUpper(*v.RiskLevel)])
		q.RiskLevel = &x
	}

	x, e := h.c.ListAssets(dispatchContext(c), q)
	dispatchResponse(c, http.StatusOK, e, x)
}

// Nearby передаёт координаты, радиус в метрах, тип и лимит из строки запроса сервису
// поиска ближайших объектов; успешный ответ возвращает с HTTP 200.
func (h *AssetHandler) Nearby(c *gin.Context) {
	var v models.NearbyAssetsRequest

	if !bindQuery(c, &v) {
		return
	}

	x, e := h.c.FindNearbyAssets(dispatchContext(c), &assetv1.FindNearbyAssetsRequest{
		Latitude:     v.Latitude,
		Longitude:    v.Longitude,
		RadiusMeters: v.RadiusMeters,
		Type:         v.Type,
		Limit:        v.Limit,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// Incident преобразует инцидент из JSON и добавляет пользователя и роли;
// отсутствующее время заменяет текущим. Успешный ответ сервиса получает HTTP 201.
func (h *AssetHandler) Incident(c *gin.Context) {
	var v models.AssetIncidentRequest

	if !bindJSON(c, &v) {
		return
	}
	if v.TicketID != nil {
		if !actorHasRole(c, "admin") && !actorHasRole(c, "dispatcher") {
			writeAPIError(c, http.StatusForbidden, "PERMISSION_DENIED", "Недостаточно прав для записи инцидента")
			return
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		defer cancel()
		result, err := h.tickets.GetTicket(ticketActorContext(ctx, c), &ticketv1.GetTicketRequest{TicketId: *v.TicketID})
		if err != nil {
			handleGRPCError(c, err)
			return
		}
		ticket := result.GetTicket()
		if assetID := ticket.GetAssetId(); assetID != "" && !strings.EqualFold(assetID, v.AssetID) {
			writeAPIError(c, http.StatusConflict, "ASSET_MISMATCH", "Заявка связана с другим объектом")
			return
		}
		if incidentID := ticket.GetIncidentId(); incidentID != "" {
			v.TicketID = &incidentID
		}
	}

	u, r := principal(c)
	x, e := h.c.RecordIncident(dispatchContext(c), &assetv1.RecordIncidentRequest{
		AssetId:     v.AssetID,
		TicketId:    v.TicketID,
		FailureType: v.FailureType,
		Description: v.Description,
		Source:      v.Source,
		Priority:    v.Priority,
		OccurredAt:  ts(v.OccurredAt),
		ActorUserId: u,
		ActorRoles:  r,
	})
	dispatchResponse(c, http.StatusCreated, e, x)
}

// Repair преобразует ремонт и связи из JSON, подставляет текущее время при его
// отсутствии и передаёт пользователя и роли сервису; успех даёт HTTP 201.
func (h *AssetHandler) Repair(c *gin.Context) {
	var v models.AssetRepairRequest

	if !bindJSON(c, &v) {
		return
	}

	u, r := principal(c)
	x, e := h.c.CompleteRepair(dispatchContext(c), &assetv1.CompleteRepairRequest{
		AssetId:            v.AssetID,
		IncidentId:         v.IncidentID,
		TicketId:           v.TicketID,
		BrigadeId:          v.BrigadeID,
		Description:        v.Description,
		ReplacedComponents: v.ReplacedComponents,
		DurationMinutes:    v.DurationMinutes,
		CompletedAt:        ts(v.CompletedAt),
		ActorUserId:        u,
		ActorRoles:         r,
	})
	dispatchResponse(c, http.StatusCreated, e, x)
}

// Inspection преобразует осмотр из JSON, подставляет инспектора из контекста
// и текущее время при отсутствии даты; передаёт роли сервису, успех даёт HTTP 201.
func (h *AssetHandler) Inspection(c *gin.Context) {
	var v models.AssetInspectionRequest

	if !bindJSON(c, &v) {
		return
	}

	if v.PlanID != "" && v.InspectedAt == nil {
		writeAPIError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "Для осмотра по плану укажите inspected_at")
		return
	}

	ctx := dispatchContext(c)
	if v.PlanID != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-asset-maintenance-plan-id", v.PlanID)
	}

	u, r := principal(c)
	x, e := h.c.RecordInspection(ctx, &assetv1.RecordInspectionRequest{
		AssetId:         v.AssetID,
		InspectorUserId: u,
		Kind:            v.Kind,
		Result:          v.Result,
		DefectFound:     v.DefectFound,
		ConditionScore:  v.ConditionScore,
		Recommendation:  v.Recommendation,
		InspectedAt:     ts(v.InspectedAt),
		ActorRoles:      r,
	})
	dispatchResponse(c, http.StatusCreated, e, x)
}

// Prediction разбирает ID объекта из строки запроса и возвращает прогноз отказа
// Asset Service с HTTP 200 при успехе.
func (h *AssetHandler) Prediction(c *gin.Context) {
	var v models.AssetIDRequest

	if !bindQuery(c, &v) {
		return
	}

	x, e := h.c.GetFailurePrediction(dispatchContext(c), &assetv1.GetFailurePredictionRequest{
		AssetId: v.AssetID,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// CreatePlan преобразует JSON плана с интервалом в днях и датой следующего
// обслуживания и передаёт пользователя и роли сервису; успех даёт HTTP 201.
func (h *AssetHandler) CreatePlan(c *gin.Context) {
	var v models.MaintenancePlanRequest

	if !bindJSON(c, &v) {
		return
	}

	u, r := principal(c)
	x, e := h.c.CreateMaintenancePlan(dispatchContext(c), &assetv1.CreateMaintenancePlanRequest{
		AssetId:      v.AssetID,
		Kind:         v.Kind,
		IntervalDays: v.IntervalDays,
		NextDueAt:    timestamppb.New(v.NextDueAt),
		ActorUserId:  u,
		ActorRoles:   r,
	})
	dispatchResponse(c, http.StatusCreated, e, x)
}

// DuePlans передаёт необязательное ведомство, предельную дату и пагинацию
// сервису чтения планов обслуживания; успех даёт HTTP 200.
func (h *AssetHandler) DuePlans(c *gin.Context) {
	var v models.DueMaintenanceRequest

	if !bindQuery(c, &v) {
		return
	}

	x, e := h.c.ListDueMaintenance(dispatchContext(c), &assetv1.ListDueMaintenanceRequest{
		DepartmentId: v.DepartmentID,
		DueBefore:    timestamppb.New(v.DueBefore),
		Limit:        v.Limit,
		Offset:       v.Offset,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// Recalculate передаёт необязательное ведомство из JSON и роли пользователя
// сервису пересчёта риска; проверку прав выполняет сервис, успех даёт HTTP 200.
func (h *AssetHandler) Recalculate(c *gin.Context) {
	var v models.RecalculateAssetRisksRequest

	if !bindJSON(c, &v) {
		return
	}

	_, r := principal(c)
	x, e := h.c.RecalculateRisks(dispatchContext(c), &assetv1.RecalculateRisksRequest{
		DepartmentId: v.DepartmentID,
		ActorRoles:   r,
	})
	dispatchResponse(c, http.StatusOK, e, x)
}

// ts преобразует время в protobuf; для nil возвращает текущий timestamp.
func ts(v *time.Time) *timestamppb.Timestamp {

	if v == nil {
		return timestamppb.Now()
	}

	return timestamppb.New(*v)
}
