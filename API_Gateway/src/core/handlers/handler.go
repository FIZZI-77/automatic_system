package handlers

import (
	"context"
	"gateway/models"
	"gateway/src/core/middleware"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// bindQuery использует те же имена полей и правила валидации, что и JSON-модели.
// Массивы передаются повторением параметра в URL.
func bindQuery(c *gin.Context, req any) bool {
	values, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err == nil {
		err = binding.MapFormWithTag(req, values, "json")
	}
	if err == nil {
		err = binding.Validator.ValidateStruct(req)
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse{Error: err.Error()})
		return false
	}
	return true
}

// handleGRPCError переводит gRPC-коды в HTTP-статусы и локализованный JSON ошибки,
// скрывая исходный текст. Конфликты состояния дают 409, таймаут сервиса — 504,
// недоступность — 503; неизвестная ошибка даёт 500.
func handleGRPCError(c *gin.Context, err error) {
	st, ok := status.FromError(err)

	if !ok {
		// Интерцептор повтора может вернуть обычный ctx.Err() без gRPC-статуса.
		st = status.FromContextError(err)
	}

	switch st.Code() {
	case codes.Unknown:
		for _, detail := range st.Details() {
			info, ok := detail.(*errdetails.ErrorInfo)

			if ok && info.GetDomain() == "ticket" && info.GetReason() == "COMMIT_OUTCOME_UNKNOWN" {
				writeAPIError(c, http.StatusServiceUnavailable, "COMMIT_OUTCOME_UNKNOWN", "Результат операции не подтверждён. При повторе используйте тот же ключ")
				return
			}
		}

		writeAPIError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера")
	case codes.InvalidArgument:
		writeAPIError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "Проверьте введённые данные")
	case codes.ResourceExhausted:
		writeAPIError(c, http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", "Запрос слишком большой. Уточните фильтры")
	case codes.Unauthenticated:
		writeAPIError(c, http.StatusUnauthorized, "UNAUTHENTICATED", "Необходимо войти в систему заново")
	case codes.PermissionDenied:
		writeAPIError(c, http.StatusForbidden, "PERMISSION_DENIED", "Недостаточно прав для выполнения действия")
	case codes.NotFound:
		writeAPIError(c, http.StatusNotFound, "NOT_FOUND", "Запрошенные данные не найдены")
	case codes.AlreadyExists:
		writeAPIError(c, http.StatusConflict, "ALREADY_EXISTS", "Такая запись уже существует")
	case codes.Aborted, codes.FailedPrecondition:
		writeAPIError(c, http.StatusConflict, "INVALID_STATE", "Действие невозможно в текущем состоянии")
	case codes.DeadlineExceeded:
		writeAPIError(c, http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "Сервис не успел ответить. Попробуйте ещё раз")
	case codes.Canceled:
		writeAPIError(c, http.StatusRequestTimeout, "REQUEST_CANCELED", "Запрос был отменён. Попробуйте ещё раз")
	case codes.Unavailable:
		writeAPIError(c, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Сервис временно недоступен")
	default:
		writeAPIError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера")
	}
}

// writeAPIError записывает JSON с полями code и error и заданным HTTP-статусом;
// цепочку middleware самостоятельно не прерывает.
func writeAPIError(c *gin.Context, statusCode int, code, message string) {
	c.JSON(statusCode, gin.H{"code": code, "error": message})
}

type Handler struct {
	authHandler         *AuthHandler
	ticketHandler       *TicketHandler
	departmentHandler   *DepartmentHandler
	brigadeHandler      *BrigadeHandler
	profileHandler      *ProfileHandler
	locationHandler     *LocationHandler
	routingHandler      *RoutingHandler
	dispatchHandler     *DispatchHandler
	fileHandler         *FileHandler
	slaHandler          *SLAHandler
	notificationHandler *NotificationHandler
	auditHandler        *AuditHandler
	analyticsHandler    *AnalyticsHandler
	reportHandler       *ReportHandler
	assetHandler        *AssetHandler
	authMiddleware      *middleware.AuthMiddleware
	rateLimiter         *middleware.RedisRateLimiter
	readiness           func(context.Context) error
}

// SetReadiness assigns the critical dependency check before routes are served.
func (h *Handler) SetReadiness(check func(context.Context) error) {
	h.readiness = check
}

// NewHandler объединяет HTTP-обработчики сервисов, middleware авторизации
// и ограничитель запросов для последующей регистрации маршрутов.
func NewHandler(
	authHandler *AuthHandler,
	ticketHandler *TicketHandler,
	departmentHandler *DepartmentHandler,
	brigadeHandler *BrigadeHandler,
	profileHandler *ProfileHandler,
	locationHandler *LocationHandler,
	routingHandler *RoutingHandler,
	dispatchHandler *DispatchHandler,
	fileHandler *FileHandler,
	slaHandler *SLAHandler,
	notificationHandler *NotificationHandler,
	auditHandler *AuditHandler,
	analyticsHandler *AnalyticsHandler,
	reportHandler *ReportHandler,
	assetHandler *AssetHandler,
	authMiddleware *middleware.AuthMiddleware,
	rateLimiter *middleware.RedisRateLimiter,
) *Handler {
	return &Handler{
		authHandler:         authHandler,
		ticketHandler:       ticketHandler,
		departmentHandler:   departmentHandler,
		brigadeHandler:      brigadeHandler,
		profileHandler:      profileHandler,
		locationHandler:     locationHandler,
		routingHandler:      routingHandler,
		dispatchHandler:     dispatchHandler,
		fileHandler:         fileHandler,
		slaHandler:          slaHandler,
		notificationHandler: notificationHandler,
		auditHandler:        auditHandler,
		analyticsHandler:    analyticsHandler,
		reportHandler:       reportHandler,
		assetHandler:        assetHandler,
		authMiddleware:      authMiddleware,
		rateLimiter:         rateLimiter,
	}
}

// InitRouters создаёт Gin Engine с CORS, request ID, идемпотентностью, лимитами,
// журналом и recovery и регистрирует HTTP- и WebSocket-маршруты платформы.
// Закрытые группы подключает к авторизации; публичные auth и интеграционные
// маршруты регистрирует отдельно. Настройки CORS и доверенных прокси читает из окружения.
func (h *Handler) InitRouters() *gin.Engine {
	router := gin.New()
	configureTrustedProxies(router)
	allowedOrigins := map[string]struct{}{}

	for _, origin := range strings.Split(envOrDefault("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"), ",") {

		if value := strings.TrimSpace(origin); value != "" {
			allowedOrigins[value] = struct{}{}
		}

	}

	router.Use(func(c *gin.Context) {
		origin := c.GetHeader("Origin")

		if _, allowed := allowedOrigins[origin]; allowed {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Idempotency-Key, X-Request-ID, X-Load-Test-Run-ID")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Header("Access-Control-Expose-Headers", "X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining")
			c.Header("Vary", "Origin")
		}

		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	})

	router.Use(middleware.RequestID())
	router.Use(middleware.IdempotencyKey())
	router.Use(h.rateLimiter.Middleware(middleware.RateLimitConfig{
		Name:   "global",
		Limit:  300,
		Burst:  100,
		Window: time.Minute,
		SkipFunc: func(c *gin.Context) bool {
			return c.Request.URL.Path == "/health" || c.Request.URL.Path == "/livez" || c.Request.URL.Path == "/readyz"
		},
	}))
	router.Use(middleware.RequestLogger())
	router.Use(gin.Recovery())
	registerAPIDocs(router)

	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "ok",
		})
	})
	router.GET("/livez", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "alive"})
	})
	router.GET("/readyz", func(c *gin.Context) {
		if h.readiness != nil && h.readiness(c.Request.Context()) != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unavailable"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready"})
	})

	publicAuth := router.Group("/auth")
	publicAuth.Use(h.rateLimiter.Middleware(middleware.RateLimitConfig{
		Name:   "public-auth",
		Limit:  20,
		Burst:  10,
		Window: time.Minute,
		KeyFunc: func(c *gin.Context) string {
			return c.ClientIP() + ":" + c.Request.URL.Path
		},
	}))
	{
		publicAuth.POST("/register", h.authHandler.Register)
		publicAuth.POST("/login", h.authHandler.Login)
		publicAuth.POST("/refresh", h.authHandler.Refresh)
		publicAuth.POST("/verify-email", h.authHandler.VerifyEmail)
		publicAuth.POST("/request-password-reset", h.authHandler.RequestPasswordReset)
		publicAuth.POST("/reset-password", h.authHandler.ResetPassword)
	}

	privateAuth := router.Group("/auth")
	privateAuth.Use(h.authMiddleware.Handle())
	privateAuth.Use(h.rateLimiter.Middleware(middleware.RateLimitConfig{
		Name:   "private-auth",
		Limit:  30,
		Burst:  10,
		Window: time.Minute,
		KeyFunc: func(c *gin.Context) string {
			userID := c.GetString("user_id")

			if userID == "" {
				userID = c.ClientIP()
			}

			return userID + ":" + c.Request.URL.Path
		},
	}))
	{
		privateAuth.POST("/logout", h.authHandler.Logout)
		privateAuth.POST("/logout-all", h.authHandler.LogoutAll)
		privateAuth.GET("/me", h.authHandler.GetUserAuthInfo)
		privateAuth.POST("/change-password", h.authHandler.ChangePassword)
		privateAuth.POST("/send-verification-email", h.authHandler.SendVerificationEmail)
	}

	router.GET("/.well-known/jwks.json", h.authHandler.GetJWKS)

	privateTickets := router.Group("/tickets")
	privateTickets.Use(h.authMiddleware.Handle())
	{
		privateTickets.POST("/create", h.ticketHandler.CreateTicket)
		privateTickets.POST("/requests/create", h.ticketHandler.CreateRequest)
		privateTickets.POST("/requests/attach", h.ticketHandler.AttachRequest)
		privateTickets.POST("/requests/detach", h.ticketHandler.DetachRequest)
		privateTickets.GET("/requests/list", h.ticketHandler.ListIncidentRequests)
		privateTickets.POST("/integrations/register", h.ticketHandler.RegisterIntegration)
		privateTickets.GET("/integrations/list", h.ticketHandler.ListIntegrations)
		privateTickets.PATCH("/integrations/set-active", h.ticketHandler.SetIntegrationActive)
		privateTickets.POST("/integrations/rotate-secret", h.ticketHandler.RotateIntegrationSecret)
		privateTickets.GET("/get", h.ticketHandler.GetTicket)
		privateTickets.GET("/list", h.ticketHandler.ListTicket)
		privateTickets.PATCH("/update", h.ticketHandler.UpdateTicket)
		privateTickets.POST("/assign-brigade", h.ticketHandler.AssignBrigade)
		privateTickets.PATCH("/change-status", h.ticketHandler.ChangeTicketStatus)
		privateTickets.POST("/cancel", h.ticketHandler.CancelTicket)
		privateTickets.POST("/complete", h.ticketHandler.CompleteTicket)
		privateTickets.GET("/status-history", h.ticketHandler.GetTicketStatusHistory)
		privateTickets.POST("/reports/create", h.ticketHandler.CreateWorkReport)
		privateTickets.GET("/reports/list", h.ticketHandler.ListWorkReports)
		privateTickets.POST("/feedback/submit", h.ticketHandler.SubmitFeedback)
		privateTickets.GET("/feedback/get", h.ticketHandler.GetFeedback)
	}

	publicTicketIntegrations := router.Group("/integrations/tickets")
	{
		publicTicketIntegrations.POST("/requests", h.ticketHandler.CreateExternalRequest)
	}

	privateFiles := router.Group("/files")
	privateFiles.Use(h.authMiddleware.Handle())
	{
		privateFiles.POST("/uploads/create", h.fileHandler.CreateUpload)
		privateFiles.POST("/uploads/confirm", h.fileHandler.ConfirmUpload)
		privateFiles.POST("/link", h.fileHandler.LinkFile)
		privateFiles.GET("/download-url", h.fileHandler.GetDownloadURL)
		privateFiles.GET("/list", h.fileHandler.ListResourceFiles)
		privateFiles.DELETE("/delete", h.fileHandler.DeleteFile)
	}
	privateSLA := router.Group("/sla")
	privateSLA.Use(h.authMiddleware.Handle())
	{
		privateSLA.POST("/rules/create", h.slaHandler.CreateRule)
		privateSLA.PATCH("/rules/update", h.slaHandler.UpdateRule)
		privateSLA.DELETE("/rules/delete", h.slaHandler.DeleteRule)
		privateSLA.GET("/rules/get", h.slaHandler.GetRule)
		privateSLA.GET("/rules/list", h.slaHandler.ListRules)
		privateSLA.GET("/tickets/get", h.slaHandler.GetTicketSLA)
		privateSLA.GET("/tickets/list", h.slaHandler.ListTicketSLAs)
		privateSLA.GET("/history/list", h.slaHandler.ListHistory)
	}
	router.GET("/notifications/ws", h.notificationHandler.StreamAuth(h.authMiddleware.Handle()), h.notificationHandler.WebSocket)
	privateNotifications := router.Group("/notifications")
	privateNotifications.Use(h.authMiddleware.Handle())
	{
		privateNotifications.POST("/ws-ticket", h.notificationHandler.IssueStreamTicket)
		privateNotifications.GET("/list", h.notificationHandler.List)
		privateNotifications.PATCH("/read", h.notificationHandler.MarkRead)
		privateNotifications.PATCH("/read-all", h.notificationHandler.MarkAllRead)
		privateNotifications.GET("/preferences/get", h.notificationHandler.GetPreferences)
		privateNotifications.PATCH("/preferences/update", h.notificationHandler.UpdatePreferences)
		privateNotifications.POST("/devices/register", h.notificationHandler.RegisterDevice)
		privateNotifications.DELETE("/devices/delete", h.notificationHandler.DeleteDevice)
		privateNotifications.PUT("/templates/upsert", h.notificationHandler.UpsertTemplate)
		privateNotifications.GET("/templates/list", h.notificationHandler.ListTemplates)
		privateNotifications.GET("/deliveries/list", h.notificationHandler.ListDeliveries)
	}
	privateAudit := router.Group("/audit")
	privateAudit.Use(h.authMiddleware.Handle())
	{
		privateAudit.GET("/get", h.auditHandler.Get)
		privateAudit.GET("/list", h.auditHandler.List)
	}
	privateAnalytics := router.Group("/analytics")
	privateAnalytics.Use(h.authMiddleware.Handle())
	{
		privateAnalytics.POST("/tickets/overview", h.analyticsHandler.Overview)
		privateAnalytics.POST("/sla/summary", h.analyticsHandler.SLA)
		privateAnalytics.POST("/tickets/breakdown", h.analyticsHandler.Breakdown)
		privateAnalytics.POST("/tickets/daily", h.analyticsHandler.Daily)
		privateAnalytics.POST("/assets/summary", h.analyticsHandler.Assets)
		privateAnalytics.POST("/operations/latency", h.analyticsHandler.OperationalLatency)
		privateAnalytics.POST("/dispatch/failures", h.analyticsHandler.DispatchFailures)
		privateAnalytics.POST("/brigades/workload", h.analyticsHandler.BrigadeWorkload)
		privateAnalytics.POST("/workers/active", h.analyticsHandler.ActiveWorkers)
		privateAnalytics.POST("/dispatch/funnel", h.analyticsHandler.AssignmentFunnel)
		privateAnalytics.POST("/dispatch/effectiveness", h.analyticsHandler.DispatchEffectiveness)
		privateAnalytics.POST("/operations/insights", h.analyticsHandler.OperationalInsights)
		privateAnalytics.GET("/projections/health", h.analyticsHandler.ProjectionHealth)
		privateAnalytics.POST("/dispatch/operations", h.analyticsHandler.DispatchOperations)
		privateAnalytics.POST("/brigades/performance", h.analyticsHandler.BrigadePerformance)
		privateAnalytics.POST("/departments/performance", h.analyticsHandler.DepartmentPerformance)
	}
	privateReports := router.Group("/reports")
	privateReports.Use(h.authMiddleware.Handle())
	{
		privateReports.POST("/create", h.reportHandler.Create)
		privateReports.POST("/completion/create", h.reportHandler.CreateCompletion)
		privateReports.GET("/get", h.reportHandler.Get)
		privateReports.GET("/list", h.reportHandler.List)
		privateReports.POST("/cancel", h.reportHandler.Cancel)
		privateReports.POST("/retry", h.reportHandler.Retry)
		privateReports.GET("/download-url", h.reportHandler.Download)
	}
	privateAssets := router.Group("/assets")
	privateAssets.Use(h.authMiddleware.Handle())
	{
		privateAssets.POST("/create", h.assetHandler.Create)
		privateAssets.GET("/get", h.assetHandler.Get)
		privateAssets.GET("/resolve", h.assetHandler.Resolve)
		privateAssets.PATCH("/update", h.assetHandler.Update)
		privateAssets.GET("/list", h.assetHandler.List)
		privateAssets.PATCH("/status", h.assetHandler.ChangeStatus)
		privateAssets.GET("/nearby", h.assetHandler.Nearby)
		privateAssets.POST("/incidents", h.assetHandler.Incident)
		privateAssets.GET("/incidents/list", h.assetHandler.ListIncidents)
		privateAssets.POST("/repairs", h.assetHandler.Repair)
		privateAssets.POST("/inspections", h.assetHandler.Inspection)
		privateAssets.GET("/prediction", h.assetHandler.Prediction)
		privateAssets.POST("/maintenance/create", h.assetHandler.CreatePlan)
		privateAssets.GET("/maintenance/due", h.assetHandler.DuePlans)
		privateAssets.POST("/risks/recalculate", h.assetHandler.Recalculate)
	}

	privateCategories := router.Group("/ticket-categories")
	privateCategories.Use(h.authMiddleware.Handle())
	{
		privateCategories.POST("/create", h.ticketHandler.CreateCategory)
		privateCategories.GET("/get", h.ticketHandler.GetCategory)
		privateCategories.GET("/list", h.ticketHandler.ListCategories)
		privateCategories.PATCH("/update", h.ticketHandler.UpdateCategory)
		privateCategories.DELETE("/delete", h.ticketHandler.DeleteCategory)
	}

	privateDepartments := router.Group("/departments")
	privateDepartments.Use(h.authMiddleware.Handle())
	{
		privateDepartments.POST("/create", h.departmentHandler.CreateDepartment)
		privateDepartments.GET("/get", h.departmentHandler.GetDepartmentByID)
		privateDepartments.GET("/list", h.departmentHandler.ListDepartments)
		privateDepartments.PATCH("/update", h.departmentHandler.UpdateDepartment)
		privateDepartments.DELETE("/delete", h.departmentHandler.DeleteDepartment)
	}

	privateBrigades := router.Group("/brigades")
	privateBrigades.Use(h.authMiddleware.Handle())
	{
		privateBrigades.POST("/create", h.brigadeHandler.CreateBrigade)
		privateBrigades.GET("/get", h.brigadeHandler.GetBrigadeByID)
		privateBrigades.GET("/list", h.brigadeHandler.ListBrigades)
		privateBrigades.PATCH("/update", h.brigadeHandler.UpdateBrigade)
		privateBrigades.POST("/deactivate", h.brigadeHandler.DeactivateBrigade)
		privateBrigades.POST("/archive", h.brigadeHandler.ArchiveBrigade)
		privateBrigades.PATCH("/set-status", h.brigadeHandler.SetBrigadeStatus)
		privateBrigades.GET("/status-history", h.brigadeHandler.GetBrigadeStatusHistory)
		privateBrigades.GET("/get-by-user", h.brigadeHandler.GetBrigadeByUserID)
		privateBrigades.GET("/available", h.brigadeHandler.GetAvailableBrigades)
		privateBrigades.GET("/can-handle-ticket", h.brigadeHandler.CheckBrigadeCanHandleTicket)
	}

	privateBrigadeMembers := router.Group("/brigade-members")
	privateBrigadeMembers.Use(h.authMiddleware.Handle())
	{
		privateBrigadeMembers.POST("/add", h.brigadeHandler.AddBrigadeMember)
		privateBrigadeMembers.DELETE("/remove", h.brigadeHandler.RemoveBrigadeMember)
		privateBrigadeMembers.PATCH("/change-role", h.brigadeHandler.ChangeBrigadeMemberRole)
		privateBrigadeMembers.PATCH("/set-availability", h.brigadeHandler.SetBrigadeMemberAvailability)
		privateBrigadeMembers.GET("/list", h.brigadeHandler.ListBrigadeMembers)
		privateBrigadeMembers.GET("/history", h.brigadeHandler.GetBrigadeMemberHistory)
		privateBrigadeMembers.GET("/status-history", h.brigadeHandler.GetBrigadeMemberStatusHistory)
	}

	privateSkills := router.Group("/skills")
	privateSkills.Use(h.authMiddleware.Handle())
	{
		privateSkills.POST("/create", h.brigadeHandler.CreateSkill)
		privateSkills.PATCH("/update", h.brigadeHandler.UpdateSkill)
		privateSkills.POST("/deactivate", h.brigadeHandler.DeactivateSkill)
		privateSkills.GET("/list", h.brigadeHandler.ListSkills)
	}

	privateBrigadeSkills := router.Group("/brigade-skills")
	privateBrigadeSkills.Use(h.authMiddleware.Handle())
	{
		privateBrigadeSkills.POST("/add", h.brigadeHandler.AddBrigadeSkill)
		privateBrigadeSkills.DELETE("/remove", h.brigadeHandler.RemoveBrigadeSkill)
		privateBrigadeSkills.GET("/list", h.brigadeHandler.ListBrigadeSkills)
	}

	privateBrigadeSchedules := router.Group("/brigade-schedules")
	privateBrigadeSchedules.Use(h.authMiddleware.Handle())
	{
		privateBrigadeSchedules.PUT("/set", h.brigadeHandler.SetBrigadeSchedule)
		privateBrigadeSchedules.GET("/list", h.brigadeHandler.ListBrigadeSchedule)
	}

	privateBrigadeZones := router.Group("/brigade-zones")
	privateBrigadeZones.Use(h.authMiddleware.Handle())
	{
		privateBrigadeZones.POST("/create", h.brigadeHandler.CreateBrigadeZone)
		privateBrigadeZones.PATCH("/update", h.brigadeHandler.UpdateBrigadeZone)
		privateBrigadeZones.DELETE("/delete", h.brigadeHandler.DeleteBrigadeZone)
		privateBrigadeZones.GET("/list", h.brigadeHandler.ListBrigadeZones)
		privateBrigadeZones.GET("/covers-point", h.brigadeHandler.CheckBrigadeCoversPoint)
		privateBrigadeZones.GET("/find-by-point", h.brigadeHandler.FindBrigadesByPoint)
	}

	privateLocations := router.Group("/locations")
	privateLocations.Use(h.authMiddleware.Handle())
	{
		privateLocations.POST("/record", h.locationHandler.RecordPosition)
		privateLocations.GET("/current", h.locationHandler.GetCurrentLocation)
		privateLocations.POST("/current-batch", h.locationHandler.GetCurrentLocations)
		privateLocations.GET("/history", h.locationHandler.ListPositionHistory)
		privateLocations.GET("/nearby", h.locationHandler.FindNearbyBrigades)
	}

	privateGeoZones := router.Group("/geo-zones")
	privateGeoZones.Use(h.authMiddleware.Handle())
	{
		privateGeoZones.POST("/create", h.locationHandler.CreateGeoZone)
		privateGeoZones.PATCH("/update", h.locationHandler.UpdateGeoZone)
		privateGeoZones.DELETE("/delete", h.locationHandler.DeleteGeoZone)
		privateGeoZones.GET("/list", h.locationHandler.ListGeoZones)
		privateGeoZones.GET("/check-point", h.locationHandler.CheckPointInZones)
	}

	privateRoutes := router.Group("/routing")
	privateRoutes.Use(h.authMiddleware.Handle())
	privateRoutes.Use(func(c *gin.Context) {
		ctx, ok := h.ticketHandler.contextWithWorkerBrigade(c.Request.Context(), c)
		if !ok {
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	})
	{
		privateRoutes.POST("/build", h.routingHandler.BuildRoute)
		privateRoutes.POST("/matrix", h.routingHandler.BuildMatrix)
		privateRoutes.POST("/rank-candidates", h.routingHandler.RankCandidates)
		privateRoutes.POST("/create", h.routingHandler.CreateRoute)
		privateRoutes.GET("/get", h.routingHandler.GetRoute)
		privateRoutes.POST("/recalculate", h.routingHandler.RecalculateRoute)
		privateRoutes.PATCH("/set-status", h.routingHandler.SetRouteStatus)
		privateRoutes.GET("/list", h.routingHandler.ListRoutes)
	}

	privateDispatch := router.Group("/dispatch")
	privateDispatch.Use(h.authMiddleware.Handle())
	{
		privateDispatch.GET("/preview", h.dispatchHandler.Preview)
		privateDispatch.POST("/reserve", h.dispatchHandler.Reserve)
		privateDispatch.POST("/confirm", h.dispatchHandler.Confirm)
		privateDispatch.POST("/auto", h.dispatchHandler.Auto)
		privateDispatch.GET("/get", h.dispatchHandler.Get)
		privateDispatch.GET("/list", h.dispatchHandler.List)
		privateDispatch.POST("/cancel", h.dispatchHandler.Cancel)
	}

	privateUserProfiles := router.Group("/user-profiles")
	privateUserProfiles.Use(h.authMiddleware.Handle())
	{
		privateUserProfiles.POST("/create", h.profileHandler.CreateUserProfile)
		privateUserProfiles.GET("/get", h.profileHandler.GetUserProfileByID)
		privateUserProfiles.GET("/get-by-user", h.profileHandler.GetUserProfileByUserID)
		privateUserProfiles.GET("/me", h.profileHandler.GetMyUserProfile)
		privateUserProfiles.GET("/list", h.profileHandler.ListUserProfiles)
		privateUserProfiles.PATCH("/update", h.profileHandler.UpdateUserProfile)
	}

	privateWorkProfiles := router.Group("/work-profiles")
	privateWorkProfiles.Use(h.authMiddleware.Handle())
	{
		privateWorkProfiles.POST("/create", h.profileHandler.CreateWorkProfile)
		privateWorkProfiles.GET("/get", h.profileHandler.GetWorkProfileByID)
		privateWorkProfiles.GET("/get-by-user", h.profileHandler.GetWorkProfileByUserID)
		privateWorkProfiles.GET("/list", h.profileHandler.ListWorkProfiles)
		privateWorkProfiles.PATCH("/update", h.profileHandler.UpdateWorkProfile)
		privateWorkProfiles.POST("/deactivate", h.profileHandler.DeactivateWorkProfile)
		privateWorkProfiles.PATCH("/change-department", h.profileHandler.ChangeWorkProfileDepartment)
		privateWorkProfiles.PATCH("/set-status", h.profileHandler.SetWorkProfileStatus)
		privateWorkProfiles.GET("/status-history", h.profileHandler.GetWorkProfileStatusHistory)
	}

	privateProfileChecks := router.Group("/profile-checks")
	privateProfileChecks.Use(h.authMiddleware.Handle())
	{
		privateProfileChecks.GET("/resolve-working-department", h.profileHandler.ResolveWorkingDepartment)
		privateProfileChecks.GET("/can-join-brigade", h.profileHandler.CheckProfileCanJoinBrigade)
	}

	privateCertificationTypes := router.Group("/certification-types")
	privateCertificationTypes.Use(h.authMiddleware.Handle())
	{
		privateCertificationTypes.POST("/create", h.profileHandler.CreateCertificationType)
		privateCertificationTypes.PATCH("/update", h.profileHandler.UpdateCertificationType)
		privateCertificationTypes.GET("/list", h.profileHandler.ListCertificationTypes)
	}

	privateCertificationTypeSkills := router.Group("/certification-type-skills")
	privateCertificationTypeSkills.Use(h.authMiddleware.Handle())
	{
		privateCertificationTypeSkills.POST("/add", h.profileHandler.AddCertificationTypeSkill)
		privateCertificationTypeSkills.DELETE("/remove", h.profileHandler.RemoveCertificationTypeSkill)
		privateCertificationTypeSkills.GET("/list", h.profileHandler.ListCertificationTypeSkills)
	}

	privateWorkProfileCertifications := router.Group("/work-profile-certifications")
	privateWorkProfileCertifications.Use(h.authMiddleware.Handle())
	{
		privateWorkProfileCertifications.POST("/upload", h.profileHandler.UploadWorkProfileCertification)
		privateWorkProfileCertifications.POST("/verify", h.profileHandler.VerifyWorkProfileCertification)
		privateWorkProfileCertifications.POST("/reject", h.profileHandler.RejectWorkProfileCertification)
		privateWorkProfileCertifications.POST("/revoke", h.profileHandler.RevokeWorkProfileCertification)
		privateWorkProfileCertifications.POST("/expire", h.profileHandler.ExpireWorkProfileCertifications)
		privateWorkProfileCertifications.GET("/list", h.profileHandler.ListWorkProfileCertifications)
	}

	privateWorkProfileSkills := router.Group("/work-profile-skills")
	privateWorkProfileSkills.Use(h.authMiddleware.Handle())
	{
		privateWorkProfileSkills.POST("/grant-manual", h.profileHandler.GrantManualWorkProfileSkill)
		privateWorkProfileSkills.POST("/revoke", h.profileHandler.RevokeWorkProfileSkillGrant)
		privateWorkProfileSkills.GET("/list-effective", h.profileHandler.ListEffectiveWorkProfileSkills)
		privateWorkProfileSkills.POST("/batch-list-effective", h.profileHandler.BatchListEffectiveWorkProfileSkills)
		privateWorkProfileSkills.GET("/has-skills", h.profileHandler.CheckWorkProfileHasSkills)
	}

	return router
}

// configureTrustedProxies задаёт доверенные прокси из TRUSTED_PROXIES,
// по умолчанию 127.0.0.0/8; неверный адрес вызывает panic при настройке маршрутизатора.
func configureTrustedProxies(router *gin.Engine) {
	raw := envOrDefault("TRUSTED_PROXIES", "127.0.0.0/8")
	proxies := make([]string, 0)
	for _, proxy := range strings.Split(raw, ",") {

		if value := strings.TrimSpace(proxy); value != "" {
			proxies = append(proxies, value)
		}

	}

	if err := router.SetTrustedProxies(proxies); err != nil {
		panic("configure trusted proxies: " + err.Error())
	}

}

// envOrDefault возвращает непустое значение окружения с обрезкой крайних пробелов
// либо fallback, если переменная пуста или отсутствует.
func envOrDefault(key, fallback string) string {

	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}

	return fallback
}
