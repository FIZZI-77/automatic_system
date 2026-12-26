package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gateway/models"
	"gateway/src/core/middleware"
	assetv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/asset/v1"
	profilev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/profile/v1"
	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const (
	testActID        = "00000000-0000-4000-8000-000000000001"
	testTicketID     = "00000000-0000-4000-8000-000000000002"
	testDepartmentID = "00000000-0000-4000-8000-000000000003"
)

type reportDepartment struct {
	profilev1.ProfileServiceClient
	allowed bool
}

func (p reportDepartment) ResolveWorkingDepartment(context.Context, *profilev1.ResolveWorkingDepartmentRequest, ...grpc.CallOption) (*profilev1.ResolveWorkingDepartmentResponse, error) {
	return &profilev1.ResolveWorkingDepartmentResponse{CanOperate: p.allowed, DepartmentId: testDepartmentID}, nil
}

type ticketActs struct {
	ticketv1.TicketServiceClient
	t *testing.T
}

func (s ticketActs) checkScope(ctx context.Context) {
	s.t.Helper()
	md, _ := metadata.FromOutgoingContext(ctx)
	department := md.Get("x-actor-department-id")
	if len(department) != 1 || department[0] != testDepartmentID {
		s.t.Fatalf("unexpected department: %v", department)
	}
}

func (s ticketActs) GetTicket(ctx context.Context, req *ticketv1.GetTicketRequest, _ ...grpc.CallOption) (*ticketv1.GetTicketResponse, error) {
	s.checkScope(ctx)
	return &ticketv1.GetTicketResponse{Ticket: &ticketv1.Ticket{Id: req.GetTicketId()}}, nil
}

func (s ticketActs) CreateWorkReport(ctx context.Context, req *ticketv1.CreateWorkReportRequest, _ ...grpc.CallOption) (*ticketv1.CreateWorkReportResponse, error) {
	s.checkScope(ctx)
	if req.GetIdempotencyKey() != "same-form-attempt" {
		s.t.Fatal("Ticket did not receive the browser submission key")
	}

	return &ticketv1.CreateWorkReportResponse{Report: &ticketv1.WorkReport{
		Id: testActID, TicketId: req.GetTicketId(), CompletionStatus: "PENDING",
	}}, nil
}

func (s ticketActs) ListWorkReports(ctx context.Context, req *ticketv1.ListWorkReportsRequest, _ ...grpc.CallOption) (*ticketv1.ListWorkReportsResponse, error) {
	s.checkScope(ctx)
	return &ticketv1.ListWorkReportsResponse{Reports: []*ticketv1.WorkReport{
		{Id: testDepartmentID, TicketId: req.GetTicketId()},
		{Id: testActID, TicketId: req.GetTicketId(), CompletionStatus: "GENERATED"},
	}}, nil
}

// TestCompletionLocation проверяет переход тем же HTTP-клиентом от создания акта
// к одной записи, не теряя ни префикса API, ни области доступа диспетчера.
func TestCompletionLocation(t *testing.T) {
	profile := reportDepartment{allowed: true}
	tickets := ticketActs{t: t}
	report := &ReportHandler{tickets: tickets, profiles: profile}
	reader := &TicketHandler{ticketClient: tickets, profileClient: profile}
	server := gin.New()
	server.Use(middleware.IdempotencyKey())
	server.Use(func(c *gin.Context) {
		c.Set("user_id", testDepartmentID)
		c.Set("roles", []string{"dispatcher"})
		c.Next()
	})
	server.POST("/api/reports/completion/create", report.CreateCompletion)
	server.GET("/api/tickets/reports/list", reader.ListWorkReports)

	body := strings.NewReader(`{"description":"осмотр","ticket_id":"` + testTicketID + `"}`)
	create := httptest.NewRequest(http.MethodPost, "/api/reports/completion/create", body)
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("X-Idempotency-Key", "same-form-attempt")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, create)
	if response.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", response.Code, response.Body)
	}

	target, err := create.URL.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if target.Path != "/api/tickets/reports/list" {
		t.Fatalf("unresolvable Location: %v", target)
	}

	read := httptest.NewRecorder()
	server.ServeHTTP(read, httptest.NewRequest(http.MethodGet, target.String(), nil))
	var result struct{ Reports []models.WorkReport }
	if err := json.Unmarshal(read.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if read.Code != http.StatusOK || len(result.Reports) != 1 || result.Reports[0].ID != testActID {
		t.Fatalf("read: %d %s", read.Code, read.Body)
	}

	target.RawQuery = url.Values{"ticket_id": {testTicketID}, "work_report_id": {testTicketID}}.Encode()
	missing := httptest.NewRecorder()
	server.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, target.String(), nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing report: %d", missing.Code)
	}
}

func TestCompletionRequiresWorkingDepartment(t *testing.T) {
	recorder, c := ticketRequestContext(t, testActID, []string{"dispatcher"}, `{"description":"осмотр","ticket_id":"`+testTicketID+`"}`)
	handler := &ReportHandler{profiles: reportDepartment{allowed: false}}
	handler.CreateCompletion(c)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("denied dispatcher: %d", recorder.Code)
	}
}

func TestReportWorkStatusIsOptional(t *testing.T) {
	for _, test := range []struct{ kind, header, want string }{
		{"REPORT", "ASSIGNED", "ASSIGNED"},
		{"REPORT", "UNKNOWN", ""},
		{"REPORT", "", ""},
		{"WORK_PART", "DONE", ""},
	} {
		ticket := &models.Ticket{DispatchKind: test.kind}
		setLinkedWorkStatus(ticket, metadata.Pairs("x-ticket-work-status", test.header))
		if string(ticket.WorkStatus) != test.want {
			t.Errorf("%s, %q: %q, want %q", test.kind, test.header, ticket.WorkStatus, test.want)
		}
	}
}

type progressRoutes struct {
	routingv1.RoutingServiceClient
	progress []string
}

func (r *progressRoutes) RecalculateRoute(ctx context.Context, _ *routingv1.RecalculateRouteRequest, _ ...grpc.CallOption) (*routingv1.RecalculateRouteResponse, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	r.progress = md.Get("x-route-completed-waypoints")
	return &routingv1.RecalculateRouteResponse{}, nil
}

func TestRouteProgressZeroIsExplicit(t *testing.T) {
	for _, tc := range []struct {
		field               string
		wantCode, wantCount int
	}{
		{"", 200, 0}, {`,"completed_waypoints":0`, 200, 1}, {`,"completed_waypoints":-1`, 400, 0},
	} {
		client := &progressRoutes{}
		body := `{"id":"` + testActID + `","current_position":{"latitude":55,"longitude":37}` + tc.field + `}`
		recorder, c := ticketRequestContext(t, testActID, []string{"admin"}, body)
		(&RoutingHandler{client: client}).RecalculateRoute(c)
		if recorder.Code != tc.wantCode || len(client.progress) != tc.wantCount || (tc.wantCount == 1 && client.progress[0] != "0") {
			t.Errorf("%s: code %d, progress %v", tc.field, recorder.Code, client.progress)
		}
	}
}

type plannedInspections struct {
	assetv1.AssetServiceClient
	plan []string
}

func (s *plannedInspections) RecordInspection(ctx context.Context, _ *assetv1.RecordInspectionRequest, _ ...grpc.CallOption) (*assetv1.InspectionResponse, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	s.plan = md.Get("x-asset-maintenance-plan-id")
	return &assetv1.InspectionResponse{}, nil
}

func TestInspectionPlanNeedsStableDate(t *testing.T) {
	client := &plannedInspections{}
	handler := &AssetHandler{c: client}
	for _, tc := range []struct {
		date string
		want int
	}{{"", 400}, {`,"inspected_at":"2026-03-10T12:00:00Z"`, 201}} {
		body := `{"asset_id":"` + testTicketID + `","plan_id":"` + testActID + `"` + tc.date + `}`
		recorder, c := ticketRequestContext(t, testActID, []string{"admin"}, body)
		handler.Inspection(c)
		if recorder.Code != tc.want {
			t.Fatalf("%s: %d %s", tc.date, recorder.Code, recorder.Body)
		}
	}
	if len(client.plan) != 1 || client.plan[0] != testActID {
		t.Fatalf("plan not forwarded: %v", client.plan)
	}
}
