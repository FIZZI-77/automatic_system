package handlers

import (
	"encoding/json"
	"gateway/models"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestOpenAPIMatchesGatewayRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("SWAGGER_ENABLED", "false")
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	var spec struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(openAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	router := (&Handler{}).InitRouters()
	for _, route := range router.Routes() {
		if route.Path == "/notifications/ws" {
			continue
		}
		method := strings.ToLower(route.Method)
		if _, ok := spec.Paths[route.Path][method]; !ok {
			t.Errorf("missing from OpenAPI: %s %s", route.Method, route.Path)
		}
		delete(spec.Paths[route.Path], method)
	}
	for path, methods := range spec.Paths {
		for method := range methods {
			t.Errorf("missing from router: %s %s", method, path)
		}
	}
}

func TestBindQuery(t *testing.T) {
	const id = "697635cb-f397-4514-973f-6876846be5de"
	bind := func(method, path string, request any, valid bool) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(method, path, nil)
		if bindQuery(c, request) != valid || (!valid && w.Code != http.StatusBadRequest) {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
	}
	var list models.GetAvailableBrigadesRequest
	bind("GET", "/brigades/available?department_id="+id+"&required_roles=lead&required_roles=driver&limit=5&offset=0", &list, true)
	if list.DepartmentID != id || strings.Join(list.RequiredRoles, ",") != "lead,driver" ||
		list.Limit == nil || *list.Limit != 5 || list.Offset == nil || *list.Offset != 0 {
		t.Fatalf("incorrect filters: %+v", list)
	}
	var remove models.DeleteDepartmentRequest
	bind("DELETE", "/departments/delete?id="+id, &remove, true)
	if remove.ID != id {
		t.Fatalf("incorrect delete id: %s", remove.ID)
	}
	bind("DELETE", "/departments/delete", &models.DeleteDepartmentRequest{}, false)
	bind("GET", "/tickets/get?ticket_id=bad", &models.GetTicketRequest{}, false)
	for _, limit := range []string{"101", "abc", "%ZZ"} {
		bind("GET", "/tickets/list?limit="+limit, &models.ListTicketRequest{}, false)
	}
}

func TestAPIDocsRequireOptIn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("SWAGGER_ENABLED", "false")
	router := gin.New()
	registerAPIDocs(router)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/swagger/openapi.json", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("disabled docs returned %d", w.Code)
	}

}

func TestAPIDocsEnabled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("SWAGGER_ENABLED", "true")
	router := gin.New()
	registerAPIDocs(router)
	for path, expected := range map[string]string{
		"/swagger/":                     "swagger-ui-bundle.js",
		"/swagger/openapi.json":         `"openapi": "3.0.3"`,
		"/swagger/init.js":              "openapi.json",
		"/swagger/swagger-ui.css":       "swagger-ui",
		"/swagger/swagger-ui-bundle.js": "SwaggerUIBundle",
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))

		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), expected) {
			t.Errorf("GET %s: status %d, expected content missing", path, w.Code)
		}

	}
}
