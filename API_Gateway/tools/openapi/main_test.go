package main

import (
	"encoding/json"
	"testing"
)

func TestGenerateFromGatewayCode(t *testing.T) {
	data, err := generate("../..")

	if err != nil {
		t.Fatal(err)
	}

	var doc document

	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	if len(doc.Paths) < 180 {
		t.Fatalf("expected all Gateway routes, got %d", len(doc.Paths))
	}

	for _, path := range []string{"/tickets/requests/create", "/tickets/cancel"} {
		op := doc.Paths[path]["post"].(map[string]any)
		responses := op["responses"].(map[string]any)

		for _, code := range []string{"408", "503", "504"} {
			if responses[code] == nil {
				t.Errorf("%s missing write outcome %s", path, code)
			}
		}
	}

	login := doc.Paths["/auth/login"]["post"].(map[string]any)

	if login["requestBody"] == nil || login["security"] != nil {
		t.Fatal("public login must have a body and no bearer security")
	}

	externalTicket := doc.Paths["/integrations/tickets/requests"]["post"].(map[string]any)

	if externalTicket["requestBody"] == nil || externalTicket["security"] != nil {
		t.Fatal("public ticket integration must use its client secret and no bearer security")
	}

	asset := doc.Paths["/assets/create"]["post"].(map[string]any)

	if asset["requestBody"] == nil || asset["security"] == nil {
		t.Fatal("protected asset creation must have a body and bearer security")
	}

	if _, ok := asset["responses"].(map[string]any)["201"]; !ok {
		t.Fatal("asset creation returns 201 through dispatchResponse")
	}

	route := doc.Paths["/routing/build"]["post"].(map[string]any)

	if route["requestBody"] == nil {
		t.Fatal("routing/build request schema is missing")
	}

	withoutBody := map[string]bool{
		"/auth/logout":             true,
		"/auth/logout-all":         true,
		"/notifications/read-all":  true,
		"/notifications/ws-ticket": true,
	}
	for path, methods := range doc.Paths {
		for method, raw := range methods {
			operation := raw.(map[string]any)
			query := method == "get" || method == "delete"
			if (operation["requestBody"] == nil) != (query || withoutBody[path]) {
				t.Errorf("%s %s has incorrect JSON request body", method, path)
			}
			if !query && operation["parameters"] != nil {
				t.Errorf("unexpected query parameters on %s %s", method, path)
			}
		}
	}
	for path, method := range map[string]string{
		"/tickets/get": "get", "/tickets/list": "get", "/departments/delete": "delete",
		"/tickets/update": "patch", "/brigade-schedules/set": "put", "/tickets/create": "post",
	} {
		if doc.Paths[path][method] == nil {
			t.Fatalf("expected %s %s", method, path)
		}
	}
	get := doc.Paths["/tickets/get"]["get"].(map[string]any)
	id := get["parameters"].([]any)[0].(map[string]any)
	if id["name"] != "ticket_id" || id["in"] != "query" || id["required"] != true ||
		id["schema"].(map[string]any)["format"] != "uuid" {
		t.Fatalf("incorrect ticket_id parameter: %v", id)
	}
	sla := doc.Paths["/sla/rules/create"]["post"].(map[string]any)
	requestBody := sla["requestBody"].(map[string]any)
	content := requestBody["content"].(map[string]any)["application/json"].(map[string]any)

	if content["schema"].(map[string]any)["$ref"] != "#/components/schemas/CreateSLARuleRequest" {
		t.Fatal("SLA creation must use its request model")
	}

	schema := doc.Components["schemas"].(map[string]any)["CreateSLARuleRequest"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	responseTime := properties["response_time_seconds"].(map[string]any)

	if responseTime["minimum"] != float64(0) || responseTime["exclusiveMinimum"] != true {
		t.Fatal("SLA response time must be greater than zero")
	}

	ticket := doc.Components["schemas"].(map[string]any)["CreateTicketRequest"].(map[string]any)
	priority := ticket["properties"].(map[string]any)["priority"].(map[string]any)

	if len(priority["enum"].([]any)) != 4 {
		t.Fatal("ticket priority choices are missing")
	}

	for name, value := range doc.Components["schemas"].(map[string]any) {
		checkRefs(t, name, value, doc.Components["schemas"].(map[string]any))
	}
	for name, path := range doc.Paths {
		checkRefs(t, name, path, doc.Components["schemas"].(map[string]any))
	}
}

func checkRefs(t *testing.T, source string, value any, schemas map[string]any) {
	t.Helper()
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {

			if key == "$ref" {
				ref := child.(string)
				prefix := "#/components/schemas/"

				if len(ref) < len(prefix) || ref[:len(prefix)] != prefix || schemas[ref[len(prefix):]] == nil {
					t.Errorf("%s has unresolved reference %s", source, ref)
				}

				continue
			}

			checkRefs(t, source, child, schemas)
		}
	case []any:
		for _, child := range node {
			checkRefs(t, source, child, schemas)
		}
	}
}
