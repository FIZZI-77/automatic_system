// Команда openapi формирует публичный HTTP-контракт из маршрутов и моделей Gateway.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type operation struct {
	Tags        []string               `json:"tags"`
	Summary     string                 `json:"summary"`
	OperationID string                 `json:"operationId"`
	Security    []map[string][]string  `json:"security,omitempty"`
	Parameters  []queryParameter       `json:"parameters,omitempty"`
	RequestBody any                    `json:"requestBody,omitempty"`
	Responses   map[string]interface{} `json:"responses"`
}

type queryParameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Schema   any    `json:"schema"`
}

type document struct {
	OpenAPI    string                    `json:"openapi"`
	Info       map[string]string         `json:"info"`
	Tags       []section                 `json:"tags"`
	Paths      map[string]map[string]any `json:"paths"`
	Components map[string]any            `json:"components"`
}

type parsedPackage struct {
	Files map[string]*ast.File
}

func main() {
	check := flag.Bool("check", false, "fail if the checked-in specification is stale")
	flag.Parse()

	root := "."

	if len(flag.Args()) != 0 {
		root = flag.Arg(0)
	}

	output := filepath.Join(root, "src", "core", "handlers", "openapi.json")
	data, err := generate(root)

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if *check {
		current, err := os.ReadFile(output)

		if err != nil || !bytes.Equal(current, data) {
			_, _ = fmt.Fprintln(os.Stderr, "openapi.json is stale; run go run ./tools/openapi")
			os.Exit(1)
		}

		return
	}

	if err := os.WriteFile(output, data, 0644); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

}

func generate(root string) ([]byte, error) {
	fset := token.NewFileSet()
	router, err := parser.ParseFile(fset, filepath.Join(root, "src/core/handlers/handler.go"), nil, 0)

	if err != nil {
		return nil, err
	}

	handlers, err := parseDir(fset, filepath.Join(root, "src/core/handlers"))

	if err != nil {
		return nil, err
	}

	models, err := parseDir(fset, filepath.Join(root, "models"))

	if err != nil {
		return nil, err
	}

	schemas := make(map[string]any)
	for _, file := range models["models"].Files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)

			if !ok || gen.Tok != token.TYPE {
				continue
			}

			for _, spec := range gen.Specs {
				typ := spec.(*ast.TypeSpec)
				schemas[typ.Name.Name] = schema(typ.Type)
			}
		}
	}

	methods := make(map[string]*ast.FuncDecl)
	handlerTypes := make(map[string]string)
	for _, decl := range router.Decls {
		gen, ok := decl.(*ast.GenDecl)

		if !ok || gen.Tok != token.TYPE {
			continue
		}

		for _, spec := range gen.Specs {
			typ := spec.(*ast.TypeSpec)

			if typ.Name.Name != "Handler" {
				continue
			}

			fields := typ.Type.(*ast.StructType).Fields.List
			for _, field := range fields {
				fieldType := field.Type

				if pointer, ok := fieldType.(*ast.StarExpr); ok {
					fieldType = pointer.X
				}

				for _, name := range field.Names {
					handlerTypes[name.Name] = identifier(fieldType)
				}
			}
		}
	}
	for _, file := range handlers["handlers"].Files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)

			if ok && fn.Recv != nil {

				if receiver := receiverName(fn); receiver != "" {
					methods[receiver+"."+fn.Name.Name] = fn
				}

			}

		}
	}

	doc := document{
		OpenAPI: "3.0.3",
		Info: map[string]string{
			"title":       "Automatic City Services HTTP API",
			"version":     "1.0.0",
			"description": "GET и DELETE принимают параметры в URL. Для массива повторите имя параметра. PATCH изменяет отдельные поля, PUT сохраняет расписание или шаблон целиком. POST используется для создания, команд и сложных запросов с JSON. В фильтре разделов можно указать тему, «Чтение» или «Действия».",
		},
		Tags:  sections,
		Paths: make(map[string]map[string]any),
		Components: map[string]any{
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]string{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT",
				},
			},
			"schemas": schemas,
		},
	}

	groups := map[string]string{"router": ""}
	operations := make(map[string]*operation)
	var routeErr error

	ast.Inspect(router, func(node ast.Node) bool {
		if routeErr != nil {
			return false
		}
		switch n := node.(type) {
		case *ast.AssignStmt:

			if len(n.Lhs) != 1 || len(n.Rhs) != 1 {
				break
			}

			call, ok := n.Rhs[0].(*ast.CallExpr)

			if !ok || selector(call.Fun) != "Group" || len(call.Args) != 1 {
				break
			}

			name, ok := n.Lhs[0].(*ast.Ident)

			if !ok {
				break
			}

			base := call.Fun.(*ast.SelectorExpr).X.(*ast.Ident).Name

			if prefix, ok := groups[base]; ok {
				groups[name.Name] = prefix + literal(call.Args[0])
			}

		case *ast.CallExpr:
			method := selector(n.Fun)

			if len(n.Args) != 2 || !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method) {
				break
			}

			sel := n.Fun.(*ast.SelectorExpr)
			group, ok := sel.X.(*ast.Ident)

			if !ok {
				break
			}

			prefix, ok := groups[group.Name]

			if !ok {
				break
			}

			path := prefix + literal(n.Args[0])

			if path == "" {
				break
			}

			op := &operation{
				Responses: map[string]interface{}{
					"200": map[string]any{
						"description": "Успешный ответ",
					},
				},
			}

			if group.Name != "router" && group.Name != "publicAuth" && group.Name != "publicTicketIntegrations" {
				op.Security = []map[string][]string{
					{
						"BearerAuth": {},
					},
				}
			}

			if handler, ok := n.Args[1].(*ast.SelectorExpr); ok {
				op.OperationID = group.Name + "." + handler.Sel.Name

				if fn := methods[routeHandlerName(handler.X, handlerTypes)+"."+handler.Sel.Name]; fn != nil {
					fillOperation(op, fn, method, schemas)
				}

			} else {
				op.OperationID = strings.ToLower(method) + "." + strings.Trim(path, "/")
			}

			if operations[op.OperationID] != nil {
				routeErr = fmt.Errorf("duplicate operationId %s", op.OperationID)
				return false
			}
			if op.OperationID == "privateReports.CreateCompletion" {
				describeCompletionAccepted(op)
			}

			if op.OperationID == "privateTickets.CreateRequest" || op.OperationID == "privateTickets.CancelTicket" {
				describeUnconfirmedWrite(op)
			}

			operations[op.OperationID] = op

			if doc.Paths[path] == nil {
				doc.Paths[path] = make(map[string]any)
			}

			doc.Paths[path][strings.ToLower(method)] = op
		}
		return true
	})

	if routeErr != nil {
		return nil, routeErr
	}
	if len(doc.Paths) < 100 {
		return nil, fmt.Errorf("only %d routes discovered: check router parser", len(doc.Paths))
	}

	for _, section := range sections {
		for id, summary := range section.Summaries {
			op := operations[id]
			if op == nil || summary == "" {
				return nil, fmt.Errorf("unknown, duplicate or empty operation in tools/openapi/sections.go: %s", id)
			}
			op.Tags = []string{section.Name}
			op.Summary = summary
			delete(operations, id)
		}
	}
	for id := range operations {
		return nil, fmt.Errorf("add %s to tools/openapi/sections.go", id)
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	return append(data, '\n'), err
}

// describeUnconfirmedWrite поясняет внешнему клиенту, как разрешить неопределённый результат.
func describeUnconfirmedWrite(op *operation) {
	op.Responses["408"] = map[string]any{"description": "Утерян ответ на запрос. Сверьте результат; для повтора сохраните прежние данные и X-Idempotency-Key."}
	op.Responses["503"] = map[string]any{"description": "Сервис недоступен либо вернул COMMIT_OUTCOME_UNKNOWN: подтверждение фиксации не получено. Это не означает откат."}
	op.Responses["504"] = map[string]any{"description": "Дедлайн ответа истёк. Для повтора используйте те же данные и X-Idempotency-Key."}
}

// describeCompletionAccepted описывает асинхронный ответ: Location ведёт
// в доступную пользователю карточку акта, а не на ещё не созданный PDF.
func describeCompletionAccepted(op *operation) {
	op.Responses = map[string]interface{}{
		"202": map[string]any{
			"description": "Запрос принят. Для проверки результата прочитайте Location с той же авторизацией.",
			"headers": map[string]any{
				"Location": map[string]any{"schema": map[string]string{"type": "string", "format": "uri-reference"}},
			},
		},
	}
}

func parseDir(fset *token.FileSet, path string) (map[string]*parsedPackage, error) {
	entries, err := os.ReadDir(path)

	if err != nil {
		return nil, err
	}

	packages := make(map[string]*parsedPackage)
	for _, entry := range entries {

		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}

		filePath := filepath.Join(path, entry.Name())
		file, err := parser.ParseFile(fset, filePath, nil, 0)

		if err != nil {
			return nil, err
		}

		name := file.Name.Name
		pkg := packages[name]

		if pkg == nil {
			pkg = &parsedPackage{
				Files: make(map[string]*ast.File),
			}
			packages[name] = pkg
		}

		pkg.Files[filePath] = file
	}

	return packages, nil
}

func fillOperation(op *operation, fn *ast.FuncDecl, method string, schemas map[string]any) {
	locals := make(map[string]string)
	request := ""

	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ValueSpec:

			if typ := modelName(n.Type); typ != "" {
				for _, name := range n.Names {
					locals[name.Name] = typ
				}
			}

		case *ast.AssignStmt:

			if len(n.Lhs) == 1 && len(n.Rhs) == 1 {

				if name, ok := n.Lhs[0].(*ast.Ident); ok {

					if typ := modelValue(n.Rhs[0]); typ != "" {
						locals[name.Name] = typ
					}

				}

			}

		case *ast.CallExpr:

			if (selector(n.Fun) == "ShouldBindJSON" || identifier(n.Fun) == "bindJSON" || identifier(n.Fun) == "bindQuery") && len(n.Args) > 0 {
				arg := n.Args[len(n.Args)-1]

				if unary, ok := arg.(*ast.UnaryExpr); ok {
					arg = unary.X
				}

				if name, ok := arg.(*ast.Ident); ok {
					request = locals[name.Name]
				}

			}

			responseCall := selector(n.Fun) == "JSON" && len(n.Args) == 2
			proxyCall := len(n.Args) == 4 && isResponseHelper(identifier(n.Fun))

			if responseCall || proxyCall {
				statusArg := n.Args[0]
				responseArg := n.Args[1]

				if proxyCall {
					statusArg = n.Args[1]
					responseArg = n.Args[3]
				}

				status := identifier(statusArg)

				if sel, ok := statusArg.(*ast.SelectorExpr); ok {
					status = sel.Sel.Name
				}

				code := ""
				switch status {
				case "StatusOK":
					code = "200"
				case "StatusCreated":
					code = "201"
				case "StatusNoContent":
					code = "204"
				}

				if code != "" {
					response := map[string]any{"description": "Успешный ответ"}
					typ := modelValue(responseArg)

					if typ == "" {

						if name, ok := responseArg.(*ast.Ident); ok {
							typ = locals[name.Name]
						}

					}

					if typ != "" {
						response["content"] = map[string]any{
							"application/json": map[string]any{
								"schema": ref(typ),
							},
						}
					}

					op.Responses[code] = response

					if code == "201" {
						delete(op.Responses, "200")
					}

				}

			}

		}
		return true
	})

	if request == "" {
		return
	}
	if method == "GET" || method == "DELETE" {
		model := schemas[request].(map[string]any)
		required, _ := model["required"].([]string)
		for name, property := range model["properties"].(map[string]any) {
			op.Parameters = append(op.Parameters, queryParameter{
				Name: name, In: "query", Required: slices.Contains(required, name), Schema: property,
			})
		}
		sort.Slice(op.Parameters, func(i, j int) bool {
			a, b := op.Parameters[i], op.Parameters[j]
			if a.Required != b.Required {
				return a.Required
			}
			return a.Name < b.Name
		})
	} else {
		op.RequestBody = map[string]any{
			"required": fn.Name.Name != "SendVerificationEmail",
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": ref(request),
				},
			},
		}
	}

}

func isResponseHelper(name string) bool {
	switch name {
	case "dispatchResponse", "brigadeResponse", "routingResponse", "profileResponse", "locationResponse":
		return true
	default:
		return false
	}
}

func schema(expr ast.Expr) any {
	switch n := expr.(type) {
	case *ast.StarExpr:
		return schema(n.X)
	case *ast.ArrayType:
		return map[string]any{
			"type":  "array",
			"items": schema(n.Elt),
		}
	case *ast.MapType:
		return map[string]any{
			"type":                 "object",
			"additionalProperties": schema(n.Value),
		}
	case *ast.SelectorExpr:

		if identifier(n.X) == "time" && n.Sel.Name == "Time" {
			return map[string]any{
				"type":   "string",
				"format": "date-time",
			}
		}

		return map[string]any{"type": "object"}
	case *ast.Ident:
		switch n.Name {
		case "string":
			return map[string]any{"type": "string"}
		case "bool":
			return map[string]any{"type": "boolean"}
		case "float32", "float64":
			return map[string]any{"type": "number"}
		case "int", "int32", "int64", "uint", "uint32", "uint64":
			return map[string]any{"type": "integer"}
		case "any":
			return map[string]any{}
		default:
			return ref(n.Name)
		}
	case *ast.StructType:
		properties := make(map[string]any)
		var required []string

		for _, field := range n.Fields.List {

			if len(field.Names) == 0 || field.Tag == nil {
				continue
			}

			tag, err := strconv.Unquote(field.Tag.Value)

			if err != nil {
				continue
			}

			jsonName := strings.Split(reflect.StructTag(tag).Get("json"), ",")[0]

			if jsonName == "-" || jsonName == "" {
				continue
			}

			binding := reflect.StructTag(tag).Get("binding")
			properties[jsonName] = fieldSchema(field.Type, binding)

			for _, rule := range strings.Split(binding, ",") {

				if rule == "required" {
					required = append(required, jsonName)
				}

			}
		}

		result := map[string]any{
			"type":       "object",
			"properties": properties,
		}

		if len(required) > 0 {
			sort.Strings(required)
			result["required"] = required
		}

		return result
	default:
		return map[string]any{}
	}
}

func ref(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func modelName(expr ast.Expr) string {

	if p, ok := expr.(*ast.StarExpr); ok {
		return modelName(p.X)
	}

	if s, ok := expr.(*ast.SelectorExpr); ok && identifier(s.X) == "models" {
		return s.Sel.Name
	}

	return ""
}

func receiverName(fn *ast.FuncDecl) string {
	typ := fn.Recv.List[0].Type

	if ptr, ok := typ.(*ast.StarExpr); ok {
		typ = ptr.X
	}

	return identifier(typ)
}

func routeHandlerName(expr ast.Expr, handlerTypes map[string]string) string {
	field, ok := expr.(*ast.SelectorExpr)

	if !ok || identifier(field.X) != "h" || field.Sel.Name == "" {
		return ""
	}

	return handlerTypes[field.Sel.Name]
}

func fieldSchema(typ ast.Expr, binding string) map[string]any {
	result := make(map[string]any)
	for key, value := range schema(typ).(map[string]any) {
		result[key] = value
	}

	current := result
	for _, rule := range strings.Split(binding, ",") {

		if rule == "dive" {
			items, ok := result["items"].(map[string]any)

			if !ok {
				break
			}

			current = items
			continue
		}

		name, value, hasValue := strings.Cut(rule, "=")
		switch name {
		case "uuid", "email":

			if current["type"] == "string" {
				current["format"] = name
			}

		case "oneof":

			if hasValue {
				current["enum"] = strings.Fields(value)
			}

		case "eq", "min", "max", "gt", "gte", "lt", "lte":

			if !hasValue {
				continue
			}

			number, err := strconv.ParseFloat(value, 64)

			if err != nil {
				continue
			}

			switch current["type"] {
			case "string":

				if name == "min" || name == "max" {
					current[name+"Length"] = number
				}

			case "array":

				if name == "min" || name == "max" {
					current[name+"Items"] = number
				}

			case "integer", "number":
				switch name {
				case "eq":
					current["enum"] = []float64{number}
				case "min", "gte":
					current["minimum"] = number
				case "max", "lte":
					current["maximum"] = number
				case "gt":
					current["minimum"] = number
					current["exclusiveMinimum"] = true
				case "lt":
					current["maximum"] = number
					current["exclusiveMaximum"] = true
				}
			}
		}
	}
	return result
}

func modelValue(expr ast.Expr) string {

	if p, ok := expr.(*ast.UnaryExpr); ok {
		return modelValue(p.X)
	}

	if c, ok := expr.(*ast.CompositeLit); ok {
		return modelName(c.Type)
	}

	return ""
}

func selector(expr ast.Expr) string {

	if s, ok := expr.(*ast.SelectorExpr); ok {
		return s.Sel.Name
	}

	return ""
}

func identifier(expr ast.Expr) string {

	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}

	return ""
}

func literal(expr ast.Expr) string {

	if basic, ok := expr.(*ast.BasicLit); ok {
		value, _ := strconv.Unquote(basic.Value)
		return value
	}

	return ""
}
