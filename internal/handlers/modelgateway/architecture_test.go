package modelgateway

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strconv"
	"strings"
	"testing"
)

func TestHandlerBoundaryUsesFunctionOrientedTypedPorts(t *testing.T) {
	files, err := parser.ParseDir(token.NewFileSet(), ".", func(info fs.FileInfo) bool {
		return strings.HasSuffix(info.Name(), ".go") && !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	packageNode := files["modelgateway"]
	if packageNode == nil {
		t.Fatal("modelgateway handler package not found")
	}
	requiredPorts := map[string]bool{
		"RouteResolver": false, "RequestMeter": false, "UsageAdmitter": false, "InvocationLedger": false,
		"InvocationLimiter": false, "SecretBroker": false, "ProviderStreamSink": false, "ProviderTransport": false, "Clock": false,
		"SettlementQueue": false, "UsageSettler": false,
	}
	foundInvoke := false
	for _, file := range packageNode.Files {
		for _, importNode := range file.Imports {
			path, err := strconv.Unquote(importNode.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == "database/sql" || path == "net/http" || strings.Contains(path, "domainry-orm") || strings.Contains(path, "/runtimebindings/") {
				t.Fatalf("handler imports infrastructure package %q", path)
			}
		}
		for _, declaration := range file.Decls {
			switch node := declaration.(type) {
			case *ast.FuncDecl:
				if node.Recv == nil && node.Name.Name == "Invoke" {
					foundInvoke = true
				}
			case *ast.GenDecl:
				for _, specification := range node.Specs {
					typeSpecification, ok := specification.(*ast.TypeSpec)
					if !ok {
						continue
					}
					switch typeSpecification.Name.Name {
					case "Service", "Manager", "Repository":
						t.Fatalf("handler declares generic %s object", typeSpecification.Name.Name)
					}
					if _, required := requiredPorts[typeSpecification.Name.Name]; required {
						if _, ok := typeSpecification.Type.(*ast.InterfaceType); !ok {
							t.Fatalf("%s is not a typed port interface", typeSpecification.Name.Name)
						}
						requiredPorts[typeSpecification.Name.Name] = true
					}
				}
			}
		}
	}
	if !foundInvoke {
		t.Fatal("missing function-oriented Invoke handler")
	}
	for name, found := range requiredPorts {
		if !found {
			t.Fatalf("missing typed port %s", name)
		}
	}
}
