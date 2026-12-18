package decompiler

import (
	"strings"
	"testing"
)

// TestSynthesizeClass verifies Phase 9: class declarations with inheritance, mixins, fields, and methods.
func TestSynthesizeClass(t *testing.T) {
	c := &ClassDecl{
		Name:       "UserModel",
		SuperClass: "BaseModel",
		Mixins:     []string{"JsonSerializable", "Observable"},
		Interfaces: []string{"Comparable", "Printable"},
		Fields: []FieldDecl{
			{Name: "id", Type: "int", IsFinal: true},
			{Name: "name", Type: "String"},
			{Name: "defaultRole", Type: "String", IsStatic: true, Value: `"USER"`},
		},
		Methods: []MethodDecl{
			{
				Name:       "getName",
				ReturnType: "String",
				Parameters: "",
				Body:       "return name;",
			},
			{
				Name:       "fetchDetails",
				ReturnType: "Future<void>",
				Parameters: "int timeout",
				IsAsync:    true,
				Body:       "final res = await api.get(id);\nprint(res);",
			},
		},
	}

	dartSrc := SynthesizeClass(c)

	if !strings.Contains(dartSrc, "class UserModel extends BaseModel with JsonSerializable, Observable implements Comparable, Printable {") {
		t.Errorf("expected class header with extends, with, and implements, got:\n%s", dartSrc)
	}
	if !strings.Contains(dartSrc, "final int id;") || !strings.Contains(dartSrc, "String name;") || !strings.Contains(dartSrc, `static String defaultRole = "USER";`) {
		t.Errorf("expected class fields, got:\n%s", dartSrc)
	}
	if !strings.Contains(dartSrc, "String getName() {") || !strings.Contains(dartSrc, "Future<void> fetchDetails(int timeout) async {") {
		t.Errorf("expected method signatures, got:\n%s", dartSrc)
	}
}

// TestSynthesizeLibrary verifies Phase 9: multi-class and top-level member module synthesis.
func TestSynthesizeLibrary(t *testing.T) {
	lib := NewLibraryDecl("package:example/services.dart")
	lib.TopLevelFields = []FieldDecl{
		{Name: "apiVersion", Type: "String", IsFinal: true, Value: `"v1"`},
	}
	lib.TopLevelMethods = []MethodDecl{
		{
			Name:       "initializeService",
			ReturnType: "void",
			Parameters: "",
			Body:       `print("Initialized " + apiVersion);`,
		},
	}
	lib.Classes["AuthService"] = &ClassDecl{
		Name: "AuthService",
		Methods: []MethodDecl{
			{
				Name:       "login",
				ReturnType: "bool",
				Parameters: "String user, String pass",
				Body:       "return user == pass;",
			},
		},
	}

	dartSrc := SynthesizeLibrary(lib)

	if !strings.Contains(dartSrc, "// Library: package:example/services.dart") {
		t.Errorf("expected library header comment, got:\n%s", dartSrc)
	}
	if !strings.Contains(dartSrc, `final String apiVersion = "v1";`) {
		t.Errorf("expected top level field, got:\n%s", dartSrc)
	}
	if !strings.Contains(dartSrc, "void initializeService() {") {
		t.Errorf("expected top level method, got:\n%s", dartSrc)
	}
	if !strings.Contains(dartSrc, "class AuthService {") || !strings.Contains(dartSrc, "bool login(String user, String pass) {") {
		t.Errorf("expected class and method inside library, got:\n%s", dartSrc)
	}
}

func TestExtractSignaturePartsAndSynthesize(t *testing.T) {
	src := `// closure declared in: Outer.run
// also: Alias.foo
Future<int> compute<T, U>(String host, int port) async {
  return port;
}`
	params, tps, body := ExtractSignatureParts(src)
	if params != "String host, int port" {
		t.Fatalf("params = %q, want %q", params, "String host, int port")
	}
	if strings.Join(tps, ",") != "T,U" {
		t.Fatalf("typeParams = %v, want [T U]", tps)
	}
	if !strings.HasPrefix(body, "{") || !strings.Contains(body, "return port;") {
		t.Fatalf("unexpected body:\n%s", body)
	}

	lib := NewLibraryDecl("package:demo/net.dart")
	lib.Classes["Client"] = &ClassDecl{
		Name:       "Client",
		LibraryURL: lib.URL,
		SuperClass: "BaseClient",
		Fields: []FieldDecl{
			{Name: "port", ByteOffset: 16},
			{Name: "host", ByteOffset: 12},
		},
		Methods: []MethodDecl{
			{
				Name:        "zeta",
				ReturnType:  "Stream<int>",
				IsAsyncStar: true,
				VA:          0x2000,
				Body:        "{\n  return;\n}",
			},
			{
				Name:       "compute",
				ReturnType: "Future<int>",
				TypeParams: tps,
				Parameters: params,
				IsStatic:   true,
				IsAsync:    true,
				VA:         0x1000,
				PCOffset:   0x400,
				AlsoNames:  []string{"Alias.foo"},
				Body:       body,
			},
		},
	}

	out := SynthesizeLibrary(lib)
	for _, want := range []string{
		"class Client extends BaseClient {",
		"dynamic host; // +0xc",
		"dynamic port; // +0x10",
		"/// @va 0x1000 (pc_offset: 0x400)",
		"/// also: Alias.foo",
		"static Future<int> compute<T, U>(String host, int port) async {",
		"Stream<int> zeta() async* {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SynthesizeLibrary missing %q in:\n%s", want, out)
		}
	}
	// Fields must be sorted by ByteOffset (+0xc before +0x10) and methods by Name (compute before zeta).
	if strings.Index(out, "host;") > strings.Index(out, "port;") {
		t.Errorf("fields not deterministically sorted by offset:\n%s", out)
	}
	if strings.Index(out, "compute<T, U>") > strings.Index(out, "zeta()") {
		t.Errorf("methods not deterministically sorted by name:\n%s", out)
	}
}

func TestExtractSignaturePartsNamedRecordAndHelpers(t *testing.T) {
	// Named-field Dart 3 Record return type contains `{...}` before the body `{`.
	recSrc := `({int a, String b}) makePair<T>(dynamic arg0) {
  final t0 = _block_3(arg0);
  return t0;
}

dynamic _block_3(dynamic x) {
  return x;
}`
	params, tps, body := ExtractSignatureParts(recSrc)
	if params != "dynamic arg0" {
		t.Fatalf("params = %q, want %q", params, "dynamic arg0")
	}
	if strings.Join(tps, ",") != "T" {
		t.Fatalf("typeParams = %v, want [T]", tps)
	}
	if !strings.HasPrefix(body, "{") || !strings.Contains(body, "dynamic _block_3") {
		t.Fatalf("unexpected body:\n%s", body)
	}

	c := &ClassDecl{
		Name: "PairMaker",
		Methods: []MethodDecl{
			{
				Name:       "makePair",
				ReturnType: "?",
				TypeParams: tps,
				Parameters: params,
				IsStatic:   true,
				Body:       body,
			},
		},
	}
	clsOut := SynthesizeClass(c)
	if !strings.Contains(clsOut, "static dynamic makePair<T>(dynamic arg0) {") {
		t.Errorf("expected '?' return type to render as dynamic:\n%s", clsOut)
	}
	// Trailing `_block_3` helper must stay nested inside `makePair` (4-space indent),
	// NOT hoisted to class scope (2-space indent) with broken braces.
	if !strings.Contains(clsOut, "    dynamic _block_3(dynamic x) {") {
		t.Errorf("expected _block_3 nested inside method body:\n%s", clsOut)
	}
	if strings.Count(clsOut, "{") != strings.Count(clsOut, "}") {
		t.Errorf("unbalanced braces in synthesized class:\n%s", clsOut)
	}
}
