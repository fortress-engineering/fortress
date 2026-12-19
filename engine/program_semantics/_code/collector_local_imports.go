// Explicit, module-local Go type observations over trusted captured source bytes.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxGoModulePackages = 8
	maxGoModuleBytes    = 4096
	maxGoLocalImports   = 64
)

type goModulePackage struct {
	ImportPath string `json:"import_path"`
	Directory  string `json:"directory"`
}

type goModuleInput struct {
	RootDirectory string            `json:"root_directory"`
	Path          string            `json:"path"`
	Definition    sourceFile        `json:"definition"`
	Packages      []goModulePackage `json:"packages"`
}

type goTypeSelector struct {
	PackagePath string `json:"package_path"`
	Name        string `json:"name"`
}

type goTypeComparison struct {
	Left  goTypeSelector `json:"left"`
	Right goTypeSelector `json:"right"`
}

type goModuleRequest struct {
	goBuildRequest
	Module         *goModuleInput    `json:"module"`
	TypeComparison *goTypeComparison `json:"type_comparison,omitempty"`
}

type goModuleIdentity struct {
	RootDirectory string            `json:"root_directory"`
	Path          string            `json:"path"`
	Definition    identity          `json:"definition"`
	Packages      []goModulePackage `json:"packages"`
}

type goFieldAccess struct {
	root           *types.Var
	read, write    bool
	exitBool       *bool
	receiverStores int
}

type goSSAObservations struct {
	linearReturn  map[*types.Func]bool
	effectFree    map[*types.Func]bool
	returns       map[*types.Func]*bool
	literals      map[token.Pos]*ast.FuncLit
	returnFlow    map[token.Pos]string
	returnNegated map[token.Pos]bool // Presence proves the complete transfer, value records polarity.
	unreachable   map[token.Pos]bool
	calls         map[token.Pos]*types.Func
	fields        map[token.Pos]goFieldAccess
}

var workspaceSSA func(*goModuleImporter) goSSAObservations

type goStaticBinding struct {
	Name     string     `json:"name"`
	Variable sourceSpan `json:"variable"`
}

type goFunctionReference struct {
	StaticBinding *goStaticBinding `json:"static_binding,omitempty"`
	Package       string           `json:"package"`
	Identifier    sourceSpan       `json:"identifier"`
	Qualifier     *sourceSpan      `json:"qualifier,omitempty"`
}

type goLiteralTarget struct {
	Declaration sourceSpan  `json:"declaration"`
	Body        sourceSpan  `json:"body"`
	Variable    *sourceSpan `json:"variable,omitempty"`
}

type goModuleCall struct {
	LiteralTarget       *goLiteralTarget     `json:"literal_target,omitempty"`
	PartialReturnFlow   string               `json:"partial_return_flow,omitempty"`
	NegatesResult       bool                 `json:"negates_result,omitempty"`
	ForwardsResult      bool                 `json:"forwards_result,omitempty"`
	ConstantUnreachable bool                 `json:"constant_unreachable,omitempty"`
	StandardFunction    *goFunctionReference `json:"standard_function,omitempty"`
	LocalFunction       *goFunctionReference `json:"local_function,omitempty"`
	callObservation
	DeclarationPackage string      `json:"declaration_package,omitempty"`
	CallerKind         string      `json:"caller_kind,omitempty"`
	CallerDeclaration  *sourceSpan `json:"caller_declaration,omitempty"`
	CallerBody         *sourceSpan `json:"caller_body,omitempty"`
}

type goModuleImport struct {
	TargetPackage   string     `json:"target_package"`
	Alias           string     `json:"alias"`
	StandardLibrary bool       `json:"standard_library,omitempty"`
	Span            sourceSpan `json:"span"`
}

type goBooleanFields struct {
	Body   sourceSpan            `json:"body"`
	Fields map[string]sourceSpan `json:"fields"`
}

type goSourceDeclaration struct {
	BooleanFields *goBooleanFields `json:"boolean_fields_v1,omitempty"`
	Name          string           `json:"name"`
	Kind          string           `json:"kind"`
	TypeForm      string           `json:"type_form,omitempty"`
	TypeString    string           `json:"type_string"`
	Exported      bool             `json:"exported"`
	Span          sourceSpan       `json:"span"`
}

type goStateAccess struct {
	ReceiverAlias  *sourceSpan `json:"receiver_alias_v1,omitempty"`
	BooleanField   bool        `json:"boolean_field,omitempty"`
	ExitBool       *bool       `json:"exit_bool,omitempty"`
	ReceiverStores int         `json:"receiver_stores,omitempty"`
	Caller         sourceSpan  `json:"caller"`
	Body           sourceSpan  `json:"body"`
	Root           sourceSpan  `json:"root"`
	Base           sourceSpan  `json:"base"`
	Field          sourceSpan  `json:"field"`
	Name           string      `json:"name"`
	Receiver       bool        `json:"receiver"`
	Read           bool        `json:"read"`
	Write          bool        `json:"write"`
}

type goModuleFacts struct {
	StateAccesses      []goStateAccess        `json:"state_accesses,omitempty"`
	ImportPath         string                 `json:"import_path"`
	PackageName        string                 `json:"package_name"`
	Imports            []goModuleImport       `json:"imports"`
	Declarations       []declaration          `json:"declarations"`
	Calls              []goModuleCall         `json:"calls"`
	SourceDeclarations *[]goSourceDeclaration `json:"source_declarations,omitempty"`
}

type goTypeComparisonResult struct {
	goTypeComparison
	Identical   bool       `json:"identical"`
	LeftSource  sourceSpan `json:"left_source"`
	RightSource sourceSpan `json:"right_source"`
}

type goModuleResponse struct {
	Version        int                     `json:"schema_version"`
	Producer       string                  `json:"producer"`
	GoToolchain    string                  `json:"go_toolchain"`
	RequestSHA     string                  `json:"request_sha256,omitempty"`
	ContextSHA     string                  `json:"context_sha256,omitempty"`
	Context        *contextualIdentity     `json:"context,omitempty"`
	BuildContext   *goBuildContext         `json:"build_context,omitempty"`
	Module         *goModuleIdentity       `json:"module,omitempty"`
	Status         string                  `json:"status"`
	Diagnostic     *diagnostic             `json:"diagnostic,omitempty"`
	Selection      []goFileSelection       `json:"selection"`
	Packages       []goModuleFacts         `json:"observed_packages"`
	TypeComparison *goTypeComparisonResult `json:"type_comparison,omitempty"`
	Limitations    []string                `json:"limitations"`
}

type goModuleRefusal struct {
	Status     string
	Diagnostic diagnostic
}

func refuseGoModule(code, status string, location *sourceSpan) *goModuleRefusal {
	return &goModuleRefusal{Status: status, Diagnostic: diagnostic{Code: code, Span: location}}
}

var goSimpleDirectory = regexp.MustCompile(`^([a-z][a-z0-9]*|_code)(/([a-z][a-z0-9]*|_code))*$`)
var goModulePathPattern = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*[.][a-z]+(/[a-z][a-z0-9._-]*)*$`)
var goTypeName = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]{0,95}$`)

func specialGoPackageDirectory(value string) bool {
	for _, part := range strings.Split(value, "/") {
		switch part {
		case "internal", "vendor", "testdata":
			return true
		}
	}
	return false
}

var parseWorkspaceModule func([]byte, []goModuleInput, map[string]string) (string, bool)

func validateGoModuleDefinition(module *goModuleInput, version int, members []goModuleInput, required map[string]string) *goModuleRefusal {
	file := &module.Definition
	if file.Path != path.Join(module.RootDirectory, "go.mod") || !hostSHA.MatchString(file.SHA256) {
		return refuseGoModule("INVALID_MODULE_DEFINITION_IDENTITY", "INVALID_REQUEST", nil)
	}
	if len(file.Base64) > base64.StdEncoding.EncodedLen(maxGoModuleBytes) {
		return refuseGoModule("MODULE_DEFINITION_BYTE_LIMIT", "RESOURCE_LIMIT", nil)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(file.Base64)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != file.Base64 {
		return refuseGoModule("INVALID_BASE64", "INVALID_REQUEST", nil)
	}
	if len(decoded) > maxGoModuleBytes {
		return refuseGoModule("MODULE_DEFINITION_BYTE_LIMIT", "RESOURCE_LIMIT", nil)
	}
	if sha(decoded) != file.SHA256 {
		return refuseGoModule("MODULE_DEFINITION_DIGEST_MISMATCH", "INVALID_REQUEST", nil)
	}
	if version == 9 {
		if parseWorkspaceModule == nil {
			return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		name, ok := parseWorkspaceModule(decoded, members, required)
		if !ok {
			return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		if name != module.Path {
			return refuseGoModule("MODULE_PATH_MISMATCH", "INVALID_REQUEST", nil)
		}
		return nil
	}
	// This closed scope admits only a module directive followed by a Go version.
	// All dependency, workspace, toolchain, and other directives require separate context.
	lines := make([][]string, 0, 2)
	for _, line := range strings.Split(strings.ReplaceAll(string(decoded), "\r\n", "\n"), "\n") {
		if strings.ContainsRune(line, '\r') {
			return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		if tokens := strings.Fields(line); len(tokens) > 0 {
			lines = append(lines, tokens)
		}
	}
	if !utf8.Valid(decoded) || len(lines) != 2 || len(lines[0]) != 2 ||
		len(lines[1]) != 2 || lines[0][0] != "module" || lines[1][0] != "go" ||
		lines[1][1] != "1.22" {
		return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
	}
	if lines[0][1] != module.Path {
		return refuseGoModule("MODULE_PATH_MISMATCH", "INVALID_REQUEST", nil)
	}
	for _, b := range decoded {
		if (b < 32 && b != '\t' && b != '\n' && b != '\r') || b >= 127 {
			return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
	}
	return nil
}

func (module *goModuleInput) importPath(directory string) string {
	if directory == "." {
		return module.Path
	}
	return module.Path + "/" + directory
}

func validateGoModule(req *goModuleRequest) *goModuleRefusal {
	context := req.goBuildRequest
	context.Version = 2
	if code := validateGoBuildContext(&context); code != "" {
		status := "UNSUPPORTED"
		if code == "INVALID_REQUEST_CONTEXT" {
			status = "INVALID_REQUEST"
		}
		if code == "BUILD_TAG_LIMIT" {
			status = "RESOURCE_LIMIT"
		}
		return refuseGoModule(code, status, nil)
	}
	module := req.Module
	if req.Version != 3 || module == nil || len(module.Packages) == 0 {
		return refuseGoModule("INVALID_MODULE_REQUEST_CONTEXT", "INVALID_REQUEST", nil)
	}
	if req.GoVersion != "go1.22" || req.TargetArch != "amd64" ||
		runtime.GOARCH != "amd64" || (runtime.GOOS != "windows" && runtime.GOOS != "linux") ||
		(runtime.Version() != "go1.22.12" && runtime.Version() != "go1.22.2") ||
		os.Getenv("GODEBUG") != "gotypesalias=0" {
		return refuseGoModule("MODULE_TOOLCHAIN_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
	}
	if len(module.Packages) > maxGoModulePackages {
		return refuseGoModule("PACKAGE_COUNT_LIMIT", "RESOURCE_LIMIT", nil)
	}
	if !validSlashPath(module.Path) || !goModulePathPattern.MatchString(module.Path) ||
		specialGoPackageDirectory(module.Path) ||
		(module.RootDirectory != "." && !validSlashPath(module.RootDirectory)) {
		return refuseGoModule("MODULE_PATH_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
	}
	if failure := validateGoModuleDefinition(module, 3, nil, nil); failure != nil {
		return failure
	}
	dirs := make(map[string]bool, len(module.Packages))
	for _, entry := range module.Packages {
		if entry.Directory != "." && (!goSimpleDirectory.MatchString(entry.Directory) ||
			!validSlashPath(entry.Directory) || specialGoPackageDirectory(entry.Directory)) {
			return refuseGoModule("PACKAGE_DIRECTORY_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		if entry.ImportPath != module.importPath(entry.Directory) || !validSlashPath(entry.ImportPath) ||
			dirs[entry.Directory] {
			return refuseGoModule("INVALID_MODULE_PACKAGE_MAPPING", "INVALID_REQUEST", nil)
		}
		dirs[entry.Directory] = true
	}
	slices.SortFunc(module.Packages, func(left, right goModulePackage) int {
		return strings.Compare(left.ImportPath, right.ImportPath)
	})
	if req.TypeComparison != nil {
		for _, selector := range []goTypeSelector{req.TypeComparison.Left, req.TypeComparison.Right} {
			if !validSlashPath(selector.PackagePath) || !goTypeName.MatchString(selector.Name) {
				return refuseGoModule("INVALID_TYPE_SELECTOR", "INVALID_REQUEST", nil)
			}
		}
	}
	return nil
}

type loadedGoModulePackage struct {
	source []sourceFile
	files  []*ast.File
	info   *types.Info
	pkg    *types.Package
	active bool
}

type goModuleImporter struct {
	request          goModuleRequest
	workspace        bool
	callOwnership    bool
	receiverIdentity bool
	sourceProfile    bool
	standardImporter types.Importer
	standardNames    map[string]bool
	packages         []goModulePackage
	positions        *token.FileSet
	members          map[string]*loadedGoModulePackage
	selection        map[string]goFileSelection
	failure          *goModuleRefusal
	nodes            int
	imports          int
}

func newGoModuleImporter(req goModuleRequest) (*goModuleImporter, *goModuleRefusal) {
	graph := &goModuleImporter{
		request: req, packages: req.Module.Packages, positions: token.NewFileSet(),
		members:   make(map[string]*loadedGoModulePackage, len(req.Module.Packages)),
		selection: make(map[string]goFileSelection, len(req.Files)),
	}
	dirs := make(map[string]*loadedGoModulePackage, len(req.Module.Packages))
	for _, entry := range req.Module.Packages {
		member := &loadedGoModulePackage{}
		graph.members[entry.ImportPath] = member
		dirs[path.Join(req.Module.RootDirectory, entry.Directory)] = member
	}
	for _, source := range req.Files {
		member := dirs[path.Dir(source.Path)]
		if member == nil {
			return nil, refuseGoModule("SOURCE_OUTSIDE_MODULE_PACKAGE_MAPPING", "INVALID_REQUEST", nil)
		}
		member.source = append(member.source, source)
		graph.selection[source.Path] = goFileSelection{
			Path: source.Path, SHA256: source.SHA256, Disposition: "UNVISITED_MODULE_PACKAGE",
		}
	}
	if graph.members[req.PackagePath] == nil {
		return nil, refuseGoModule("ENTRY_PACKAGE_MAPPING_MISSING", "INVALID_REQUEST", nil)
	}
	return graph, nil
}

func (graph *goModuleImporter) resolve(name string, location *sourceSpan) *goModuleRefusal {
	if name == "C" {
		return refuseGoModule("CGO_CONTEXT_UNSUPPORTED", "UNSUPPORTED", location)
	}
	if name == "." || name == ".." || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
		return refuseGoModule("RELATIVE_IMPORT_UNSUPPORTED", "UNSUPPORTED", location)
	}
	if graph.workspace {
		if graph.members[name] == nil && !graph.standardNames[name] {
			return refuseGoModule("EXTERNAL_IMPORT_UNSUPPORTED", "UNSUPPORTED", location)
		}
		return nil
	}
	root := graph.request.Module.Path
	if name != root && !strings.HasPrefix(name, root+"/") {
		return refuseGoModule("EXTERNAL_IMPORT_UNSUPPORTED", "UNSUPPORTED", location)
	}
	if name != root {
		dir := strings.TrimPrefix(name, root+"/")
		if !goSimpleDirectory.MatchString(dir) || specialGoPackageDirectory(dir) {
			return refuseGoModule("PACKAGE_DIRECTORY_CONTEXT_UNSUPPORTED", "UNSUPPORTED", location)
		}
	}
	if graph.members[name] == nil {
		return refuseGoModule("MISSING_LOCAL_PACKAGE", "UNSUPPORTED", location)
	}
	return nil
}

func (graph *goModuleImporter) Import(name string) (*types.Package, error) {
	if graph.standardNames[name] {
		pkg, err := graph.standardImporter.Import(name)
		if err != nil && graph.failure == nil {
			graph.failure = refuseGoModule("STANDARD_EXPORT_UNAVAILABLE", "UNSUPPORTED", nil)
		}
		return pkg, err
	}
	failure := graph.resolve(name, nil)
	if failure == nil {
		failure = graph.load(name)
	}
	if failure != nil {
		if graph.failure == nil {
			graph.failure = failure
		}
		return nil, errors.New(failure.Diagnostic.Code)
	}
	return graph.members[name].pkg, nil
}

func (graph *goModuleImporter) load(name string) *goModuleRefusal {
	member := graph.members[name]
	if member.active {
		return refuseGoModule("CYCLIC_LOCAL_IMPORT", "INVALID_SOURCE", nil)
	}
	if member.pkg != nil {
		return nil
	}
	member.active = true
	defer func() { member.active = false }()
	for _, source := range member.source {
		selection, file := selectedGoFile(graph.request.goBuildRequest, source, graph.positions, &graph.nodes, true)
		graph.selection[selection.Path] = selection
		if status := goSelectionFailureStatus(selection.Disposition); status != "" {
			return refuseGoModule(selection.Disposition, status, nil)
		}
		if file == nil {
			continue
		}
		if file.Name.Name == "main" {
			return refuseGoModule("MAIN_PACKAGE_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		for _, entry := range file.Imports {
			graph.imports++
			if graph.imports > maxGoLocalImports {
				return refuseGoModule("MODULE_IMPORT_COUNT_LIMIT", "RESOURCE_LIMIT", nil)
			}
			loc := span(graph.positions, entry.Path.Pos(), entry.Path.End())
			target, err := strconv.Unquote(entry.Path.Value)
			if err != nil {
				return refuseGoModule("INVALID_GO_IMPORT", "INVALID_SOURCE", &loc)
			}
			// Reject special and external imports before go/types can synthesize a
			// package for them without consulting the importer.
			if failure := graph.resolve(target, &loc); failure != nil {
				return failure
			}
		}
		member.files = append(member.files, file)
	}
	if len(member.files) == 0 {
		return refuseGoModule("NO_TARGET_PACKAGE_SOURCE", "UNSUPPORTED", nil)
	}
	member.info = &types.Info{
		Defs: make(map[*ast.Ident]types.Object), Uses: make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	if graph.standardImporter != nil && workspaceSSA != nil {
		member.info.Types = make(map[ast.Expr]types.TypeAndValue)
		member.info.Implicits = make(map[ast.Node]types.Object)
		member.info.Scopes = make(map[ast.Node]*types.Scope)
		member.info.FileVersions = make(map[*ast.File]string)
	}
	config := types.Config{GoVersion: graph.request.GoVersion, Sizes: types.SizesFor("gc", graph.request.TargetArch),
		Importer: graph}
	pkg, err := config.Check(name, graph.positions, member.files, member.info)
	if err != nil {
		if graph.failure != nil {
			return graph.failure
		}
		var location *sourceSpan
		if typed, ok := err.(types.Error); ok {
			location = point(graph.positions.PositionFor(typed.Pos, false))
		}
		return refuseGoModule("TYPE_CHECK_REJECTED", "INVALID_SOURCE", location)
	}
	member.pkg = pkg
	return nil
}

func goModuleDeclaration(decl *ast.FuncDecl, function *types.Func, positions *token.FileSet, receiverIdentity bool) declaration {
	kind, implementation := "FUNCTION", "SOURCE_BODY"
	if decl.Recv != nil {
		kind = "METHOD"
	}
	if decl.Body == nil {
		implementation = "EXTERNAL_BODY_UNOBSERVED"
	}
	receiverType := ""
	if receiverIdentity && decl.Recv != nil {
		receiver := function.Type().(*types.Signature).Recv()
		if receiver != nil {
			receiverType = types.TypeString(receiver.Type(), func(pkg *types.Package) string { return pkg.Path() })
		}
	}
	return declaration{Implementation: implementation, Name: decl.Name.Name, Kind: kind, ReceiverType: receiverType,
		Signature: types.TypeString(function.Type(), func(pkg *types.Package) string { return pkg.Path() }),
		Span:      span(positions, decl.Name.Pos(), decl.Name.End())}
}

// A field exists even when no observed method ever selects it. Use the
// checked struct, not the underlying kind of a distinct named scalar.
func declaredBooleanFields(spec ast.Spec, object types.Object, positions *token.FileSet) *goBooleanFields {
	syntax := spec.(*ast.TypeSpec).Type.(*ast.StructType)
	body := span(positions, syntax.Fields.Pos(), syntax.Fields.End())
	record := &goBooleanFields{body, make(map[string]sourceSpan)}
	structure := object.Type().Underlying().(*types.Struct)
	for i := 0; i < structure.NumFields(); i++ {
		field := structure.Field(i)
		if field.Name() != "_" && types.Identical(field.Type(), types.Typ[types.Bool]) {
			record.Fields[field.Name()] = span(positions, field.Pos(), field.Pos()+token.Pos(len(field.Name())))
		}
	}
	return record
}

func goTopLevelSourceDeclarations(node ast.Decl, info *types.Info, positions *token.FileSet, includeFields bool) ([]goSourceDeclaration, *goModuleRefusal) {
	group, ok := node.(*ast.GenDecl)
	if !ok || (group.Tok != token.TYPE && group.Tok != token.CONST && group.Tok != token.VAR) {
		return nil, nil
	}
	result := []goSourceDeclaration{}
	for _, spec := range group.Specs {
		names, typeForm := goSourceSpec(spec)
		for _, name := range names {
			if name.Name == "_" {
				continue
			}
			object := info.Defs[name]
			if object == nil || object.Type() == nil {
				return nil, refuseGoModule("GO_UNRESOLVED_SOURCE_DECLARATION", "UNSUPPORTED", nil)
			}
			kind := "TYPE"
			if group.Tok == token.CONST {
				kind = "CONSTANT"
			} else if group.Tok == token.VAR {
				kind = "VARIABLE"
			}
			typeName := types.TypeString(object.Type(), func(pkg *types.Package) string { return pkg.Path() })
			if len(typeName) > maxTypeBytes {
				return nil, refuseGoModule("GO_OBSERVATION_LIMIT", "RESOURCE_LIMIT", nil)
			}
			var fields *goBooleanFields
			if includeFields && typeForm == "STRUCT" {
				fields = declaredBooleanFields(spec, object, positions)
			}
			result = append(result, goSourceDeclaration{
				BooleanFields: fields,
				Name:          name.Name, Kind: kind, TypeForm: typeForm, TypeString: typeName,
				Exported: ast.IsExported(name.Name), Span: span(positions, name.Pos(), name.End()),
			})
		}
	}
	return result, nil
}

func nullaryBool(sig *types.Signature) bool {
	return sig.Recv() == nil && sig.TypeParams().Len() == 0 && sig.Params().Len() == 0 &&
		sig.Results().Len() == 1 && sig.Results().At(0).Type() == types.Typ[types.Bool] &&
		sig.Results().At(0).Name() == ""
}

// Join SSA memory operations to direct source selectors in the owning package.
// A selector alone is insufficient evidence of either a load or a store.
func (out goSSAObservations) stateAccess(expr *ast.SelectorExpr, info *types.Info, pkg *types.Package, positions *token.FileSet, caller, body sourceSpan) (goStateAccess, bool) {
	access, ok := out.fields[expr.Sel.Pos()]
	if !ok {
		return goStateAccess{}, false
	}
	operand := ast.Unparen(expr.X)
	if star, ok := operand.(*ast.StarExpr); ok {
		operand = ast.Unparen(star.X)
	}
	base, simple := operand.(*ast.Ident)
	sel := info.Selections[expr]
	root := access.root
	if !simple || sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 ||
		root.Pkg() != pkg {
		return goStateAccess{}, false
	}
	var alias *sourceSpan
	if info.Uses[base] != root {
		// observeField traced the field address to the original receiver
		// parameter. Bind the distinct local spelling to its own declaration.
		local, ok := info.Uses[base].(*types.Var)
		_, pointer := root.Type().(*types.Pointer)
		if !ok || !pointer || root.Parent() == pkg.Scope() || local.Pkg() != pkg ||
			local.IsField() || !local.Pos().IsValid() || !types.Identical(local.Type(), root.Type()) {
			return goStateAccess{}, false
		}
		declaration := span(positions, local.Pos(), local.Pos()+token.Pos(len(local.Name())))
		if declaration.Path != body.Path || declaration.StartByte <= body.StartByte || declaration.EndByte >= positions.File(base.Pos()).Offset(base.Pos()) {
			return goStateAccess{}, false
		}
		alias = &declaration
	}
	return goStateAccess{
		ReceiverAlias:  alias,
		BooleanField:   root.Parent() != pkg.Scope() && types.Identical(sel.Type(), types.Typ[types.Bool]),
		ReceiverStores: access.receiverStores,
		ExitBool:       access.exitBool, Caller: caller, Body: body,
		Root:  span(positions, root.Pos(), root.Pos()+token.Pos(len(root.Name()))),
		Base:  span(positions, base.Pos(), base.End()),
		Field: span(positions, expr.Sel.Pos(), expr.Sel.End()),
		Name:  expr.Sel.Name, Receiver: root.Parent() != pkg.Scope(),
		Read: access.read, Write: access.write,
	}, true
}

func (graph *goModuleImporter) facts() ([]goModuleFacts, *goModuleRefusal) {
	packages := []goModuleFacts{}
	var observations goSSAObservations
	if graph.standardImporter != nil && workspaceSSA != nil {
		observations = workspaceSSA(graph)
	}
	staticCalls := observations.calls
	bindings := make(map[*types.Func]declaration)
	sources := make(map[string]string)
	total := 0
	for _, identity := range graph.packages {
		entry := graph.members[identity.ImportPath]
		if entry.pkg == nil {
			continue
		}
		facts := goModuleFacts{ImportPath: identity.ImportPath, PackageName: entry.pkg.Name(),
			Imports: []goModuleImport{}, Declarations: []declaration{}, Calls: []goModuleCall{}}
		if graph.sourceProfile {
			empty := []goSourceDeclaration{}
			facts.SourceDeclarations = &empty
		}
		for _, file := range entry.files {
			sources[graph.positions.PositionFor(file.Pos(), false).Filename] = facts.ImportPath
			for _, spec := range file.Imports {
				// A complete type check establishes the dependency in this package
				// universe. Retain the exact import spelling's physical span.
				name, _ := strconv.Unquote(spec.Path.Value)
				alias := ""
				if member := graph.members[name]; member != nil {
					alias = member.pkg.Name()
				} else if graph.standardNames[name] {
					pkg, err := graph.standardImporter.Import(name)
					if err != nil || pkg == nil || !pkg.Complete() {
						return nil, refuseGoModule("STANDARD_EXPORT_UNAVAILABLE", "UNSUPPORTED", nil)
					}
					alias = pkg.Name()
				} else {
					return nil, refuseGoModule("EXTERNAL_IMPORT_UNSUPPORTED", "UNSUPPORTED", nil)
				}
				if spec.Name != nil {
					alias = spec.Name.Name
				}
				facts.Imports = append(facts.Imports, goModuleImport{TargetPackage: name, Alias: alias,
					StandardLibrary: graph.standardNames[name],
					Span:            span(graph.positions, spec.Path.Pos(), spec.Path.End())})
			}
			for _, node := range file.Decls {
				if graph.sourceProfile {
					declarations, failure := goTopLevelSourceDeclarations(node, entry.info, graph.positions, graph.standardImporter != nil)
					if failure != nil {
						return nil, failure
					}
					for _, decl := range declarations {
						if decl.BooleanFields != nil {
							total += len(decl.BooleanFields.Fields)
						}
					}
					total += len(declarations)
					if total > maxRecords {
						return nil, refuseGoModule("GO_OBSERVATION_LIMIT", "RESOURCE_LIMIT", nil)
					}
					*facts.SourceDeclarations = append(*facts.SourceDeclarations, declarations...)
				}
				decl, isFunc := node.(*ast.FuncDecl)
				if !isFunc || decl.Name.Name == "_" {
					continue
				}
				function, bound := entry.info.Defs[decl.Name].(*types.Func)
				if !bound {
					return nil, refuseGoModule("GO_UNRESOLVED_DECLARATION", "UNSUPPORTED", nil)
				}
				fact := goModuleDeclaration(decl, function, graph.positions, graph.receiverIdentity)
				fact.ConstantBoolReturn = observations.returns[function]
				fact.EffectFreeBody = observations.effectFree[function]
				fact.LinearReturn = observations.linearReturn[function]
				total++
				if total > maxRecords || len(fact.Signature) > maxTypeBytes {
					return nil, refuseGoModule("GO_OBSERVATION_LIMIT", "RESOURCE_LIMIT", nil)
				}
				facts.Declarations = append(facts.Declarations, fact)
				bindings[function.Origin()] = fact
			}
		}
		if graph.sourceProfile {
			slices.SortFunc(*facts.SourceDeclarations, func(left, right goSourceDeclaration) int {
				if left.Span.Path != right.Span.Path {
					return strings.Compare(left.Span.Path, right.Span.Path)
				}
				return left.Span.StartByte - right.Span.StartByte
			})
		}
		packages = append(packages, facts)
	}
	for index := range packages {
		facts := &packages[index]
		entry := graph.members[facts.ImportPath]
		var literalAccesses []goStateAccess
		for _, file := range entry.files {
			var walkCalls func(ast.Node, string, *sourceSpan, *sourceSpan)
			walkCalls = func(root ast.Node, callerKind string, callerDeclaration, callerBody *sourceSpan) {
				activations := make(map[*ast.CallExpr]string)
				origins := make(map[*types.Func]ast.Expr)
				ast.Inspect(root, func(node ast.Node) bool {
					if total > maxRecords {
						return false
					}
					if literal, ok := node.(*ast.FuncLit); ok && node != root && graph.callOwnership {
						declaration := span(graph.positions, literal.Type.Func, literal.Type.Func+token.Pos(len("func")))
						body := span(graph.positions, literal.Body.Lbrace, literal.Body.Rbrace+1)
						walkCalls(literal.Body, "FUNCTION_LITERAL", &declaration, &body)
						return false
					}
					switch current := node.(type) {
					case *ast.SelectorExpr:
						if callerKind == "FUNCTION" || callerKind == "FUNCTION_LITERAL" {
							if access, ok := observations.stateAccess(current, entry.info, entry.pkg, graph.positions, *callerDeclaration, *callerBody); ok {
								total++
								if callerKind == "FUNCTION_LITERAL" {
									literalAccesses = append(literalAccesses, access)
								} else {
									facts.StateAccesses = append(facts.StateAccesses, access)
								}
							}
						}
						if staticCalls != nil && entry.info.Selections[current] == nil {
							if fn, ok := entry.info.Uses[current.Sel].(*types.Func); ok {
								origins[fn] = current
							}
						}
					case *ast.Ident:
						if fn, ok := entry.info.Uses[current].(*types.Func); staticCalls != nil && ok {
							if _, seen := origins[fn]; !seen {
								origins[fn] = current
							}
						}
					case *ast.GoStmt:
						activations[current.Call] = "GOROUTINE"
					case *ast.DeferStmt:
						activations[current.Call] = "DEFERRED"
					case *ast.CallExpr:
						total++
						if total > maxRecords {
							return false
						}
						activation := activations[current]
						if activation == "" {
							activation = "ORDINARY"
						}
						row := classify(current, entry.info, graph.positions, activation, bindings)
						observed := goModuleCall{callObservation: row, ConstantUnreachable: observations.unreachable[current.Lparen]}
						if target := staticCalls[current.Lparen]; target != nil && row.Resolution == "UNRESOLVED_INTERFACE_DISPATCH" {
							if decl, ok := bindings[target]; ok && decl.Kind == "METHOD" && decl.Name == row.Name && decl.Implementation == "SOURCE_BODY" {
								observed.Resolution = "STATIC_INTERFACE_METHOD"
								observed.Declaration = &decl.Span
							}
						}
						fn := row.externalFunction
						expression := goCalleeExpression(current.Fun, entry.info)
						if literal := observations.literals[current.Lparen]; literal != nil && callerBody != nil {
							target := goLiteralTarget{
								Declaration: span(graph.positions, literal.Type.Func, literal.Type.Func+token.Pos(len("func"))),
								Body:        span(graph.positions, literal.Body.Lbrace, literal.Body.Rbrace+1),
							}
							if variable, ok := expression.(*ast.Ident); ok && row.Resolution == "UNRESOLVED_FUNCTION_VALUE" {
								id := span(graph.positions, variable.Pos(), variable.End())
								target.Variable = &id
							}
							if target.Variable != nil || expression == literal {
								observed.LiteralTarget = &target
								observed.Resolution = "STATIC_FUNCTION_LITERAL"
							}
						}
						var binding *goStaticBinding
						if variable, ok := expression.(*ast.Ident); ok && row.Resolution == "UNRESOLVED_FUNCTION_VALUE" {
							if target := staticCalls[current.Lparen]; target != nil && origins[target] != nil && target.Pkg() != nil {
								fn, expression = target, origins[target]
								binding = &goStaticBinding{Name: fn.Name(), Variable: span(graph.positions, variable.Pos(), variable.End())}
							}
						}
						if fn != nil && fn.Pkg().Scope().Lookup(fn.Name()) == fn {
							target := &goFunctionReference{Package: fn.Pkg().Path(), StaticBinding: binding}
							switch callee := expression.(type) {
							case *ast.Ident:
								target.Identifier = span(graph.positions, callee.Pos(), callee.End())
							case *ast.SelectorExpr:
								qualifier := span(graph.positions, callee.X.Pos(), callee.X.End())
								target.Qualifier = &qualifier
								target.Identifier = span(graph.positions, callee.Sel.Pos(), callee.Sel.End())
							}
							if local, ok := bindings[fn]; ok && binding != nil && local.Implementation == "SOURCE_BODY" {
								observed.LocalFunction = target
								observed.Resolution = "STATIC_FUNCTION_VALUE"
								observed.Declaration = &local.Span
							} else if graph.standardNames[target.Package] {
								// Only credit the exact package object loaded from the selected export set.
								pkg, err := graph.standardImporter.Import(target.Package)
								if err == nil && pkg == fn.Pkg() {
									observed.StandardFunction = target
								}
							}
						}
						if graph.callOwnership {
							observed.CallerKind = callerKind
							if negated, proven := observations.returnNegated[current.Lparen]; proven && callerKind == "FUNCTION" &&
								(observed.Resolution == "DIRECT_FUNCTION" || observed.Resolution == "STATIC_FUNCTION_VALUE") {
								observed.ForwardsResult = !negated
								observed.NegatesResult = negated
							}
							if callerKind == "FUNCTION" &&
								activation == "ORDINARY" && observed.Declaration != nil && !observed.ConstantUnreachable &&
								(observed.Resolution == "DIRECT_FUNCTION" || observed.Resolution == "STATIC_FUNCTION_VALUE") {
								observed.PartialReturnFlow = observations.returnFlow[current.Lparen]
							}
							observed.CallerDeclaration = callerDeclaration
							observed.CallerBody = callerBody
						}
						if observed.Declaration != nil {
							observed.DeclarationPackage = sources[observed.Declaration.Path]
						}
						facts.Calls = append(facts.Calls, observed)
					}
					return true
				})
			}
			if graph.callOwnership {
				for _, node := range file.Decls {
					switch declaration := node.(type) {
					case *ast.FuncDecl:
						if declaration.Body != nil {
							name := span(graph.positions, declaration.Name.Pos(), declaration.Name.End())
							body := span(graph.positions, declaration.Body.Lbrace, declaration.Body.Rbrace+1)
							walkCalls(declaration.Body, "FUNCTION", &name, &body)
						}
					case *ast.GenDecl:
						walkCalls(declaration, "PACKAGE_INITIALIZER", nil, nil)
					}
				}
			} else {
				walkCalls(file, "", nil, nil)
			}
			if total > maxRecords {
				return nil, refuseGoModule("GO_OBSERVATION_LIMIT", "RESOURCE_LIMIT", nil)
			}
		}
		if len(literalAccesses) != 0 {
			invoked := make(map[sourceSpan]bool)
			for _, call := range facts.Calls {
				if call.LiteralTarget != nil {
					invoked[call.LiteralTarget.Declaration] = true
				}
			}
			for _, access := range literalAccesses {
				if invoked[access.Caller] {
					facts.StateAccesses = append(facts.StateAccesses, access)
				}
			}
		}
		if observations.effectFree != nil {
			facts.reconcileBodyBounds()
		}
	}
	return packages, nil
}

// Reconcile only after the source walk. SSA can fold source calls, and
// not every field address has a supported source selector. Preserve the
// individual witnesses without claiming a complete body in either case.
func (facts *goModuleFacts) reconcileBodyBounds() {
	counts := make(map[sourceSpan]int)
	forwarding := make(map[sourceSpan]bool)
	for _, access := range facts.StateAccesses {
		counts[access.Caller]++
		forwarding[access.Caller] = false
	}
	for _, call := range facts.Calls {
		if call.CallerDeclaration != nil {
			span := *call.CallerDeclaration
			if !call.ConstantUnreachable {
				_, occupied := forwarding[span]
				forwarding[span] = !occupied && call.Declaration != nil && (call.ForwardsResult || call.PartialReturnFlow == "DIRECT")
			}
			counts[span] = -1
		}
	}
	for i, decl := range facts.Declarations {
		if counts[decl.Span] != 0 {
			facts.Declarations[i].EffectFreeBody = false
		}
		direct, occupied := forwarding[decl.Span]
		if (decl.ConstantBoolReturn != nil && occupied) || (decl.ConstantBoolReturn == nil && !direct) {
			facts.Declarations[i].LinearReturn = false
		}
	}
	for i, access := range facts.StateAccesses {
		if access.ReceiverStores != counts[access.Caller] {
			facts.StateAccesses[i].ReceiverStores = 0
		}
	}
}

func (graph *goModuleImporter) compare(request *goTypeComparison) (*goTypeComparisonResult, *goModuleRefusal) {
	if request == nil {
		return nil, nil
	}
	result := goTypeComparisonResult{goTypeComparison: *request}
	first := func(selector goTypeSelector, source *sourceSpan) *types.TypeName {
		member := graph.members[selector.PackagePath]
		if member == nil || member.pkg == nil {
			return nil
		}
		value, ok := member.pkg.Scope().Lookup(selector.Name).(*types.TypeName)
		if !ok || !value.Pos().IsValid() {
			return nil
		}
		*source = span(graph.positions, value.Pos(), value.Pos()+token.Pos(len(value.Name())))
		return value
	}
	left, right := first(request.Left, &result.LeftSource), first(request.Right, &result.RightSource)
	if left == nil || right == nil {
		return nil, refuseGoModule("TYPE_IDENTITY_UNAVAILABLE", "UNSUPPORTED", nil)
	}
	result.Identical = types.Identical(left.Type(), right.Type())
	return &result, nil
}

func baseGoModuleResult(requestSHA string) goModuleResponse {
	return goModuleResponse{Version: 3, Producer: "fortress.go-module-observations@0.1.0",
		GoToolchain: runtime.Version(), RequestSHA: requestSHA, Selection: []goFileSelection{},
		Packages: []goModuleFacts{}, Limitations: []string{
			"HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_MODULE_AND_CONTEXT",
			"ONLY_REACHABLE_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
			"NO_EXTERNAL_STANDARD_LIBRARY_CGO_WORKSPACE_OR_GENERATED_CONTEXT",
			"BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
			"NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
			"INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
		}}
}

func (result goModuleResponse) refused(failure *goModuleRefusal) goModuleResponse {
	result.Status, result.Diagnostic = failure.Status, &failure.Diagnostic
	return result
}

func observeGoModule(raw []byte) goModuleResponse {
	result := baseGoModuleResult(sha(raw))
	var req goModuleRequest
	if code := decodeGoBuildWire(raw, &req); code != "" {
		return result.refused(refuseGoModule(code, "INVALID_REQUEST", nil))
	}
	if failure := validateGoModule(&req); failure != nil {
		return result.refused(failure)
	}
	if code := decodeGoBuildFiles(req.Files, false); code != "" {
		status := "INVALID_REQUEST"
		if strings.HasSuffix(code, "_LIMIT") {
			status = "RESOURCE_LIMIT"
		}
		return result.refused(refuseGoModule(code, status, nil))
	}
	graph, failure := newGoModuleImporter(req)
	if failure != nil {
		return result.refused(failure)
	}
	context := contextualIdentity{req.PackagePath, req.GoVersion, req.TargetOS, req.TargetArch,
		make([]identity, 0, len(req.Files))}
	for _, source := range req.Files {
		context.Files = append(context.Files, identity{source.Path, source.SHA256})
	}
	module := goModuleIdentity{req.Module.RootDirectory, req.Module.Path,
		identity{req.Module.Definition.Path, req.Module.Definition.SHA256}, req.Module.Packages}
	result.Context, result.BuildContext, result.Module = &context, req.BuildContext, &module
	contextBytes, _ := json.Marshal(struct {
		SourceContext *contextualIdentity `json:"source_context"`
		BuildContext  *goBuildContext     `json:"build_context"`
		Module        *goModuleIdentity   `json:"module"`
	}{&context, req.BuildContext, &module})
	result.ContextSHA = sha(contextBytes)

	failure = graph.load(req.PackagePath)
	for _, source := range req.Files {
		result.Selection = append(result.Selection, graph.selection[source.Path])
	}
	if failure != nil {
		return result.refused(failure)
	}
	comparison, failure := graph.compare(req.TypeComparison)
	if failure != nil {
		return result.refused(failure)
	}
	facts, failure := graph.facts()
	if failure != nil {
		return result.refused(failure)
	}
	result.Status, result.Packages, result.TypeComparison = "OBSERVED", facts, comparison
	return result
}

func executeGoModule() int {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxWireBytes+1))
	var result goModuleResponse
	switch {
	case err != nil:
		result = baseGoModuleResult("").refused(refuseGoModule("STDIN_READ_FAILURE", "INVALID_REQUEST", nil))
	case len(raw) > maxWireBytes:
		result = baseGoModuleResult("").refused(refuseGoModule("REQUEST_BYTE_LIMIT", "RESOURCE_LIMIT", nil))
	default:
		result = observeGoModule(raw)
	}
	wire, err := json.Marshal(result)
	if err != nil {
		return 2
	}
	if len(wire)+1 > maxWireBytes {
		limited := baseGoModuleResult(result.RequestSHA).refused(refuseGoModule("RESPONSE_BYTE_LIMIT", "RESOURCE_LIMIT", nil))
		wire, _ = json.Marshal(limited)
	}
	if _, err := os.Stdout.Write(append(wire, '\n')); err != nil {
		return 2
	}
	return 0
}

var _ = registerGoModuleMode()

func registerGoModuleMode() bool {
	goLocalImportsMode = executeGoModule
	return true
}
