// Explicit, bounded Go workspace package graph from pinned exact source bytes.
package main

import (
	"encoding/base64"
	"encoding/json"
	"go/token"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"
)

const maxGoWorkspaceModules = 8

// Supplement the workspace importer only. Standalone operations remain
// bound to the historical os closure and its own declaration identities.
func workspaceLibrary() (*goFilesystemLibrary, bool) {
	if goFilesystemAssets == nil || goFilesystemAssets.files == nil {
		return nil, false
	}
	library := *goFilesystemAssets
	library.exports = make(map[string]string, len(goFilesystemAssets.exports)+2)
	for name, ref := range goFilesystemAssets.exports {
		library.exports[name] = ref
	}
	for _, name := range []string{"context", "net"} {
		file, err := library.files.Open("exports/" + name + ".a")
		if err != nil {
			return nil, false
		}
		data, err := io.ReadAll(io.LimitReader(file, maxGoExportBytes+1))
		file.Close()
		if err != nil || len(data) == 0 || len(data) > maxGoExportBytes {
			return nil, false
		}
		library.exports[name] = sha(data)
	}
	return &library, true
}

// Replacement modules contribute imported production packages only.
// They never extend the workspace's entry points or test roots.
type localReplacement[T any] struct {
	Version string `json:"version"`
	Module  T      `json:"module"`
}

type goWorkspaceInput struct {
	Definition   sourceFile                        `json:"definition"`
	Modules      []goModuleInput                   `json:"modules"`
	Replacements []localReplacement[goModuleInput] `json:"local_replacements,omitempty"`
}

type goWorkspaceRequest struct {
	goBuildRequest
	Workspace      *goWorkspaceInput `json:"workspace"`
	TypeComparison *goTypeComparison `json:"type_comparison,omitempty"`
}

type goWorkspaceIdentity struct {
	Definition   identity                             `json:"definition"`
	Modules      []goModuleIdentity                   `json:"modules"`
	Replacements []localReplacement[goModuleIdentity] `json:"local_replacements,omitempty"`
}

type goWorkspaceResponse struct {
	Version              int                     `json:"schema_version"`
	Producer             string                  `json:"producer"`
	GoToolchain          string                  `json:"go_toolchain"`
	RequestSHA           string                  `json:"request_sha256,omitempty"`
	ContextSHA           string                  `json:"context_sha256,omitempty"`
	Context              *contextualIdentity     `json:"context,omitempty"`
	BuildContext         *goBuildContext         `json:"build_context,omitempty"`
	Workspace            *goWorkspaceIdentity    `json:"workspace,omitempty"`
	StandardExportSetRef string                  `json:"standard_export_set_ref,omitempty"`
	Status               string                  `json:"status"`
	Diagnostic           *diagnostic             `json:"diagnostic,omitempty"`
	Selection            []goFileSelection       `json:"selection"`
	Packages             []goModuleFacts         `json:"observed_packages"`
	TypeComparison       *goTypeComparisonResult `json:"type_comparison,omitempty"`
	Limitations          []string                `json:"limitations"`
}

func baseGoWorkspaceResult(requestSHA string) goWorkspaceResponse {
	return goWorkspaceResponse{
		Version: 4, Producer: "fortress.go-workspace-observations@0.1.0",
		GoToolchain: runtime.Version(), RequestSHA: requestSHA,
		Selection: []goFileSelection{}, Packages: []goModuleFacts{},
		Limitations: []string{
			"HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
			"ONLY_REACHABLE_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
			"NO_EXTERNAL_STANDARD_LIBRARY_CGO_GENERATED_OR_TEST_CONTEXT",
			"BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
			"NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
			"INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
		},
	}
}

func baseGoWorkspaceResultVersion(requestSHA string, version int) goWorkspaceResponse {
	result := baseGoWorkspaceResult(requestSHA)
	if version >= 5 {
		result.Version = version
		result.Producer = "fortress.go-workspace-observations@0.2.0"
		result.Limitations = append(result.Limitations,
			"CALLER_BOUND_STATIC_SITES_DO_NOT_PROVE_EXECUTION_OR_DYNAMIC_DISPATCH")
	}
	if version == 6 {
		result.Producer = "fortress.go-workspace-observations@0.3.0"
	}
	if version >= 7 {
		result.Limitations[1] = "ALL_SELECTED_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED"
	}
	if version == 7 {
		result.Producer = "fortress.go-workspace-observations@0.4.0"
	}
	if version == 8 {
		result.Producer = "fortress.go-workspace-observations@0.5.0"
		result.Limitations = append(result.Limitations,
			"TOP_LEVEL_TYPE_CONSTANT_AND_VARIABLE_DECLARATIONS_ARE_COMPILER_TYPED")
	}
	if version == 9 {
		result.Producer = "fortress.go-workspace-observations@0.6.0"
		result.Limitations[2] = "NO_EXTERNAL_NONSTANDARD_CGO_GENERATED_OR_TEST_CONTEXT"
		result.Limitations = append(result.Limitations,
			"TOP_LEVEL_TYPE_CONSTANT_AND_VARIABLE_DECLARATIONS_ARE_COMPILER_TYPED",
			"STANDARD_LIBRARY_IMPORTS_TYPED_FROM_PINNED_EXPORTS")
	}
	return result
}

func (result goWorkspaceResponse) refused(failure *goModuleRefusal) goWorkspaceResponse {
	result.Status, result.Diagnostic = failure.Status, &failure.Diagnostic
	return result
}

func (w *goWorkspaceInput) allModules() []goModuleInput {
	all := slices.Clone(w.Modules)
	for _, r := range w.Replacements {
		all = append(all, r.Module)
	}
	return all
}

var parseWorkspaceFile func([]byte, *goWorkspaceInput) ([]string, bool)

func workspaceDefinition(workspace *goWorkspaceInput, version int) *goModuleRefusal {
	file, modules := &workspace.Definition, workspace.Modules
	if file.Path != "go.work" || !hostSHA.MatchString(file.SHA256) {
		return refuseGoModule("INVALID_WORKSPACE_DEFINITION_IDENTITY", "INVALID_REQUEST", nil)
	}
	if len(file.Base64) > base64.StdEncoding.EncodedLen(maxGoModuleBytes) {
		return refuseGoModule("WORKSPACE_DEFINITION_BYTE_LIMIT", "RESOURCE_LIMIT", nil)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(file.Base64)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != file.Base64 ||
		len(decoded) > maxGoModuleBytes || sha(decoded) != file.SHA256 {
		return refuseGoModule("INVALID_WORKSPACE_DEFINITION", "INVALID_REQUEST", nil)
	}
	var entries []string
	var ok bool
	if version == 9 {
		if parseWorkspaceFile != nil {
			entries, ok = parseWorkspaceFile(decoded, workspace)
		}
	} else {
		entries, ok = legacyWorkspaceEntries(decoded, len(modules))
	}
	if !ok || len(entries) != len(modules) {
		return refuseGoModule("WORKSPACE_DEFINITION_UNSUPPORTED", "UNSUPPORTED", nil)
	}
	declared := make(map[string]bool, len(modules))
	for _, line := range entries {
		if !strings.HasPrefix(line, "./") || len(strings.Fields(line)) != 1 || declared[line[2:]] {
			return refuseGoModule("WORKSPACE_DEFINITION_UNSUPPORTED", "UNSUPPORTED", nil)
		}
		declared[line[2:]] = true
	}
	for _, module := range modules {
		if !declared[module.RootDirectory] {
			return refuseGoModule("WORKSPACE_MEMBER_MISMATCH", "INVALID_REQUEST", nil)
		}
	}
	return nil
}

func legacyWorkspaceEntries(decoded []byte, count int) ([]string, bool) {
	text := strings.ReplaceAll(string(decoded), "\r\n", "\n")
	if !utf8.Valid(decoded) || strings.Contains(text, "\r") {
		return nil, false
	}
	lines := make([]string, 0, count+3)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	var entries []string
	switch {
	case count == 1 && len(lines) == 2 && lines[0] == "go 1.22" && strings.HasPrefix(lines[1], "use ./"):
		entries = []string{strings.TrimPrefix(lines[1], "use ")}
	case len(lines) == count+3 && lines[0] == "go 1.22" && lines[1] == "use (" && lines[len(lines)-1] == ")":
		entries = lines[2 : len(lines)-1]
	default:
		return nil, false
	}
	return entries, true
}

func validateGoWorkspace(req *goWorkspaceRequest, version int) *goModuleRefusal {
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
	workspace := req.Workspace
	if req.Version != version || workspace == nil || len(workspace.Modules) == 0 ||
		len(workspace.Modules)+len(workspace.Replacements) > maxGoWorkspaceModules ||
		(version != 9 && len(workspace.Replacements) != 0) {
		return refuseGoModule("INVALID_WORKSPACE_REQUEST_CONTEXT", "INVALID_REQUEST", nil)
	}
	if req.GoVersion != "go1.22" || req.TargetArch != "amd64" || runtime.GOARCH != "amd64" ||
		(runtime.GOOS != "windows" && runtime.GOOS != "linux") ||
		(runtime.Version() != "go1.22.12" && runtime.Version() != "go1.22.2") ||
		os.Getenv("GODEBUG") != "gotypesalias=0" {
		return refuseGoModule("WORKSPACE_TOOLCHAIN_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
	}
	if failure := workspaceDefinition(workspace, version); failure != nil {
		return failure
	}
	all := workspace.allModules()
	required := make(map[string]string)
	seenRoots := make(map[string]bool, len(all))
	seenPaths := make(map[string]bool, len(workspace.Modules))
	seenPackages := make(map[string]bool)
	packageCount := 0
	for index, module := range all {
		if !validSlashPath(module.RootDirectory) || specialGoPackageDirectory(module.RootDirectory) ||
			!validSlashPath(module.Path) || !goModulePathPattern.MatchString(module.Path) ||
			seenRoots[strings.ToLower(module.RootDirectory)] || seenPaths[module.Path] || len(module.Packages) == 0 {
			return refuseGoModule("INVALID_WORKSPACE_MODULE_MAPPING", "INVALID_REQUEST", nil)
		}
		seenRoots[strings.ToLower(module.RootDirectory)] = true
		seenPaths[module.Path] = true
		constraints := required
		if index >= len(workspace.Modules) {
			constraints = nil
		}
		if failure := validateGoModuleDefinition(&module, version, all, constraints); failure != nil {
			return failure
		}
		seenDirs := make(map[string]bool, len(module.Packages))
		for _, entry := range module.Packages {
			if entry.Directory != "." && (!goSimpleDirectory.MatchString(entry.Directory) ||
				!validSlashPath(entry.Directory) || specialGoPackageDirectory(entry.Directory)) {
				return refuseGoModule("PACKAGE_DIRECTORY_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
			}
			_, alreadyMapped := seenPackages[entry.ImportPath]
			if entry.ImportPath != module.importPath(entry.Directory) ||
				seenDirs[entry.Directory] || alreadyMapped {
				return refuseGoModule("INVALID_WORKSPACE_PACKAGE_MAPPING", "INVALID_REQUEST", nil)
			}
			seenDirs[entry.Directory] = true
			seenPackages[entry.ImportPath] = index < len(workspace.Modules)
			packageCount++
		}
	}
	if packageCount > maxGoModulePackages {
		return refuseGoModule("WORKSPACE_PACKAGE_COUNT_LIMIT", "RESOURCE_LIMIT", nil)
	}
	if !seenPackages[req.PackagePath] {
		return refuseGoModule("WORKSPACE_ENTRY_PACKAGE_MISSING", "INVALID_REQUEST", nil)
	}
	for _, r := range workspace.Replacements {
		if r.Version == "" || required[r.Module.Path] != r.Version {
			return refuseGoModule("MODULE_DEFINITION_CONTEXT_UNSUPPORTED", "UNSUPPORTED", nil)
		}
	}
	return validateWorkspaceRoots(all, len(workspace.Modules), version)
}

// A selected child is a separate package authority. Never let a parent
// claim packages beneath it, even if the request omits the child's files.
func validateWorkspaceRoots(all []goModuleInput, members, version int) *goModuleRefusal {
	for i, parent := range all {
		for j, child := range all {
			if i == j || !strings.HasPrefix(strings.ToLower(child.RootDirectory), strings.ToLower(parent.RootDirectory)+"/") {
				continue
			}
			if version != 9 || i >= members || j >= members || !strings.HasPrefix(child.RootDirectory, parent.RootDirectory+"/") {
				return refuseGoModule("NESTED_WORKSPACE_MODULE_UNSUPPORTED", "UNSUPPORTED", nil)
			}
			for _, pkg := range parent.Packages {
				dir := strings.ToLower(path.Join(parent.RootDirectory, pkg.Directory))
				root := strings.ToLower(child.RootDirectory)
				if dir == root || strings.HasPrefix(dir, root+"/") {
					return refuseGoModule("INVALID_WORKSPACE_PACKAGE_MAPPING", "INVALID_REQUEST", nil)
				}
			}
		}
	}
	return nil
}

func newGoWorkspaceImporter(req goWorkspaceRequest) (*goModuleImporter, *goModuleRefusal) {
	graph := &goModuleImporter{
		request:   goModuleRequest{goBuildRequest: req.goBuildRequest, TypeComparison: req.TypeComparison},
		workspace: true, positions: token.NewFileSet(), members: make(map[string]*loadedGoModulePackage),
		selection: make(map[string]goFileSelection, len(req.Files)),
	}
	directories := make(map[string]*loadedGoModulePackage)
	for _, module := range req.Workspace.allModules() {
		for _, entry := range module.Packages {
			member := &loadedGoModulePackage{}
			graph.members[entry.ImportPath] = member
			graph.packages = append(graph.packages, entry)
			directories[path.Join(module.RootDirectory, entry.Directory)] = member
		}
	}
	slices.SortFunc(graph.packages, func(left, right goModulePackage) int {
		return strings.Compare(left.ImportPath, right.ImportPath)
	})
	for _, source := range req.Files {
		member := directories[path.Dir(source.Path)]
		if member == nil {
			return nil, refuseGoModule("SOURCE_OUTSIDE_WORKSPACE_PACKAGE_MAPPING", "INVALID_REQUEST", nil)
		}
		member.source = append(member.source, source)
		graph.selection[source.Path] = goFileSelection{
			Path: source.Path, SHA256: source.SHA256, Disposition: "UNVISITED_MODULE_PACKAGE",
		}
	}
	return graph, nil
}

func observeGoWorkspace(raw []byte) goWorkspaceResponse {
	return observeGoWorkspaceVersion(raw, 4)
}

func observeGoWorkspaceVersion(raw []byte, version int) goWorkspaceResponse {
	result := baseGoWorkspaceResultVersion(sha(raw), version)
	var req goWorkspaceRequest
	if code := decodeGoBuildWire(raw, &req); code != "" {
		return result.refused(refuseGoModule(code, "INVALID_REQUEST", nil))
	}
	if failure := validateGoWorkspace(&req, version); failure != nil {
		return result.refused(failure)
	}
	if code := decodeGoBuildFiles(req.Files, false); code != "" {
		status := "INVALID_REQUEST"
		if strings.HasSuffix(code, "_LIMIT") {
			status = "RESOURCE_LIMIT"
		}
		return result.refused(refuseGoModule(code, status, nil))
	}
	graph, failure := newGoWorkspaceImporter(req)
	if failure != nil {
		return result.refused(failure)
	}
	graph.callOwnership = version >= 5
	graph.receiverIdentity = version >= 6
	graph.sourceProfile = version >= 8
	if version == 9 {
		library, ok := workspaceLibrary()
		if !ok {
			return result.refused(refuseGoModule("STANDARD_EXPORT_CONTEXT_UNAVAILABLE", "UNSUPPORTED", nil))
		}
		ref, valid := library.exportSetRef()
		if !valid || req.TargetOS != library.targetOS ||
			req.TargetArch != library.targetArch {
			return result.refused(refuseGoModule("STANDARD_EXPORT_CONTEXT_UNAVAILABLE", "UNSUPPORTED", nil))
		}
		graph.standardImporter = library.importer(graph.positions)
		graph.standardNames = make(map[string]bool, len(library.exports))
		for name := range library.exports {
			if !specialGoPackageDirectory(name) {
				graph.standardNames[name] = true
			}
		}
		result.StandardExportSetRef = ref
	}
	context := contextualIdentity{req.PackagePath, req.GoVersion, req.TargetOS, req.TargetArch,
		make([]identity, 0, len(req.Files))}
	for _, source := range req.Files {
		context.Files = append(context.Files, identity{source.Path, source.SHA256})
	}
	workspace := goWorkspaceIdentity{Definition: identity{req.Workspace.Definition.Path, req.Workspace.Definition.SHA256},
		Modules: make([]goModuleIdentity, 0, len(req.Workspace.Modules))}
	identify := func(module goModuleInput) goModuleIdentity {
		return goModuleIdentity{module.RootDirectory, module.Path,
			identity{module.Definition.Path, module.Definition.SHA256}, module.Packages}
	}
	for _, module := range req.Workspace.Modules {
		workspace.Modules = append(workspace.Modules, identify(module))
	}
	for _, r := range req.Workspace.Replacements {
		workspace.Replacements = append(workspace.Replacements, localReplacement[goModuleIdentity]{r.Version, identify(r.Module)})
	}
	result.Context, result.BuildContext, result.Workspace = &context, req.BuildContext, &workspace
	contextBytes, _ := json.Marshal(struct {
		SourceContext *contextualIdentity  `json:"source_context"`
		BuildContext  *goBuildContext      `json:"build_context"`
		Workspace     *goWorkspaceIdentity `json:"workspace"`
	}{&context, req.BuildContext, &workspace})
	result.ContextSHA = sha(contextBytes)
	if len(workspace.Replacements) != 0 {
		// Let go/types load dependencies through real imports. Never
		// turn an unused requirement into an observed package.
		failure = loadWorkspaceRoots(graph, workspace.Modules)
	} else if version >= 7 {
		for _, selected := range graph.packages {
			if failure = graph.load(selected.ImportPath); failure != nil {
				break
			}
		}
	} else {
		failure = graph.load(req.PackagePath)
	}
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

func loadWorkspaceRoots(graph *goModuleImporter, roots []goModuleIdentity) *goModuleRefusal {
	for _, root := range roots {
		for _, pkg := range root.Packages {
			if failure := graph.load(pkg.ImportPath); failure != nil {
				return failure
			}
		}
	}
	return nil
}

func executeGoWorkspace() int {
	return executeGoWorkspaceVersion(4)
}

func executeGoWorkspaceV5() int {
	return executeGoWorkspaceVersion(5)
}

func executeGoWorkspaceV6() int {
	return executeGoWorkspaceVersion(6)
}

func executeGoWorkspaceV7() int {
	return executeGoWorkspaceVersion(7)
}

func executeGoWorkspaceV8() int {
	return executeGoWorkspaceVersion(8)
}

func executeGoWorkspaceV9() int {
	return executeGoWorkspaceVersion(9)
}

func executeGoWorkspaceVersion(version int) int {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxWireBytes+1))
	var result goWorkspaceResponse
	switch {
	case err != nil:
		result = baseGoWorkspaceResultVersion("", version).refused(refuseGoModule("STDIN_READ_FAILURE", "INVALID_REQUEST", nil))
	case len(raw) > maxWireBytes:
		result = baseGoWorkspaceResultVersion("", version).refused(refuseGoModule("REQUEST_BYTE_LIMIT", "RESOURCE_LIMIT", nil))
	default:
		result = observeGoWorkspaceVersion(raw, version)
	}
	wire, err := json.Marshal(result)
	if err != nil {
		return 2
	}
	if len(wire)+1 > maxWireBytes {
		limited := baseGoWorkspaceResultVersion(result.RequestSHA, version).refused(refuseGoModule("RESPONSE_BYTE_LIMIT", "RESOURCE_LIMIT", nil))
		wire, _ = json.Marshal(limited)
	}
	if _, err := os.Stdout.Write(append(wire, '\n')); err != nil {
		return 2
	}
	return 0
}

var _ = registerGoWorkspaceMode()

func registerGoWorkspaceMode() bool {
	goWorkspaceMode = executeGoWorkspace
	goWorkspaceV5Mode = executeGoWorkspaceV5
	goWorkspaceV6Mode = executeGoWorkspaceV6
	goWorkspaceV7Mode = executeGoWorkspaceV7
	goWorkspaceV8Mode = executeGoWorkspaceV8
	goWorkspaceV9Mode = executeGoWorkspaceV9
	return true
}
