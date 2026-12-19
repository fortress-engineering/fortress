package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/nilness"
	"golang.org/x/tools/go/analysis/unitchecker"
	"golang.org/x/tools/go/ssa"
)

// Named-file builds of the older observers do not link x/tools. Register
// before any worker init function dispatches the selected protocol.
var _ = func() bool {
	parseWorkspaceModule = closedModule
	parseWorkspaceFile = closedWorkspace
	workspaceSSA = observeWorkspaceSSA
	goTestSSAMode = runTestSSA
	return true
}()

// Parse captured bytes only. Never consult local replacements, fetch dependencies
// or change toolchains. A valid manifest can still be outside this closed profile.
func closedMember(members []goModuleInput, name string) string {
	for _, member := range members {
		if member.Path == name {
			return "./" + member.RootDirectory
		}
	}
	return ""
}

func closedModule(data []byte, members []goModuleInput, required map[string]string) (string, bool) {
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil || file.Module == nil || file.Go == nil || file.Go.Version != "1.22" ||
		file.Toolchain != nil || len(file.Replace)+len(file.Exclude)+len(file.Retract) != 0 {
		return "", false
	}
	for _, stmt := range file.Syntax.Stmt {
		if block, ok := stmt.(*modfile.LineBlock); ok && (len(block.Token) != 1 || block.Token[0] != "require") {
			return "", false
		}
	}
	// This scope accepts direct local replacements. A further requirement
	// from a dependency would need additional version selection evidence.
	if required == nil && len(file.Require) != 0 {
		return "", false
	}
	seen := make(map[string]bool)
	for _, req := range file.Require {
		m := req.Mod
		if seen[m.Path] || closedMember(members, m.Path) == "" || module.Check(m.Path, m.Version) != nil {
			return "", false
		}
		seen[m.Path] = true
		if previous, ok := required[m.Path]; ok && previous != m.Version {
			required[m.Path] = "" // Ambiguous version selection requires driver evidence.
		} else {
			required[m.Path] = m.Version
		}
	}
	return file.Module.Mod.Path, true
}

func closedWorkspace(data []byte, workspace *goWorkspaceInput) ([]string, bool) {
	members := workspace.Modules
	file, err := modfile.ParseWork("go.work", data, nil)
	if err != nil || file.Go == nil || file.Go.Version != "1.22" || file.Toolchain != nil {
		return nil, false
	}
	for _, stmt := range file.Syntax.Stmt {
		if block, ok := stmt.(*modfile.LineBlock); ok && (len(block.Token) != 1 || block.Token[0] != "use") {
			return nil, false
		}
	}
	// Reconcile every redirect against an exact captured root. A main
	// module can only be replaced at an explicit version.
	local := make(map[string]localReplacement[goModuleInput])
	for _, r := range workspace.Replacements {
		if module.Check(r.Module.Path, r.Version) != nil || closedMember(members, r.Module.Path) != "" {
			return nil, false
		}
		local[r.Module.Path] = r
	}
	seen := make(map[module.Version]bool)
	for _, repl := range file.Replace {
		if seen[repl.Old] || repl.New.Version != "" || repl.New.Path == "" {
			return nil, false
		}
		seen[repl.Old] = true
		if r, ok := local[repl.Old.Path]; ok {
			if repl.New.Path != "./"+r.Module.RootDirectory || (repl.Old.Version != "" && repl.Old.Version != r.Version) {
				return nil, false
			}
			delete(local, repl.Old.Path)
		} else if module.Check(repl.Old.Path, repl.Old.Version) != nil || repl.New.Path != closedMember(members, repl.Old.Path) {
			return nil, false
		}
	}
	if len(local) != 0 {
		return nil, false
	}
	entries := make([]string, len(file.Use))
	for i, member := range file.Use {
		entries[i] = member.Path
	}
	return entries, true
}

// The Go driver selects the real augmented and external test packages and
// supplies their export data to unitchecker. Never infer a target from text,
// diagnostics, or a successful build. Only structured files in fresh host
// scratch are candidates for reconciliation with the selected inventory.
type testSSAFile struct {
	Version       int           `json:"schema_version"`
	Package       string        `json:"package"`
	File          string        `json:"file"`
	Digest        string        `json:"sha256"`
	Bodies        []testSSABody `json:"bodies"`
	FunctionsOnly bool          `json:"functions_only,omitempty"`
}

// A registration is a possible invocation, never a native execution result.
type testCallback struct {
	EntryLabel   *sourceSpan `json:"entry_label,omitempty"`
	Parent       int         `json:"parent"`
	Registration int         `json:"registration"`
	Site         sourceSpan  `json:"site"`
	Extent       sourceSpan  `json:"extent"`
}
type testSSABody struct {
	MainRun    int             `json:"main_run,omitempty"`
	Callback   *testCallback   `json:"callback,omitempty"`
	Name       string          `json:"name"`
	Offset     int             `json:"offset"`
	Signature  string          `json:"signature"`
	Receiver   string          `json:"receiver,omitempty"`
	Calls      []testSSACall   `json:"calls"`
	State      []goStateAccess `json:"state_accesses,omitempty"`
	Returns    []testSSAReturn `json:"conditional_returns,omitempty"`
	ScalarLeaf bool            `json:"scalar_leaf,omitempty"`
}

// A conditional normal return is a witness, not a proof that the condition
// holds. The shared graph must independently close the predicate's value and
// effects over the selected production declarations before excluding any call.
type testSSAReturn struct {
	Parallel  int  `json:"parallel,omitempty"`
	Predicate int  `json:"predicate"`
	Result    bool `json:"result"`
}

// Parallel suspends the callback before the predicate. Keep its site live
// even when the opposite branch of the predicate is proven unreachable.
func parallelPrefix(fn *ssa.Function, file *token.File, inst ssa.Instruction) int {
	call, ok := inst.(*ssa.Call)
	if !ok || fn.Parent() == nil || len(fn.Params) != 1 || len(call.Common().Args) != 1 ||
		call.Common().Args[0] != fn.Params[0] || !call.Pos().IsValid() || fn.Prog.Fset.File(call.Pos()) != file {
		return 0
	}
	callee := call.Common().StaticCallee()
	if callee == nil {
		return 0
	}
	method, ok := callee.Object().(*types.Func)
	if !ok || method.Pkg() == nil || method.Pkg().Path() != "testing" ||
		method.Name() != "Parallel" || testSSAReceiver(method) != "*testing.T" {
		return 0
	}
	return file.Offset(call.Pos())
}

func testReturnPaths(fn *ssa.Function, file *token.File) []testSSAReturn {
	if fn.Synthetic != "" || fn.Signature.Recv() != nil || fn.Signature.Results().Len() != 0 ||
		fn.Signature.TypeParams().Len() != 0 || fn.Recover != nil || len(fn.FreeVars) != 0 || len(fn.AnonFuncs) != 0 {
		return nil
	}
	entry := fn.Blocks[0]
	steps := entry.Instrs
	parallel := 0
	if len(steps) == 3 {
		parallel = parallelPrefix(fn, file, steps[0])
		if parallel == 0 {
			return nil
		}
		steps = steps[1:]
	}
	if len(steps) != 2 || len(entry.Succs) != 2 {
		return nil
	}
	call, ok := steps[0].(*ssa.Call)
	if !ok || !call.Common().Pos().IsValid() || fn.Prog.Fset.File(call.Common().Pos()) != file {
		return nil
	}
	callee, ok := call.Common().Value.(*ssa.Function)
	if !ok || !nullaryBool(callee.Signature) || len(call.Common().Args) != 0 {
		return nil
	}
	// Imported functions have no local syntax. Require the actual package
	// declaration object; wrappers and instantiated adapters do not qualify.
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Scope().Lookup(obj.Name()) != obj || !types.Identical(obj.Type(), callee.Signature) {
		return nil
	}
	branch, ok := steps[1].(*ssa.If)
	if !ok || branch.Cond != call {
		return nil
	}
	var paths []testSSAReturn
	for index, block := range entry.Succs {
		if len(block.Instrs) == 1 {
			if ret, ok := block.Instrs[0].(*ssa.Return); ok && len(ret.Results) == 0 {
				paths = append(paths, testSSAReturn{parallel, file.Offset(call.Common().Pos()), index == 0})
			}
		}
	}
	return paths
}

// Declarations that can initialize storage or execute outside the reported
// functions require separate evidence, including blank imports and init.
func onlyTestFunctions(file *ast.File) bool {
	for _, node := range file.Decls {
		switch d := node.(type) {
		case *ast.GenDecl:
			if d.Tok != token.IMPORT {
				return false
			}
			for _, spec := range d.Specs {
				if name := spec.(*ast.ImportSpec).Name; name != nil && (name.Name == "_" || name.Name == ".") {
					return false
				}
			}
		case *ast.FuncDecl:
			if d.Recv != nil || d.Body == nil || d.Name.Name == "init" || d.Name.Name == "_" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type testSSACall struct {
	Offset     int    `json:"offset"`
	Activation string `json:"activation"`
	Package    string `json:"package,omitempty"`
	Name       string `json:"name,omitempty"`
	Receiver   string `json:"receiver,omitempty"`
}

func testSSAReceiver(fn *types.Func) string {
	if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
		return types.TypeString(recv.Type(), nil)
	}
	return ""
}

func testSSAOperations(pass *analysis.Pass, fn *ssa.Function, file *token.File, count *int) ([]testSSACall, []goStateAccess, error) {
	out := goSSAObservations{fields: make(map[token.Pos]goFieldAccess)}
	reachable := reachableBlocks(fn)
	calls := []testSSACall{}
	for _, block := range fn.Blocks {
		if !reachable[block.Index] {
			continue
		}
		for _, inst := range block.Instrs {
			out.observeField(fn, inst, nil)
			call, ok := inst.(ssa.CallInstruction)
			if !ok || !call.Common().Pos().IsValid() {
				continue
			}
			pos := call.Common().Pos()
			if fn.Prog.Fset.File(pos) != file || *count >= maxRecords {
				return nil, nil, errors.New("test call outside evidence bounds")
			}
			*count++
			row := testSSACall{Offset: file.Offset(pos), Activation: "ORDINARY"}
			switch call.(type) {
			case *ssa.Go:
				row.Activation = "GO"
			case *ssa.Defer:
				row.Activation = "DEFER"
			}
			if target := workspaceCallTarget(fn.Prog, call.Common()); target != nil && target.Pkg() != nil {
				row.Package, row.Name = target.Pkg().Path(), target.Name()
				row.Receiver = testSSAReceiver(target)
			}
			calls = append(calls, row)
		}
	}
	out.observeReceiverExit(fn, reachable)
	var block *ast.BlockStmt
	var caller sourceSpan
	switch decl := fn.Syntax().(type) {
	case *ast.FuncDecl:
		block = decl.Body
		caller = span(pass.Fset, decl.Name.Pos(), decl.Name.End())
	case *ast.FuncLit:
		block = decl.Body
		caller = span(pass.Fset, decl.Pos(), decl.Pos()+4)
	}
	if block == nil {
		return nil, nil, errors.New("missing test declaration")
	}
	body := span(pass.Fset, block.Pos(), block.End())
	var accesses []goStateAccess
	ast.Inspect(block, func(node ast.Node) bool {
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		if expr, ok := node.(*ast.SelectorExpr); ok {
			if access, found := out.stateAccess(expr, pass.TypesInfo, pass.Pkg, pass.Fset, caller, body); found {
				*count++
				if *count > maxRecords {
					return false
				}
				for _, site := range []*sourceSpan{&access.Caller, &access.Body, &access.Base, &access.Field, &access.Root} {
					site.Path = filepath.Base(site.Path)
				}
				if access.ReceiverAlias != nil {
					access.ReceiverAlias.Path = filepath.Base(access.ReceiverAlias.Path)
				}
				accesses = append(accesses, access)
			}
		}
		return true
	})
	if *count > maxRecords {
		return nil, nil, errors.New("test state count exceeds bound")
	}
	return calls, accesses, nil
}

func writeTestSSA(directory string, row testSSAFile) error {
	key := sha([]byte(row.Package + "\x00" + row.File))[7:]
	return writeSSAObservation(filepath.Join(directory, key+".json"), row)
}

func writeSSAObservation(path string, row any) error {
	wire, err := json.Marshal(row)
	if err != nil || len(wire) > maxWireBytes {
		return errors.New("SSA observation exceeds byte bound")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(wire); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type registeredTestCall struct {
	call   *ssa.Call
	syntax *ast.CallExpr
}

// Require both the SDK method object and the exact literal passed at this
// call. A local Run method, function variable, wrapper or asynchronous
// registration has no such direct edge.
func registeredCallbacks(fn *ssa.Function) map[*ssa.Function]registeredTestCall {
	sites := make(map[*ssa.Function]registeredTestCall)
	if len(fn.AnonFuncs) == 0 {
		return sites
	}
	args := make(map[token.Pos]*ast.CallExpr)
	ast.Inspect(fn.Syntax(), func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested && n != fn.Syntax() {
			return false
		}
		if c, ok := n.(*ast.CallExpr); ok && len(c.Args) > 0 {
			if _, ok := ast.Unparen(c.Args[len(c.Args)-1]).(*ast.FuncLit); ok {
				args[c.Lparen] = c
			}
		}
		return true
	})
	reachable := reachableBlocks(fn)
	for _, block := range fn.Blocks {
		if !reachable[block.Index] {
			continue
		}
		for _, inst := range block.Instrs {
			call, ok := inst.(*ssa.Call)
			if !ok || args[call.Pos()] == nil {
				continue
			}
			common := call.Common()
			callee := common.StaticCallee()
			if callee == nil || len(common.Args) != 3 {
				continue
			}
			method, ok := callee.Object().(*types.Func)
			if !ok || method.Pkg() == nil || method.Pkg().Path() != "testing" || method.Name() != "Run" || testSSAReceiver(method) != "*testing.T" {
				continue
			}
			value := common.Args[2]
			if closure, ok := value.(*ssa.MakeClosure); ok {
				value = closure.Fn
			}
			child, ok := value.(*ssa.Function)
			if ok && child.Parent() == fn && child.Syntax() == ast.Unparen(args[call.Pos()].Args[len(args[call.Pos()].Args)-1]) {
				sites[child] = registeredTestCall{call, args[call.Pos()]}
			}
		}
	}
	return sites
}

// Only a direct dispatch of the original *testing.M can attest that the
// hook itself did not narrow the suite. Other hooks retain their raw result.
func directMainRun(fn *ssa.Function, file *token.File) int {
	if fn.Name() != "TestMain" || fn.Signature.Recv() != nil || len(fn.Params) != 1 ||
		fn.Signature.Results().Len() != 0 || len(fn.Blocks) != 1 || fn.Recover != nil {
		return 0
	}
	steps := fn.Blocks[0].Instrs
	if len(steps) != 2 && len(steps) != 3 {
		return 0
	}
	call, ok := steps[0].(*ssa.Call)
	if !ok || !call.Pos().IsValid() || fn.Prog.Fset.File(call.Pos()) != file ||
		len(call.Call.Args) != 1 || call.Call.Args[0] != fn.Params[0] {
		return 0
	}
	target := call.Call.StaticCallee()
	if target == nil {
		return 0
	}
	method, ok := target.Object().(*types.Func)
	if !ok || method.Pkg() == nil || method.Pkg().Path() != "testing" || method.Name() != "Run" || testSSAReceiver(method) != "*testing.M" {
		return 0
	}
	if len(steps) == 3 {
		exit, ok := steps[1].(*ssa.Call)
		if !ok || len(exit.Call.Args) != 1 || exit.Call.Args[0] != call || exit.Call.StaticCallee() == nil {
			return 0
		}
		obj, ok := exit.Call.StaticCallee().Object().(*types.Func)
		if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "os" || obj.Pkg().Scope().Lookup("Exit") != obj {
			return 0
		}
	}
	if _, ok := steps[len(steps)-1].(*ssa.Return); !ok {
		return 0
	}
	return file.Offset(call.Pos())
}

// A direct registration in the entry block on the supplied *testing.T
// must be accounted for on a passing run. Restrict this witness to plain
// string literals whose bytes Go preserves in its reported subtest names.
func entryLabel(pass *analysis.Pass, fn *ssa.Function, reg registeredTestCall, path string) *sourceSpan {
	call, expr := reg.call, reg.syntax
	if call.Block() != fn.Blocks[0] || len(fn.Params) != 1 || call.Call.Args[0] != fn.Params[0] {
		return nil
	}
	label, ok := call.Call.Args[1].(*ssa.Const)
	if !ok || label.Value == nil || label.Value.Kind() != constant.String {
		return nil
	}
	value := constant.StringVal(label.Value)
	if len(value) == 0 || len(value) > 1024 {
		return nil
	}
	for _, c := range value {
		if c < '!' || c > '~' || c == '"' || c == '\\' {
			return nil
		}
	}
	if len(expr.Args) != 2 {
		return nil
	}
	lit, ok := ast.Unparen(expr.Args[0]).(*ast.BasicLit)
	if !ok || lit.Value != "\""+value+"\"" {
		return nil
	}
	site := span(pass.Fset, lit.Pos(), lit.End())
	site.Path = path
	return &site
}

func collectTestBodies(pass *analysis.Pass, root *ssa.Function, file *token.File, row *testSSAFile, count *int) error {
	type work struct {
		fn       *ssa.Function
		callback *testCallback
	}
	queue := []work{{root, nil}}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		fn := item.fn
		*count++
		if *count > maxRecords {
			return errors.New("test body count exceeds bound")
		}
		calls, accesses, err := testSSAOperations(pass, fn, file, count)
		if err != nil {
			return err
		}
		body := testSSABody{Callback: item.callback, Name: "func", Offset: file.Offset(fn.Pos()), Signature: types.TypeString(fn.Signature, nil),
			Calls: calls, State: accesses, Returns: testReturnPaths(fn, file), ScalarLeaf: len(fn.AnonFuncs) == 0 && scalarLeaf(fn)}
		if item.callback == nil {
			obj := fn.Object().(*types.Func)
			body.Name, body.Receiver = obj.Name(), testSSAReceiver(obj)
			body.MainRun = directMainRun(fn, file)
			if row.Version < 4 && body.MainRun != 0 {
				row.Version = 4
			}
		} else {
			if row.Version < 2 {
				row.Version = 2
			}
			if row.Version < 3 && len(body.Returns) > 0 && body.Returns[0].Parallel != 0 {
				row.Version = 3
			}
		}
		row.Bodies = append(row.Bodies, body)
		sites := registeredCallbacks(fn)
		for _, child := range fn.AnonFuncs {
			registration, ok := sites[child]
			if !ok {
				continue
			}
			literal := child.Syntax().(*ast.FuncLit)
			site := span(pass.Fset, literal.Pos(), literal.Pos()+4)
			extent := span(pass.Fset, literal.Body.Pos(), literal.Body.End())
			site.Path, extent.Path = row.File, row.File
			label := entryLabel(pass, fn, registration, row.File)
			if label != nil {
				row.Version = 5
			}
			queue = append(queue, work{child, &testCallback{label, body.Offset, file.Offset(registration.call.Pos()), site, extent}})
		}
	}
	return nil
}

func observeTestSSA(pass *analysis.Pass) (any, error) {
	rows := make(map[*token.File]*testSSAFile)
	count := 0
	for _, syntax := range pass.Files {
		file := pass.Fset.File(syntax.Pos())
		if !strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		if file.Size() > maxFileBytes {
			return nil, errors.New("test file exceeds byte bound")
		}
		data, err := os.ReadFile(file.Name())
		if err != nil || len(data) != file.Size() {
			return nil, errors.New("test file changed while reading")
		}
		rows[file] = &testSSAFile{1, pass.Pkg.Path(), filepath.Base(file.Name()), sha(data), []testSSABody{}, onlyTestFunctions(syntax)}
	}
	for _, fn := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
		file := pass.Fset.File(fn.Pos())
		row := rows[file]
		obj, ok := fn.Object().(*types.Func)
		// Attach inline callbacks through their registration, never as top-level Tests.
		if row == nil || !ok || obj.Name() == "_" || len(fn.Blocks) == 0 {
			continue
		}
		if err := collectTestBodies(pass, fn, file, row, &count); err != nil {
			return nil, err
		}
	}
	for _, row := range rows {
		if err := writeTestSSA(os.Getenv("FORTRESS_GO_TEST_SSA_DIR"), *row); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// Go 1.22 parses vet tool identity by whitespace. The pinned x/tools
// version prints the full executable path, which splits in installed slots
// such as "User applications". Keep the content digest and a single name.
func testSSAVersion() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	_, err = fmt.Printf("fortresstestssa version devel buildID=%x\n", hash.Sum(nil))
	return err
}

// Named commands use the same compiler-driven unitchecker as native test
// discovery. A source location describes an operation, never its reachability.
type commandDomainSite struct {
	File      string `json:"file"`
	Offset    int    `json:"offset"`
	Operation string `json:"operation"`
	Pointer   string `json:"pointer"`
}

type commandDomainObservation struct {
	Version   int                 `json:"schema_version"`
	Files     map[string]string   `json:"files"`
	Functions int                 `json:"functions"`
	Unlocated int                 `json:"unlocated"`
	Sites     []commandDomainSite `json:"sites"`
}

func observeCommandDomains(pass *analysis.Pass) (any, error) {
	if pass.Pkg.Path() != "command-line-arguments" {
		return nil, nil
	}
	if pass.Pkg.Name() != "main" || len(pass.Files) == 0 || len(pass.Files) > maxFiles {
		return nil, errors.New("unexpected command package")
	}
	functions := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs
	if len(functions) == 0 || len(functions) > maxRecords {
		return nil, errors.New("command function population")
	}
	row := commandDomainObservation{1, make(map[string]string), len(functions), 0, []commandDomainSite{}}
	for _, node := range pass.Files {
		file := pass.Fset.File(node.Pos())
		name := filepath.Base(file.Name())
		if file.Size() > maxFileBytes || row.Files[name] != "" {
			return nil, errors.New("command file size or collision")
		}
		data, err := os.ReadFile(file.Name())
		if err != nil || len(data) != file.Size() {
			return nil, errors.New("command source changed")
		}
		row.Files[name] = sha(data)
	}
	for _, fn := range functions {
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				var pointer ssa.Value
				var operation string
				switch x := instruction.(type) {
				case *ssa.FieldAddr:
					pointer, operation = x.X, "FIELD_ADDRESS"
				case *ssa.UnOp:
					if x.Op == token.MUL {
						pointer, operation = x.X, "LOAD"
					}
				case *ssa.Store:
					pointer, operation = x.Addr, "STORE"
				}
				if pointer == nil {
					continue
				}
				if len(row.Sites)+row.Unlocated >= maxRecords*4 {
					return nil, errors.New("command domain population")
				}
				at := pass.Fset.PositionFor(instruction.Pos(), false)
				if !at.IsValid() {
					row.Unlocated++
					continue
				}
				name := filepath.Base(at.Filename)
				if row.Files[name] == "" {
					return nil, errors.New("unbound command operation")
				}
				status := "UNKNOWN"
				switch value := pointer.(type) {
				case *ssa.Alloc:
					status = "ALLOCATED"
				case *ssa.Const:
					if value.IsNil() {
						status = "NIL"
					}
				}
				row.Sites = append(row.Sites, commandDomainSite{name, at.Offset, operation, status})
			}
		}
	}
	return nil, writeSSAObservation(os.Getenv("FORTRESS_GO_COMMAND_DOMAINS"), row)
}

func runTestSSA() {
	if len(os.Args) == 2 && os.Args[1] == "-V=full" {
		if testSSAVersion() != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	if os.Getenv("FORTRESS_GO_COMMAND_DOMAINS") != "" {
		if os.Getenv("FORTRESS_GO_TEST_SSA_DIR") != "" {
			os.Exit(2)
		}
		unitchecker.Main(nilness.Analyzer, &analysis.Analyzer{
			Name: "fortresscommanddomains", Doc: "record source-bound command pointer operations",
			Requires: []*analysis.Analyzer{buildssa.Analyzer}, Run: observeCommandDomains,
		})
		return
	}
	unitchecker.Main(&analysis.Analyzer{
		Name: "fortresstestssa", Doc: "collect source-bound Go test call targets",
		Requires: []*analysis.Analyzer{buildssa.Analyzer}, Run: observeTestSSA,
	})
}

// The receiver may be spilled to a cell when captured. Follow the SSA
// bindings only if that cell is initialized from the pointer receiver once
// and every subsequent use, including in nested literals, is a load or a
// capture. A store through a sibling closure or an escaping address defeats
// the identity proof for all users of the cell.
func capturedReceiver(fn *ssa.Function) map[ssa.Value]*types.Var {
	recv := fn.Signature.Recv()
	if recv == nil || len(fn.AnonFuncs) == 0 || fn.Params[0].Referrers() == nil {
		return nil
	}
	if _, ok := recv.Type().(*types.Pointer); !ok {
		return nil
	}
	for _, ref := range *fn.Params[0].Referrers() {
		init, ok := ref.(*ssa.Store)
		if !ok || init.Val != fn.Params[0] {
			continue
		}
		cell, ok := init.Addr.(*ssa.Alloc)
		if !ok || cell.Pos() != recv.Pos() {
			continue
		}
		roots := map[ssa.Value]*types.Var{cell: recv}
		pending := []ssa.Value{cell}
		for i := 0; i < len(pending); i++ {
			current := pending[i]
			if current.Referrers() == nil {
				return nil
			}
			for _, use := range *current.Referrers() {
				switch op := use.(type) {
				case *ssa.Store:
					if op != init {
						return nil
					}
				case *ssa.UnOp:
					if op.Op != token.MUL {
						return nil
					}
				case *ssa.MakeClosure:
					target, ok := op.Fn.(*ssa.Function)
					if !ok || target.Parent() != current.Parent() || len(target.FreeVars) != len(op.Bindings) {
						return nil
					}
					for j, binding := range op.Bindings {
						if binding == current && roots[target.FreeVars[j]] == nil {
							roots[target.FreeVars[j]] = recv
							pending = append(pending, target.FreeVars[j])
						}
					}
				default:
					return nil
				}
			}
		}
		return roots
	}
	return nil
}

// Field selection alone does not establish a read or write. Follow actual
// SSA memory operations only when their root still has a unique identity.
func (out goSSAObservations) observeField(fn *ssa.Function, inst ssa.Instruction, captured map[ssa.Value]*types.Var) {
	var addr ssa.Value
	var write bool
	switch op := inst.(type) {
	case *ssa.Store:
		addr, write = op.Addr, true
	case *ssa.UnOp:
		if op.Op != token.MUL {
			return
		}
		addr = op.X
	case *ssa.Field:
		addr = op
	default:
		return
	}
	var root ssa.Value
	switch field := addr.(type) {
	case *ssa.FieldAddr:
		root = field.X
	case *ssa.Field:
		if inst != field {
			return
		}
		root = field.X
		if load, ok := root.(*ssa.UnOp); ok && load.Op == token.MUL {
			root = load.X
		}
	default:
		return
	}
	var object types.Object
	switch value := root.(type) {
	case *ssa.Global:
		object = value.Object()
	case *ssa.UnOp:
		if value.Op != token.MUL || captured[value.X] == nil {
			return
		}
		object = captured[value.X]
	case *ssa.Parameter:
		if fn.Signature.Recv() == nil || value != fn.Params[0] {
			return
		}
		object = value.Object()
	case *ssa.Alloc:
		// Go copies a value receiver to local storage. Reads inspect that
		// copy, but writes to it do not mutate the caller's receiver.
		if write || fn.Signature.Recv() == nil || value.Heap || value.Referrers() == nil {
			return
		}
		if _, ok := fn.Signature.Recv().Type().Underlying().(*types.Struct); !ok {
			return
		}
		for _, use := range *value.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Addr == value && store.Val == fn.Params[0] {
				object = fn.Params[0].Object()
				break
			}
		}
	}
	if variable, ok := object.(*types.Var); ok && variable.Pos().IsValid() && addr.Pos().IsValid() {
		record := out.fields[addr.Pos()]
		record.root = variable
		record.read = record.read || !write
		record.write = record.write || write
		out.fields[addr.Pos()] = record
	}
}

// The builder retains both successors of a constant If. Follow only the
// selected edge when the compiler supplies a constant Boolean condition.
func reachableBlocks(fn *ssa.Function) []bool {
	if len(fn.Blocks) == 0 {
		return nil
	}
	blocks := []*ssa.BasicBlock{fn.Blocks[0]}
	seen := make([]bool, len(fn.Blocks))
	seen[0] = true
	if fn.Recover != nil {
		seen[fn.Recover.Index] = true
		blocks = append(blocks, fn.Recover)
	}
	for i := 0; i < len(blocks); i++ {
		b := blocks[i]
		next := b.Succs
		if len(next) == 2 {
			if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
				if c, ok := branch.Cond.(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.Bool {
					if constant.BoolVal(c.Value) {
						next = next[:1]
					} else {
						next = next[1:]
					}
				}
			}
		}
		for _, succ := range next {
			if !seen[succ.Index] {
				seen[succ.Index] = true
				blocks = append(blocks, succ)
			}
		}
	}
	return seen
}

func basicScalar(t types.Type) bool {
	basic, ok := t.(*types.Basic)
	return ok && basic.Info()&(types.IsBoolean|types.IsInteger) != 0
}

// Operations shared by scalar leaves and wrappers. Require positive evidence
// for each instruction and exclude operators that can panic.
func scalarStep(inst ssa.Instruction) bool {
	switch op := inst.(type) {
	case *ssa.If, *ssa.Jump:
		return true
	case *ssa.Phi:
		return basicScalar(op.Type())
	case *ssa.UnOp:
		return basicScalar(op.X.Type()) && (op.Op == token.NOT || op.Op == token.SUB || op.Op == token.XOR)
	case *ssa.BinOp:
		switch op.Op {
		case token.ADD, token.SUB, token.MUL, token.AND, token.OR, token.XOR, token.AND_NOT,
			token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return basicScalar(op.X.Type()) && basicScalar(op.Y.Type())
		}
	}
	return false
}

// A return value alone does not rule out nontermination, deferred work or
// intervening effects. The reachable prefix must consist solely of jumps
// or compiler-constant decisions. A single reachable exit rules out cycles
// in this deterministic prefix. No other block may perform work.
func linearBoolReturn(fn *ssa.Function, reachable []bool) bool {
	if fn.Synthetic != "" || !nullaryBool(fn.Signature) || fn.Recover != nil || len(fn.FreeVars) != 0 {
		return false
	}
	var instructions []ssa.Instruction
	for _, block := range fn.Blocks {
		if !reachable[block.Index] {
			continue
		}
		if len(block.Instrs) == 1 {
			switch op := block.Instrs[0].(type) {
			case *ssa.Jump:
				continue
			case *ssa.If:
				c, ok := op.Cond.(*ssa.Const)
				if !ok || c.Value == nil || c.Value.Kind() != constant.Bool {
					return false
				}
				continue
			}
		}
		if instructions != nil {
			return false
		}
		instructions = block.Instrs
	}
	if len(instructions) == 0 || len(instructions) > 2 {
		return false
	}
	ret, ok := instructions[len(instructions)-1].(*ssa.Return)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	if len(instructions) == 1 {
		_, constantResult := ret.Results[0].(*ssa.Const)
		return constantResult
	}
	call, ok := instructions[0].(*ssa.Call)
	return ok && ret.Results[0] == call && call.Common().StaticCallee() != nil
}

func scalarLeaf(fn *ssa.Function) bool {
	sig := fn.Signature
	if fn.Synthetic != "" || sig.Recv() != nil || sig.TypeParams().Len() != 0 || fn.Recover != nil || len(fn.FreeVars) != 0 {
		return false
	}
	for _, tuple := range []*types.Tuple{sig.Params(), sig.Results()} {
		for i := 0; i < tuple.Len(); i++ {
			if !basicScalar(tuple.At(i).Type()) {
				return false
			}
		}
	}
	returned := false
	for _, block := range fn.Blocks {
		for _, inst := range block.Instrs {
			if _, ok := inst.(*ssa.Return); ok {
				returned = true
			} else if !scalarStep(inst) {
				return false
			}
		}
	}
	return returned
}

// Use the pinned target's integer width for SSA arithmetic. Go constants
// are arbitrary precision, whereas the runtime operands wrap at their type.
func integerBits(v ssa.Value) (uint64, bool) {
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.Int {
		return 0, false
	}
	if n, ok := constant.Int64Val(c.Value); ok {
		return uint64(n), true
	}
	return constant.Uint64Val(c.Value)
}

func integerOperand(v ssa.Value) constant.Value {
	if c, ok := v.(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.Int {
		return c.Value
	}
	op, ok := v.(*ssa.BinOp)
	if !ok || (op.Op != token.ADD && op.Op != token.SUB) {
		return nil
	}
	x, left := integerBits(op.X)
	y, right := integerBits(op.Y)
	if !left || !right {
		return nil
	}
	bits := x + y
	if op.Op == token.SUB {
		bits = x - y
	}
	return typedInteger(bits, op.Type())
}

func typedInteger(bits uint64, target types.Type) constant.Value {
	t, basic := target.Underlying().(*types.Basic)
	if !basic || t.Info()&types.IsInteger == 0 || t.Info()&types.IsUntyped != 0 {
		return nil
	}
	// Workspace admission requires the compiler and target to be amd64.
	width := types.SizesFor("gc", "amd64").Sizeof(t) * 8
	if width <= 0 || width > 64 {
		return nil
	}
	shift := uint(64 - width)
	if t.Info()&types.IsUnsigned != 0 {
		return constant.MakeUint64(bits << shift >> shift)
	}
	return constant.MakeInt64(int64(bits<<shift) >> shift)
}

// Compare a fixed operand with every incoming SSA value. A mixed result,
// unknown load or loop-carried computation cannot establish a single exit.
func integerComparison(cmp *ssa.BinOp) (bool, bool) {
	switch cmp.Op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
	default:
		return false, false
	}
	fixed, other := integerOperand(cmp.Y), cmp.X
	reversed := fixed == nil
	if reversed {
		fixed, other = integerOperand(cmp.X), cmp.Y
	}
	if fixed == nil {
		return false, false
	}
	// A compiler conversion after a join applies to every incoming value.
	// Only integer constants have an admitted bit representation here.
	conversion, converts := other.(*ssa.Convert)
	if converts {
		other = conversion.X
	}
	var result, found bool
	ok := visitMergedValues(other, func(v ssa.Value) bool {
		var value constant.Value
		if converts {
			bits, known := integerBits(v)
			if !known {
				return false
			}
			value = typedInteger(bits, conversion.Type())
		} else {
			value = integerOperand(v)
		}
		if value == nil {
			return false
		}
		left, right := value, fixed
		if reversed {
			left, right = right, left
		}
		b := constant.Compare(left, cmp.Op, right)
		if found && b != result {
			return false
		}
		result, found = b, true
		return true
	})
	return result, ok && found
}

func exactBool(value ssa.Value) (bool, bool) {
	if cmp, ok := value.(*ssa.BinOp); ok {
		return integerComparison(cmp)
	}
	// A phi (including a loop backedge) is exact only when every concrete
	// input has the same compiler constant. No branch feasibility inference.
	var result, found bool
	ok := visitMergedValues(value, func(v ssa.Value) bool {
		c, ok := v.(*ssa.Const)
		if !ok || c.Value == nil || c.Value.Kind() != constant.Bool || !types.Identical(c.Type(), types.Typ[types.Bool]) {
			return false
		}
		b := constant.BoolVal(c.Value)
		if found && b != result {
			return false
		}
		result, found = b, true
		return true
	})
	return result, ok && found
}

// Preserve the correlation between result slots. Joining the Boolean and
// error independently would admit combinations absent from every return.
type boolErrorExit struct{ value, nilError bool }

func boolErrorFunction(fn *ssa.Function) bool {
	if fn == nil || fn.Parent() != nil || fn.Synthetic != "" || fn.Recover != nil || len(fn.Blocks) == 0 {
		return false
	}
	sig := fn.Signature
	r := sig.Results()
	return sig.Recv() == nil && sig.TypeParams().Len() == 0 && sig.Params().Len() == 0 &&
		r.Len() == 2 && types.Identical(r.At(0).Type(), types.Typ[types.Bool]) &&
		types.Identical(r.At(1).Type(), types.Universe.Lookup("error").Type())
}

func resultSlot(v ssa.Value, call *ssa.Call, index int) bool {
	x, ok := v.(*ssa.Extract)
	return ok && call != nil && x.Tuple == call && x.Index == index
}

func nilConstant(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

// Phi edges are indexed by predecessor within one block only. Preserve
// paired assignments at a common return, including nested joins. Never
// zip independently merged slots just because their edge counts match.
func collectExitPairs(v, err ssa.Value, exits map[boolErrorExit]bool) bool {
	type pair struct{ value, failure ssa.Value }
	pending := []pair{{v, err}}
	for i := 0; i < len(pending); i++ {
		p := pending[i]
		errorPhi, merged := p.failure.(*ssa.Phi)
		if !merged {
			// A concrete typed nil still boxes into a non-nil interface.
			_, boxed := p.failure.(*ssa.MakeInterface)
			if !boxed && !nilConstant(p.failure) {
				return false
			}
			// With a fixed error, the existing bounded scalar walk handles
			// loop-carried values without repeatedly expanding a backedge.
			value, exact := exactBool(p.value)
			if !exact {
				return false
			}
			exits[boolErrorExit{value, !boxed}] = true
			continue
		}
		values, paired := p.value.(*ssa.Phi)
		if paired && values.Block() != errorPhi.Block() {
			return false
		}
		if len(errorPhi.Edges) == 0 || len(errorPhi.Edges) > 256-len(pending) {
			return false
		}
		for j, failure := range errorPhi.Edges {
			value := p.value
			if paired {
				value = values.Edges[j]
			}
			pending = append(pending, pair{value, failure})
		}
	}
	return true
}

func boolErrorExits(fn *ssa.Function, depth int) map[boolErrorExit]bool {
	if depth == 0 || !boolErrorFunction(fn) {
		return nil
	}
	exits := make(map[boolErrorExit]bool)
	live := reachableBlocks(fn)
	var forwarded *ssa.Call
	for _, block := range fn.Blocks {
		if !live[block.Index] {
			continue
		}
		for _, inst := range block.Instrs {
			switch op := inst.(type) {
			case *ssa.Call:
				if forwarded != nil || len(fn.Blocks) != 1 {
					return nil
				}
				forwarded = op
			case ssa.CallInstruction, *ssa.RunDefers, *ssa.Panic:
				return nil
			case *ssa.Return:
				v, err := op.Results[0], op.Results[1]
				if forwarded != nil {
					if !resultSlot(v, forwarded, 0) || !resultSlot(err, forwarded, 1) {
						return nil
					}
					return boolErrorExits(forwarded.Common().StaticCallee(), depth-1)
				}
				if !collectExitPairs(v, err, exits) {
					return nil
				}
			}
		}
	}
	return exits
}

// Use the predecessor taken on this particular tuple exit. Never combine
// the Boolean from one predecessor with the error from another.
func projectedBool(v ssa.Value, call *ssa.Call, exit boolErrorExit, incoming map[*ssa.BasicBlock]int) (bool, bool) {
	invert := false
	for steps := 0; steps < 256; steps++ {
		switch op := v.(type) {
		case *ssa.Phi:
			index, seen := incoming[op.Block()]
			if !seen || index < 0 || index >= len(op.Edges) {
				return false, false
			}
			v = op.Edges[index]
		case *ssa.UnOp:
			if op.Op != token.NOT {
				return false, false
			}
			invert = !invert
			v = op.X
		default:
			value, known := projectedOperand(v, call, exit)
			return value != invert, known
		}
	}
	return false, false
}

func projectedOperand(v ssa.Value, call *ssa.Call, exit boolErrorExit) (bool, bool) {
	if resultSlot(v, call, 0) {
		return exit.value, true
	}
	if cmp, ok := v.(*ssa.BinOp); ok && (cmp.Op == token.EQL || cmp.Op == token.NEQ) {
		if (resultSlot(cmp.X, call, 1) && nilConstant(cmp.Y)) ||
			(resultSlot(cmp.Y, call, 1) && nilConstant(cmp.X)) {
			return exit.nilError == (cmp.Op == token.EQL), true
		}
	}
	return exactBool(v)
}

// Follow only SSA branches decided by the same result or a compiler
// constant. Cycles, recovery, additional invocations and unknown guards
// withhold the proof. This says nothing about effects or termination.
func projectionExit(fn *ssa.Function, call *ssa.Call, exit boolErrorExit) (bool, bool) {
	block := fn.Blocks[0]
	incoming := map[*ssa.BasicBlock]int{block: -1}
	for steps := 0; steps < len(fn.Blocks); steps++ {
		previous := block
		switch end := block.Instrs[len(block.Instrs)-1].(type) {
		case *ssa.Return:
			return projectedBool(end.Results[0], call, exit, incoming)
		case *ssa.If:
			test, known := projectedBool(end.Cond, call, exit, incoming)
			if !known {
				return false, false
			}
			if test {
				block = block.Succs[0]
			} else {
				block = block.Succs[1]
			}
		case *ssa.Jump:
			block = block.Succs[0]
		default:
			return false, false
		}
		if _, visited := incoming[block]; visited {
			return false, false
		}
		edge := -1
		for i, pred := range block.Preds {
			if pred == previous {
				if edge >= 0 {
					return false, false
				}
				edge = i
			}
		}
		if edge < 0 {
			return false, false
		}
		incoming[block] = edge
	}
	return false, false
}

func boolProjection(fn *ssa.Function) *bool {
	var call *ssa.Call
	for _, block := range fn.Blocks {
		for _, inst := range block.Instrs {
			switch op := inst.(type) {
			case *ssa.Call:
				if call != nil || block.Index != 0 {
					return nil
				}
				call = op
			case ssa.CallInstruction, *ssa.RunDefers, *ssa.Panic:
				return nil
			}
		}
	}
	if call == nil {
		return nil
	}
	var result *bool
	for exit := range boolErrorExits(call.Common().StaticCallee(), 16) {
		value, known := projectionExit(fn, call, exit)
		if !known || (result != nil && *result != value) {
			return nil
		}
		result = &value
	}
	return result
}

// Use the compiler's lifted values. A missing or disagreeing normal exit
// cannot establish a singleton domain. Do not infer termination or purity.
// Short-circuit expressions can join both Boolean constants even when a
// predecessor cannot take the edge to this return. Use only unfiltered SSA
// constants to exclude an edge, never the conclusion of the join being proved.
func returnedBool(v ssa.Value, reachable []bool) (bool, bool) {
	phi, ok := v.(*ssa.Phi)
	if !ok || len(phi.Edges) > 256 {
		return exactBool(v)
	}
	var result, found bool
	for i, pred := range phi.Block().Preds {
		if !reachable[pred.Index] {
			continue
		}
		if branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If); ok {
			if cond, known := exactBool(branch.Cond); known {
				taken := pred.Succs[0]
				if !cond {
					taken = pred.Succs[1]
				}
				if taken != phi.Block() {
					continue
				}
			}
		}
		value, known := exactBool(phi.Edges[i])
		if !known || (found && result != value) {
			return false, false
		}
		result, found = value, true
	}
	return result, found
}

func (out goSSAObservations) observeBoolReturn(fn *ssa.Function, reachable []bool) {
	object, ok := fn.Object().(*types.Func)
	if !ok || fn.Synthetic != "" || fn.Recover != nil || !nullaryBool(fn.Signature) {
		return
	}
	if projected := boolProjection(fn); projected != nil {
		out.returns[object] = projected
		return
	}
	var result *bool
	for _, block := range fn.Blocks {
		if !reachable[block.Index] {
			continue
		}
		for _, inst := range block.Instrs {
			switch op := inst.(type) {
			case ssa.CallInstruction, *ssa.RunDefers, *ssa.Panic:
				return
			case *ssa.Return:
				value, known := returnedBool(op.Results[0], reachable)
				if !known || (result != nil && *result != value) {
					return
				}
				result = &value
			}
		}
	}
	if result != nil {
		out.returns[object] = result
	}
}

// Match a single private write/read pair. SSA has already eliminated
// register copies and lifted promotable locals. All remaining references
// must be accounted for, including stores, address escapes and other readers.
func exclusiveUses(v ssa.Value, uses ...ssa.Instruction) bool {
	refs := v.Referrers()
	if refs == nil || len(*refs) != len(uses) {
		return false
	}
	for _, want := range uses {
		found := false
		for _, ref := range *refs {
			if ref == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Only accept the method from the selected standard export set. A local
// Bool with identically named methods carries no atomic transfer semantics.
func atomicReceiver(graph *goModuleImporter, call *ssa.Call, name string, count int) *ssa.Alloc {
	common := call.Common()
	target := common.StaticCallee()
	if target == nil || target.Name() != name || len(common.Args) != count || target.Signature.Recv() == nil ||
		target.Pkg == nil || target.Pkg.Pkg.Path() != "sync/atomic" || !graph.standardNames["sync/atomic"] {
		return nil
	}
	receiver, ok := common.Args[0].(*ssa.Alloc)
	if !ok {
		return nil
	}
	named, ok := receiver.Type().(*types.Pointer).Elem().(*types.Named)
	if !ok || named.Obj().Name() != "Bool" || named.Obj().Pkg() != target.Pkg.Pkg {
		return nil
	}
	pkg, err := graph.standardImporter.Import("sync/atomic")
	if err != nil || pkg != target.Pkg.Pkg {
		return nil
	}
	return receiver
}

func localReturnInput(graph *goModuleImporter, block *ssa.BasicBlock, result ssa.Value) (ssa.Value, string) {
	// A single straight-line block makes the write order unambiguous.
	// Refuse any second use, even if it appears harmless.
	var value ssa.Value
	var route string
	for _, inst := range block.Instrs {
		if operand, ok := inst.(ssa.Value); ok && operand == result {
			return value, route
		}
		switch read := result.(type) {
		case *ssa.Lookup:
			m, ok := read.X.(*ssa.MakeMap)
			write, isUpdate := inst.(*ssa.MapUpdate)
			if !ok || !isUpdate || write.Map != m || !exclusiveUses(m, write, read) {
				continue
			}
			a, ka := read.Index.(*ssa.Const)
			b, kb := write.Key.(*ssa.Const)
			if ka && kb && a.Value != nil && b.Value != nil && a.Value.Kind() == constant.String && b.Value.Kind() == constant.String && constant.Compare(a.Value, token.EQL, b.Value) {
				value, route = write.Value, "MAP"
			}
		case *ssa.UnOp:
			if read.Op == token.ARROW {
				ch, ok := read.X.(*ssa.MakeChan)
				send, isSend := inst.(*ssa.Send)
				if ok && isSend && send.Chan == ch && exclusiveUses(ch, send, read) {
					if size, known := integerBits(ch.Size); known && size > 0 {
						value, route = send.X, "CHANNEL"
					}
				}
			} else if write, ok := inst.(*ssa.Store); ok && read.Op == token.MUL {
				if cell, ok := read.X.(*ssa.Alloc); ok && write.Addr == cell && privateCell(cell, write, write, read) {
					value, route = write.Val, "LOCAL"
				} else if sameSliceSlot(write, read) {
					value, route = write.Val, "SLICE"
				}
			}
		case *ssa.Call:
			write, ok := inst.(*ssa.Call)
			if !ok {
				continue
			}
			if cell := atomicReceiver(graph, read, "Load", 1); cell != nil && exclusiveUses(cell, write, read) && atomicReceiver(graph, write, "Store", 2) == cell {
				value, route = write.Common().Args[1], "ATOMIC"
			}
		}
	}
	return nil, ""
}

// Go may emit one constant initialization before the observed write.
// The initializer address must remain private and precede the write.
func privateCell(cell *ssa.Alloc, write *ssa.Store, uses ...ssa.Instruction) bool {
	if exclusiveUses(cell, uses...) {
		return true
	}
	if refs := cell.Referrers(); refs == nil || len(*refs) != len(uses)+1 {
		return false
	}
	for _, inst := range write.Block().Instrs {
		if inst == write {
			break
		}
		init, ok := inst.(*ssa.Store)
		if !ok {
			continue
		}
		if _, constantValue := init.Val.(*ssa.Const); !constantValue {
			continue
		}
		var use ssa.Instruction
		if init.Addr == cell {
			use = init
		} else if addr, ok := init.Addr.(*ssa.IndexAddr); ok && addr.X == cell && exclusiveUses(addr, init) {
			use = addr
		}
		if use != nil && exclusiveUses(cell, append(uses, use)...) {
			return true
		}
	}
	return false
}

func sameSliceSlot(write *ssa.Store, read *ssa.UnOp) bool {
	a, ok := write.Addr.(*ssa.IndexAddr)
	b, other := read.X.(*ssa.IndexAddr)
	if !ok || !other || a.X != b.X || !exclusiveUses(a, write) || !exclusiveUses(b, read) {
		return false
	}
	slice, ok := a.X.(*ssa.Slice)
	if !ok || !exclusiveUses(slice, a, b) {
		return false
	}
	backing, ok := slice.X.(*ssa.Alloc)
	if !ok || !privateCell(backing, write, slice) {
		return false
	}
	i, ki := integerBits(a.Index)
	j, kj := integerBits(b.Index)
	return ki && kj && i == j
}

// A direct SSA use at a normal return is a possible explicit flow, never
// a proof of the whole function's value. Limit control to a straight line
// or a single branch with terminal arms. Ignore implicit control inputs.
func (out goSSAObservations) observeReturnFlow(graph *goModuleImporter, fn *ssa.Function, reachable []bool) {
	if fn.Synthetic != "" || fn.Recover != nil || !nullaryBool(fn.Signature) || len(fn.Blocks) == 0 {
		return
	}
	entry := fn.Blocks[0]
	if len(fn.Blocks) != 1 && (len(fn.Blocks) != 3 || len(entry.Succs) != 2) {
		return
	}
	for _, block := range fn.Blocks {
		if block != entry && (len(block.Succs) != 0 || len(block.Preds) != 1 || block.Preds[0] != entry) {
			return
		}
		for _, inst := range block.Instrs {
			switch inst.(type) {
			case *ssa.RunDefers, *ssa.Defer:
				return
			}
		}
	}
	for _, block := range fn.Blocks {
		if !reachable[block.Index] || len(block.Instrs) == 0 {
			continue
		}
		ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		result := ret.Results[0]
		inverted := false
		for {
			neg, ok := result.(*ssa.UnOp)
			if !ok || neg.Op != token.NOT {
				break
			}
			inverted = !inverted
			result = neg.X
		}
		route := "DIRECT"
		if inverted {
			route = "NEGATED"
		} else if len(fn.Blocks) == 1 {
			if input, via := localReturnInput(graph, block, result); input != nil {
				result, route = input, via
			}
		}
		call, ok := result.(*ssa.Call)
		if !ok || call.Common().IsInvoke() {
			continue
		}
		pos := call.Common().Pos()
		if _, complete := out.returnNegated[pos]; complete || !pos.IsValid() {
			continue
		}
		if target := mergedFunction(call.Common().Value); target != nil && nullaryBool(target.Type().(*types.Signature)) {
			out.returnFlow[pos] = route
		}
	}
}

// The sole call supplies the sole normal return through zero or more Boolean negations. Before
// it allow only scalar control flow and function copies or joins. The SSA
// resolver must agree on a concrete target across every incoming value.
func (out goSSAObservations) observeForward(fn *ssa.Function, reachable []bool) {
	if fn.Synthetic != "" || fn.Recover != nil || !nullaryBool(fn.Signature) {
		return
	}
	var terminal *ssa.Call
	var negated bool
	for _, block := range fn.Blocks {
		for i, inst := range block.Instrs {
			if scalarStep(inst) {
				continue
			}
			switch op := inst.(type) {
			case *ssa.ChangeType, *ssa.Phi:
				if _, ok := inst.(ssa.Value).Type().Underlying().(*types.Signature); !ok {
					return
				}
			case *ssa.Call:
				if terminal != nil || !reachable[block.Index] || i+2 > len(block.Instrs) {
					return
				}
				var result ssa.Value = op
				for _, step := range block.Instrs[i+1 : len(block.Instrs)-1] {
					unary, ok := step.(*ssa.UnOp)
					if !ok || unary.Op != token.NOT || unary.X != result {
						return
					}
					result = unary
					negated = !negated
				}
				ret, ok := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
				if !ok || len(ret.Results) != 1 || ret.Results[0] != result {
					return
				}
				terminal = op
			case *ssa.Return:
				if terminal == nil || terminal.Block() != block {
					return
				}
			default:
				return
			}
		}
	}
	if terminal == nil || terminal.Common().IsInvoke() || !terminal.Common().Pos().IsValid() {
		return
	}
	target := mergedFunction(terminal.Common().Value)
	if target != nil && nullaryBool(target.Type().(*types.Signature)) {
		out.returnNegated[terminal.Common().Pos()] = negated
	}
}

// Close the effect bound only when every instruction is accounted for.
// The first field address can panic on a nil receiver. Subsequent stores
// through the same receiver can only execute after that dereference succeeds.
func (out goSSAObservations) observeReceiverStores(fn *ssa.Function) {
	if fn.Synthetic != "" || len(fn.Blocks) != 1 || len(fn.Params) != 1 ||
		len(fn.AnonFuncs) != 0 || fn.Signature.Results().Len() != 0 {
		return
	}
	var first token.Pos
	var stores int
	for _, inst := range fn.Blocks[0].Instrs {
		switch op := inst.(type) {
		case *ssa.FieldAddr:
			if op.X != fn.Params[0] || !op.Pos().IsValid() || op.Referrers() == nil || len(*op.Referrers()) != 1 {
				return
			}
			if !first.IsValid() {
				first = op.Pos()
			}
		case *ssa.Store:
			field, ok := op.Addr.(*ssa.FieldAddr)
			if !ok || out.fields[field.Pos()].exitBool == nil {
				return
			}
			stores++
		case *ssa.Return:
			if first.IsValid() && stores > 0 {
				access := out.fields[first]
				access.receiverStores = stores
				out.fields[first] = access
			}
		default:
			return
		}
	}
}

// At each normal exit walk backwards to the last store on every incoming
// path. Block entry is unknown if reached without a store. Visiting a loop
// once suffices: paths stop at the first definition and never carry a value
// through it. Keep one deterministic source witness for the field-level fact.
func receiverExit(stores map[*ssa.BasicBlock]*ssa.Store, exits []*ssa.BasicBlock, reachable []bool) (token.Pos, bool) {
	if len(exits) == 0 {
		return token.NoPos, false
	}
	if len(stores) == 1 {
		for block, store := range stores {
			value, ok := exactBool(store.Val)
			if !ok {
				return token.NoPos, false
			}
			for _, exit := range exits {
				if !block.Dominates(exit) {
					return token.NoPos, false
				}
			}
			return store.Addr.Pos(), value
		}
	}
	var witness token.Pos
	var result bool
	pending := append([]*ssa.BasicBlock(nil), exits...)
	seen := make(map[*ssa.BasicBlock]bool)
	remaining := maxRecords
	for len(pending) > 0 {
		last := len(pending) - 1
		block := pending[last]
		pending = pending[:last]
		if seen[block] || !reachable[block.Index] {
			continue
		}
		seen[block] = true
		if store := stores[block]; store != nil {
			value, ok := exactBool(store.Val)
			pos := store.Addr.Pos()
			if !ok || !pos.IsValid() || (witness.IsValid() && value != result) {
				return token.NoPos, false
			}
			if !witness.IsValid() || pos < witness {
				witness, result = pos, value
			}
			continue
		}
		if len(block.Preds) == 0 || len(block.Preds) > remaining {
			return token.NoPos, false
		}
		remaining -= len(block.Preds)
		pending = append(pending, block.Preds...)
	}
	return witness, result
}

// Transferring a pointer or an aggregate containing one can publish the
// receiver to another goroutine. Admit only known scalar copies here.
func independentCopy(v ssa.Value) bool {
	t := v.Type().Underlying()
	if basicScalar(t) {
		return true
	}
	fields, ok := t.(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < fields.NumFields(); i++ {
		if !basicScalar(fields.Field(i).Type().Underlying()) {
			return false
		}
	}
	return true
}

// Only stores through the original pointer receiver may participate.
// A call, defer or aliased store can invalidate the entire receiver.
func (out goSSAObservations) observeReceiverExit(fn *ssa.Function, reachable []bool) {
	recv := fn.Signature.Recv()
	if recv == nil || fn.Recover != nil {
		return
	}
	if _, ok := recv.Type().(*types.Pointer); !ok {
		return
	}
	var exits []*ssa.BasicBlock
	last := make(map[int]map[*ssa.BasicBlock]*ssa.Store)
	for _, block := range fn.Blocks {
		if !reachable[block.Index] {
			continue
		}
		for _, inst := range block.Instrs {
			switch op := inst.(type) {
			case *ssa.Send:
				if !independentCopy(op.X) {
					return
				}
			case *ssa.Select:
				for _, arm := range op.States {
					if arm.Send != nil && !independentCopy(arm.Send) {
						return
					}
				}
			case *ssa.MapUpdate:
				if !independentCopy(op.Key) || !independentCopy(op.Value) {
					return
				}
			case ssa.CallInstruction, *ssa.RunDefers:
				return
			case *ssa.Return:
				exits = append(exits, block)
			case *ssa.Store:
				field, ok := op.Addr.(*ssa.FieldAddr)
				if !ok || field.X != fn.Params[0] {
					return
				}
				if last[field.Field] == nil {
					last[field.Field] = make(map[*ssa.BasicBlock]*ssa.Store)
				}
				last[field.Field][block] = op
			}
		}
	}
	for _, stores := range last {
		pos, result := receiverExit(stores, exits, reachable)
		if !pos.IsValid() {
			continue
		}
		access := out.fields[pos]
		if access.write && access.root == recv {
			access.exitBool = &result
			out.fields[pos] = access
		}
	}
}

// Follow compiler merges and representation-preserving copies. A loop can
// revisit a value, but every concrete input must agree and at least one
// must exist. Loads, parameters and nil are never resolved by spelling.
func visitMergedValues(value ssa.Value, accept func(ssa.Value) bool) bool {
	pending := []ssa.Value{value}
	seen := make(map[ssa.Value]bool)
	remaining := 256
	for len(pending) > 0 {
		last := len(pending) - 1
		current := pending[last]
		pending = pending[:last]
		if seen[current] {
			continue
		}
		seen[current] = true
		var inputs []ssa.Value
		switch op := current.(type) {
		case *ssa.ChangeInterface:
			inputs = []ssa.Value{op.X}
		case *ssa.ChangeType:
			if _, ok := op.Type().Underlying().(*types.Signature); !ok {
				return false
			}
			inputs = []ssa.Value{op.X}
		case *ssa.Phi:
			inputs = op.Edges
		default:
			if !accept(current) {
				return false
			}
			continue
		}
		if len(inputs) == 0 || len(inputs) > remaining {
			return false
		}
		remaining -= len(inputs)
		pending = append(pending, inputs...)
	}
	return true
}

func concreteReceiver(value ssa.Value) types.Type {
	var concrete types.Type
	if !visitMergedValues(value, func(v ssa.Value) bool {
		box, ok := v.(*ssa.MakeInterface)
		if !ok || (concrete != nil && !types.Identical(box.X.Type(), concrete)) {
			return false
		}
		concrete = box.X.Type()
		return true
	}) {
		return nil
	}
	return concrete
}

func mergedFunction(value ssa.Value) *types.Func {
	var target *ssa.Function
	if !visitMergedValues(value, func(v ssa.Value) bool {
		fn, ok := v.(*ssa.Function)
		if !ok || fn.Synthetic != "" || (target != nil && target != fn) {
			return false
		}
		target = fn
		return true
	}) || target == nil {
		return nil
	}
	object, _ := target.Object().(*types.Func)
	return object
}

// Method-set lookup retains Go visibility and pointer receiver semantics.
// Promoted methods and implicit receiver wrappers remain opaque.
func workspaceCallTarget(program *ssa.Program, call *ssa.CallCommon) *types.Func {
	if callee := call.StaticCallee(); callee != nil {
		object, _ := callee.Object().(*types.Func)
		return object
	}
	if !call.IsInvoke() {
		return mergedFunction(call.Value)
	}
	concrete := concreteReceiver(call.Value)
	if concrete == nil {
		return nil
	}
	selection := program.MethodSets.MethodSet(concrete).Lookup(call.Method.Pkg(), call.Method.Name())
	if selection == nil || len(selection.Index()) != 1 {
		return nil
	}
	method, ok := selection.Obj().(*types.Func)
	if !ok || method != method.Origin() {
		return nil
	}
	receiver := method.Type().(*types.Signature).Recv()
	if receiver == nil || !types.Identical(receiver.Type(), concrete) {
		return nil
	}
	return method
}

func observeWorkspaceSSA(graph *goModuleImporter) goSSAObservations {
	program := ssa.NewProgram(graph.positions, ssa.BuildSerially)
	var workspace []*ssa.Package
	for _, identity := range graph.packages {
		member := graph.members[identity.ImportPath]
		if member.pkg != nil {
			workspace = append(workspace, program.CreatePackage(member.pkg, member.files, member.info, true))
		}
	}
	var dependencies func(*types.Package)
	dependencies = func(pkg *types.Package) {
		for _, imported := range pkg.Imports() {
			if program.Package(imported) == nil {
				program.CreatePackage(imported, nil, nil, true)
				dependencies(imported)
			}
		}
	}
	for _, pkg := range workspace {
		dependencies(pkg.Pkg)
	}
	calls := make(map[token.Pos]*types.Func)
	out := goSSAObservations{calls: calls, fields: make(map[token.Pos]goFieldAccess), unreachable: make(map[token.Pos]bool)}
	out.literals = make(map[token.Pos]*ast.FuncLit)
	out.returnFlow = make(map[token.Pos]string)
	out.returnNegated = make(map[token.Pos]bool)
	out.returns = make(map[*types.Func]*bool)
	out.effectFree = make(map[*types.Func]bool)
	out.linearReturn = make(map[*types.Func]bool)
	var visit func(*ssa.Function, map[ssa.Value]*types.Var)
	visit = func(fn *ssa.Function, captured map[ssa.Value]*types.Var) {
		for _, nested := range fn.AnonFuncs {
			visit(nested, captured)
		}
		reachable := reachableBlocks(fn)
		if obj, ok := fn.Object().(*types.Func); ok && linearBoolReturn(fn, reachable) {
			out.linearReturn[obj] = true
		}
		out.observeForward(fn, reachable)
		out.observeReturnFlow(graph, fn, reachable)
		out.observeBoolReturn(fn, reachable)
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				if reachable[block.Index] {
					out.observeField(fn, instruction, captured)
				}
				call, ok := instruction.(ssa.CallInstruction)
				if !ok || !call.Common().Pos().IsValid() {
					continue
				}
				// Only suppress a source call with explicit dead SSA evidence.
				// Any reachable instance at the same position takes precedence.
				pos := call.Common().Pos()
				if !reachable[block.Index] {
					if _, live := calls[pos]; !live {
						out.unreachable[pos] = true
					}
					continue
				}
				delete(out.unreachable, pos)
				// StaticCallee understands both direct functions and MakeClosure.
				// Only bind a literal owned by this lexical caller. Never infer
				// an invocation merely from constructing or escaping a closure.
				var literal *ast.FuncLit
				if target := call.Common().StaticCallee(); target != nil && target.Parent() == fn && target.Synthetic == "" {
					literal, _ = target.Syntax().(*ast.FuncLit)
				}
				if _, seen := calls[pos]; seen && out.literals[pos] != literal {
					literal = nil
				}
				out.literals[pos] = literal
				object := workspaceCallTarget(program, call.Common())
				if old, seen := calls[pos]; seen && old != object {
					object = nil
				}
				calls[pos] = object
			}
		}
		out.observeReceiverExit(fn, reachable)
		if fn.Signature.Recv() != nil {
			out.observeReceiverStores(fn)
		}
	}
	for _, pkg := range workspace {
		pkg.Build()
	}
	// Cross-package result projections require every source body to be built.
	for _, pkg := range workspace {
		for id, obj := range graph.members[pkg.Pkg.Path()].info.Defs {
			if f, ok := obj.(*types.Func); ok && id.Name != "_" {
				if fn := program.FuncValue(f); fn != nil {
					if scalarLeaf(fn) {
						out.effectFree[f] = true
					}
					visit(fn, capturedReceiver(fn))
				}
			}
		}
	}
	return out
}
