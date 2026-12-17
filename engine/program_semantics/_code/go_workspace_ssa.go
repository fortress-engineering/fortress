package main

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// Named-file builds of the older observers do not link x/tools. Register
// before any worker init function dispatches the selected protocol.
var _ = func() bool {
	workspaceStaticCalls = staticFunctionValues
	return true
}()

func staticFunctionValues(graph *goModuleImporter) map[token.Pos]*types.Func {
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
	var visit func(*ssa.Function)
	visit = func(fn *ssa.Function) {
		for _, nested := range fn.AnonFuncs {
			visit(nested)
		}
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				call, ok := instruction.(ssa.CallInstruction)
				if !ok || !call.Common().Pos().IsValid() {
					continue
				}
				var object *types.Func
				if callee := call.Common().StaticCallee(); callee != nil {
					object, _ = callee.Object().(*types.Func)
				}
				pos := call.Common().Pos()
				if old, seen := calls[pos]; seen && old != object {
					object = nil
				}
				calls[pos] = object
			}
		}
	}
	for _, pkg := range workspace {
		pkg.Build()
		for id, obj := range graph.members[pkg.Pkg.Path()].info.Defs {
			if f, ok := obj.(*types.Func); ok && id.Name != "_" {
				if fn := program.FuncValue(f); fn != nil {
					visit(fn)
				}
			}
		}
	}
	return calls
}
