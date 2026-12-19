"""Compare Go 1.22 workspace observations with frozen calls and native execution."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "engine/program_semantics/_code"
FIXTURE = ROOT / "engine/snapshot_governance/testing/_data/go_profile_request_v8.json"
SOURCES = {
    "alpha/alpha.go": """package alpha
func One[T any](x T) T { return x }
func Pair[A, B any](a A, b B) A { return a }
type Number int
var Fn = func() int { return 1 }
type Worker interface { Work() }
type Impl struct{}
func (Impl) Work() {}
""",
    "beta/beta.go": """package beta
import "example.test/alpha"
func Use() {
 ((alpha.One[int]))(1)
 alpha.One(1)
 alpha.Pair[int,string](1,"s")
 funcs := map[string]func() int{"x": func() int { return 1 }}
 (funcs["x"])()
 _ = (alpha.Number)(1)
 (alpha.Fn)()
 var worker alpha.Worker = alpha.Impl{}
 (worker.Work)()
 ((alpha.Impl{}).Work)()
}
""",
}
EXPECTED = [
    ("One", "DIRECT_FUNCTION", "example.test/alpha"),
    ("One", "DIRECT_FUNCTION", "example.test/alpha"),
    ("Pair", "DIRECT_FUNCTION", "example.test/alpha"),
    (None, "UNRESOLVED_CALL_FORM", None),
    ("Number", "TYPE_CONVERSION", None),
    ("Fn", "UNRESOLVED_FUNCTION_VALUE", None),
    ("Work", "UNRESOLVED_INTERFACE_DISPATCH", None),
    ("Work", "DIRECT_METHOD", "example.test/alpha"),
]
GENERIC_METHOD_SOURCES = {
    "alpha/alpha.go": """package alpha
type Box[T any] struct { Value T }
func (b Box[T]) Get() T { return b.Value }
type Wrap struct { Box[int] }
""",
    "beta/beta.go": """package beta
import "example.test/alpha"
func Use() int {
 b := alpha.Box[int]{Value: 3}
 return b.Get() + alpha.Box[int].Get(b) + (alpha.Wrap{}).Get()
}
""",
}


def request_with_source(beta_source: str, sources: dict[str, str] = SOURCES) -> bytes:
    request = json.loads(FIXTURE.read_bytes())
    request["target_os"] = "windows" if sys.platform == "win32" else "linux"
    for entry in request["files"]:
        source = beta_source if entry["path"] == "beta/beta.go" else sources.get(entry["path"])
        if source is None:
            continue
        raw = source.encode("utf-8")
        entry["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
        entry["source_base64"] = base64.b64encode(raw).decode("ascii")
    return json.dumps(request, separators=(",", ":")).encode("utf-8")


def observe(worker: Path, wire: bytes, environment: dict[str, str], version=8) -> dict:
    process = subprocess.run(
        [str(worker), f"--observe-go-workspace-v{version}"],
        timeout=60,
        input=wire,
        capture_output=True,
        env=environment,
        check=True,
    )
    return json.loads(process.stdout)


SSA_SOURCES = {
    "alpha/alpha.go": """package alpha
type Stepper interface { Step() int }
type Switch struct { On bool }
func (s *Switch) Step() int { s.On = true; return 3 }
type Other struct{}
func (Other) Step() int { return 7 }
func (s *Switch) Reset(b bool) int { s.On = false; if b { return 1 }; return 0 }
func (s *Switch) Maybe(b bool) { if b { return }; s.On = false }
func (s *Switch) ViaAlias(t *Switch) { s.On = false; t.On = true }
var Choice bool
func Same() bool { if Choice { return false }; return 7 == 8 }
func Diff() bool { if Choice { return false }; return true }
func Flag() bool { x := 3 < 4; return x }
func Calc(x int) int { if x > 0 { return 2*x }; return -x }
func Divide(x int) int { return 7/x }
func Shift(x int) int { return 1<<x }
func Read(p *int) int { return *p }
type Gate struct { Dirty, Open bool }
func (g *Gate) Unlock() { g.Dirty = false; g.Open = true }
func (g *Gate) Partial(skip bool) { g.Dirty = false; if skip { return }; g.Open = true }
func Joined() bool { x := false; if Choice { x = 3 == 4 }; return x }
func Disagree() bool { x := false; if Choice { x = true }; return x }
func Input() bool { x := false; if Choice { x = Choice }; return x }
func (s *Switch) SetJoined(b bool) { x := true; if b { x = 4 > 3 }; s.On = x }
func (s *Switch) SetDisagree(b bool) { x := true; if b { x = false }; s.On = x }
func (s *Switch) SetInput(b bool) { x := true; if b { x = b }; s.On = x }
func LoopJoined() bool { x := true; for i := 0; i < 3; i++ { if Choice { x = 4 > 3 } }; return x }
func LoopDiff() bool { x := true; for i := 0; i < 3; i++ { if Choice { x = false } }; return x }
func (s *Switch) Both(b bool) { if b { s.On = true; return }; s.On = true }
func (s *Switch) Different(b bool) { if b { s.On = true; return }; s.On = false }
func (s *Switch) Last(b bool) { if b { s.On = true }; s.On = false }
func (s *Switch) Optional(b bool) { if b { s.On = true; return }; if Choice { s.On = true } }
func (s *Switch) Repeat(n int) { s.On = true; for i := 0; i < n; i++ { s.On = true } }
func (s *Switch) Change(n int) { s.On = true; for i := 0; i < n; i++ { s.On = false } }
func (s *Switch) NoEntry(n int) { for i := 0; i < n; i++ { s.On = false; if Choice { s.On = false } } }
func (s *Switch) Deferred(b bool) { defer func() { s.On = false }(); if b { s.On = true; return }; s.On = true }
func (s *Switch) Aliased(t *Switch, b bool) { if b { s.On = true } else { s.On = true }; t.On = false }
func (s *Switch) Captured(b bool) { f := func(){ s.On = b }; f() }
func (s *Switch) Nested() { func(){ defer func(){ s.On = true }() }() }
func (s *Switch) ReadCaptured() bool { return func() bool { return s.On }() }
func (s *Switch) Shadow() { func(){ s := &Switch{}; s.On = true }() }
func (s *Switch) Rebound() { f := func(){ s.On = true }; s = &Switch{}; f() }
func (s *Switch) ThroughSibling() { f := func(){ s.On = true }; func(){ s = &Switch{} }(); f() }
func (s *Switch) Uncalled() { _ = func(){ s.On = true } }
func (s Switch) Copy() { func(){ s.On = true }() }
var Shared Switch
func PackageField() { func(){ Shared.On = !Shared.On }() }
func (s *Switch) Async() { done := make(chan bool); go func(){ s.On = true; done <- true }(); <-done }
func (s *Switch) Escape() { f := func(){ s.On = true }; replace(&s); f() }
func replace(p **Switch) { *p = &Switch{} }
type Fault struct{}
func (*Fault) Error() string { return "failure" }
func Load() (bool,error) { if Choice { return true, (*Fault)(nil) }; return false,nil }
func Good() (bool,error) { return true,nil }
func Bad() (bool,error) { return true,(*Fault)(nil) }
func Mixed() (bool,error) { if Choice { return true,nil }; return false,nil }
var Alternate bool
func LoopPair() (bool,error) {
 x := true
 for i:=0;i<3;i++ { if Choice { x = 4 > 3 } }
 return x,nil
}
func JoinedPair() (v bool, err error) {
 if Choice { v,err=true,(*Fault)(nil) }
 return
}
func NestedPair() (v bool, err error) {
 if Choice { if Alternate { v,err=true,(*Fault)(nil) } } else { v,err=true,(*Fault)(nil) }
 return
}
func SeparatePair() (v bool, err error) {
 if Choice { v=true }
 if Alternate { err=(*Fault)(nil) }
 return
}
func Later() (v bool, err error) { defer func(){v=Choice}(); return true,nil }
func (g *Gate) WithAlias() { g.Dirty=false; local:=g; next:=local; (*next).Open=false }
func (g *Gate) Repoint() { local:=g; local=&Gate{}; local.Open=false }
func (g *Gate) Either(b bool) { local:=g; if b { local=&Gate{} }; local.Open=false }
func (g *Gate) CopyGate() { local:=*g; local.Open=false }
func (g *Gate) Indirect() { g.Dirty=false; (*(&g)).Open=false }
func (g *Gate) Folded() { g.Dirty=false; _=len("x"); g.Open=false }
func FoldedLength() int { return len("x") }
type NativeFlag = bool
type DistinctFlag bool
type Inner struct { Hidden bool }
type Inventory struct { Inner; Flag, other NativeFlag; Defined DistinctFlag; _ bool; Raw []bool; Count int }
type EmptyInventory struct { Defined DistinctFlag }
func (g *Gate) Publish(c chan *Gate) { g.Open=true; c<-g }
func (g *Gate) SelectField(c chan *bool) { g.Open=true; select {case c<-&g.Open: default:} }
func (g *Gate) Put(m map[int]*Gate) { g.Open=true; m[0]=g }
func (g *Gate) CopyOut(c chan Gate) { g.Open=true; c<-*g }
""",
    "beta/beta.go": """package beta
import "example.test/alpha"
func Exact(s *alpha.Switch) int { var a alpha.Stepper = s; return a.Step() }
func Union(s *alpha.Switch, b bool) int { var a alpha.Stepper = s; if b { a = alpha.Other{} }; return a.Step() }
func Unknown(a alpha.Stepper) int { return a.Step() }
func Relay() bool { return alpha.Flag() }
func Invert() bool { return !alpha.Flag() }
func Merged(s, t *alpha.Switch, b bool) int {
 var a alpha.Stepper = s
 if b { a = t }
 return a.Step()
}
func MaybeNil(s *alpha.Switch, b bool) int {
 var a alpha.Stepper
 if b { a = s }
 return a.Step()
}
func Mixed(s *alpha.Switch, x alpha.Stepper, b bool) int {
 var a alpha.Stepper = s
 if b { a = x }
 return a.Step()
}
type Named interface { Step() int; Name() string }
type NamedSwitch struct{}
func (NamedSwitch) Step() int { return 9 }
func (NamedSwitch) Name() string { return "n" }
func Narrow() int { var n Named = NamedSwitch{}; var a alpha.Stepper = n; return a.Step() }
type Predicate func() bool
func NamedCall(b bool) bool {
 var f Predicate = alpha.Flag
 if b { f = alpha.Flag }
 return f()
}
func Different(b bool) bool {
 var f Predicate = alpha.Flag
 if b { f = alpha.Same }
 return f()
}
func Conditional(b bool) bool {
 var f Predicate
 if b { f = alpha.Flag }
 return f()
}
func External(f Predicate, b bool) bool {
 if b { f = alpha.Flag }
 return f()
}
func Loop(n int) bool {
 var f Predicate = alpha.Flag
 for i := 0; i < n; i++ { f = alpha.Flag }
 return f()
}
func Copied() bool { f := alpha.Flag; return f() }
func Typed() bool { var f Predicate = alpha.Flag; return f() }
func Flipped() bool { var f Predicate = alpha.Flag; return !f() }
func Mutating() bool { alpha.Choice = false; f := alpha.Flag; return f() }
func ForwardLoop() bool { var f Predicate = alpha.Flag; for i := 0; i < 3; i++ { if i == 1 { f = alpha.Flag } }; return f() }
func VaryLoop() bool { var f Predicate = alpha.Flag; for i := 0; i < 3; i++ { if i == 1 { f = alpha.Same } }; return f() }
func Observe() bool { var f Predicate = alpha.Flag; if alpha.Choice { f = alpha.Flag }; return f() }
func Bypass() bool { for i := 0; i < 3; i++ { if i == 1 { return false } }; return alpha.Flag() }
func Divisor() bool { x := 1; _ = 1/x; return alpha.Flag() }
func Extra() bool { alpha.Same(); return alpha.Flag() }
func Inline() bool { return func() bool { return alpha.Flag() }() }
func Captured(b bool) bool { f := func() bool { return b && alpha.Flag() }; return f() }
func DeferredResult() (v bool) { defer func() { v = alpha.Flag() }(); return }
func Concurrent() bool { c := make(chan bool, 1); go func() { c <- alpha.Flag() }(); return <-c }
func Ambiguous(b bool) bool { f := func() bool { return true }; if b { f = func() bool { return false } }; return f() }
func Nested() bool { return func() bool { return func() bool { return alpha.Flag() }() }() }
func Unused() bool { _ = func() bool { return alpha.Flag() }; return false }
func Project() bool { v, _ := alpha.Good(); return v }
func Boxed() bool { _, err := alpha.Bad(); return err == nil }
func Missing() bool { _, err := alpha.Good(); return nil != err }
func Guard() bool { v, err := alpha.Load(); if err != nil { return false }; return v }
func Pair() (bool,error) { return alpha.Bad() }
func ViaPair() bool { _, err := Pair(); return err == nil }
func Conflict() bool { v, err := alpha.Mixed(); if err != nil { return false }; return v }
func Changed() bool { v, _ := alpha.Good(); return !v }
func Delayed() bool { v, _ := alpha.Later(); return v }
func Cycle() (bool,error) { return Cycle() }
func Recursive() bool { v, _ := Cycle(); return v }
const Number = 1
func InRange() bool { x := true; for i:=0;i<3;i++ { if i==1 { x=4>3 } }; return x && Number>=1 && Number<=2 }
func Neither() bool { x := false; for i:=0;i<3;i++ { if i==1 { x=4<3 } }; return x || Number<1 || Number>2 }
func Uncertain() bool { x := true; if alpha.Choice { x=false }; return x && Number>=1 && Number<=2 }
func Both() bool { v, err := alpha.Load(); return v && err == nil }
func Either() bool { v, err := alpha.Load(); return !v || nil != err }
func Reversed() bool { v, err := alpha.Load(); return !(err != nil || !v) }
func Selected() bool { v, err := alpha.Load(); if err != nil { v = !v }; return v }
func Dependent() bool { v, err := alpha.Mixed(); return v && err == nil }
func Foreign() bool { v, err := alpha.Load(); if alpha.Choice { return v }; return err != nil }
func PairedLoop() bool { v, err := alpha.LoopPair(); return v && err == nil }
func Paired() bool { v, err := alpha.JoinedPair(); return v && err == nil }
func PairedComplement() bool { v, err := alpha.JoinedPair(); return !v || err != nil }
func PairedNested() bool { v, err := alpha.NestedPair(); return v && err == nil }
func Separate() bool { v, err := alpha.SeparatePair(); return v && err == nil }
func Repeated() bool { v, _ := alpha.Load(); _, e := alpha.Load(); return v && e == nil }
func UpperBound() bool { var n uint8=254; if alpha.Choice {n=255}; return n<254 }
func WideBound() bool { var n uint64=1<<63; if alpha.Choice {n=1<<64-1}; return n<1<<63 }
func MixedBound() bool { var n int8=-128; if alpha.Choice {n=127}; return n<0 }
func SignedWrap() bool { var n int8=127; n++; return n<0 }
func UnsignedWrap() bool { var n uint8=0; n--; return n<255 }
func MixedWrap() bool { var n uint8=254; if alpha.Choice {n=255}; n++; return n>0 }
func NarrowByte() bool { var n uint16=256; if alpha.Choice {n=512}; return uint8(n)==0 }
func NegativeByte() bool { var n int8=-1; return uint8(n)==0 }
func SignedByte() bool { var n uint16=255; return 0>int8(n) }
func MixedByte() bool { var n uint16=256; if alpha.Choice {n=257}; return uint8(n)==1 }
func Passed() bool { v:=alpha.Flag(); if alpha.Choice { return v }; return false }
func Discarded() bool { _=alpha.Flag(); return false }
func DeadReturn() bool { if false { return alpha.Flag() }; return false }
func IndirectReturn() bool { f:=alpha.Flag; if alpha.Choice { return !f() }; return true }
""",
}

RUNTIME = """package beta
import (
 "testing"
 "example.test/alpha"
)
func TestNilReceiver(t *testing.T) {
 defer func() {
  if recover() == nil { t.Fatal("nil receiver did not panic") }
 }()
 var g *alpha.Gate
 g.Unlock()
}
func TestWitnesses(t *testing.T) {
 for _, b := range []bool{false, true} {
  alpha.Choice = b
  gate:=&alpha.Gate{Open:true,Dirty:true}
  gate.Repoint(); gate.CopyGate()
  if !gate.Open { t.Fatal("nonreceiver overwrite") }
  gate.Either(b)
  if gate.Open!=b { t.Fatal("conditional overwrite") }
  gate.Open=true
  gate.WithAlias()
  if alpha.FoldedLength()!=1 { t.Fatal("constant built-in") }
  for _,write := range []func(){gate.Folded,gate.Indirect} {
   if gate.Open || gate.Dirty { t.Fatal("preceding receiver write") }
   gate.Open,gate.Dirty=true,true
   write()
  }
  if gate.Open || gate.Dirty { t.Fatal("receiver alias") }
  for _, other := range []bool{false,true} {
   alpha.Alternate = other
   if !PairedLoop() || Paired() || !PairedComplement() || PairedNested() || Separate() != (b && !other) {
    t.Fatal("return pair", b, other)
   }
  }
  if Passed()!=b || Discarded() || DeadReturn() || IndirectReturn()==b { t.Fatal("explicit flow", b) }
  if !NarrowByte() || NegativeByte() || !SignedByte() || MixedByte()!=b {
   t.Fatal("integer conversion", b)
  }
  if UpperBound() || WideBound() || MixedBound()==b || !SignedWrap() || UnsignedWrap() || MixedWrap()==b {
   t.Fatal("integer boundary", b)
  }
  if !InRange() || Neither() || Uncertain()==b { t.Fatal("short circuit", b) }
  if Both() || !Either() || Reversed() || Selected() || Dependent()!=b || Foreign()!=b || Repeated() {
   t.Fatal("correlated branch selection", b)
  }
  if !Project() || Boxed() || Missing() || Guard() || ViaPair() || Conflict()!=b || Changed() || Delayed()!=b {
   t.Fatal("correlated results", b)
  }
  if !Inline() || Captured(b) != b || !DeferredResult() || !Concurrent() || Ambiguous(b) == b || !Nested() || Unused() {
   t.Fatal("literal calls", b)
  }
  if !NamedCall(b) || Different(b) == b || External(alpha.Same, b) != b { t.Fatal("function selection") }
  if b && !Conditional(b) { t.Fatal("conditional function") }
  if !Loop(0) || !Loop(3) { t.Fatal("loop function") }
  if !ForwardLoop() || VaryLoop() || !Observe() || Bypass() || !Divisor() || !Extra() { t.Fatal("forwarding") }
  if alpha.Same() || alpha.Diff() == b || !Relay() || Invert() { t.Fatal("returns", b) }
  if alpha.Joined() || alpha.Disagree() != b || alpha.Input() != b { t.Fatal("joined return", b) }
  if !alpha.LoopJoined() || alpha.LoopDiff() == b { t.Fatal("loop return", b) }
  for _, initial := range []bool{false, true} {
   g := alpha.Gate{Dirty:b, Open:initial}
   g.Unlock()
   if g.Dirty || !g.Open { t.Fatal("two-field exit", initial, b) }
   for _, skip := range []bool{false,true} {
    g = alpha.Gate{Dirty:b, Open:initial}
    g.Partial(skip)
    if g.Dirty || g.Open != (initial || !skip) { t.Fatal("partial exit", initial, b, skip) }
   }
   s := &alpha.Switch{On:initial}
   s.Both(b)
   if !s.On { t.Fatal("agreeing exits") }
   s.Different(b)
   if s.On != b { t.Fatal("disagreeing exits") }
   s.Last(b)
   if s.On { t.Fatal("overwrite") }
   s.On = initial
   s.Optional(b)
   if s.On != (initial || b) { t.Fatal("missing store") }
   for _, iterations := range []int{0, 3} {
    s.Repeat(iterations)
    if !s.On { t.Fatal("stable loop") }
    s.Change(iterations)
    if s.On != (iterations == 0) { t.Fatal("changing loop") }
    s.On = initial
    s.NoEntry(iterations)
    if s.On != (iterations == 0 && initial) { t.Fatal("empty loop") }
   }
   s.Deferred(b)
   if s.On { t.Fatal("deferred overwrite") }
   s.Captured(b)
   if s.On != b || s.ReadCaptured() != b { t.Fatal("captured receiver", b) }
   s.On = false
   s.Shadow(); s.Rebound(); s.ThroughSibling(); s.Uncalled(); s.Copy(); s.Escape()
   if s.On { t.Fatal("unrelated storage") }
   alpha.Shared.On = b
   alpha.PackageField()
   if alpha.Shared.On == b { t.Fatal("package field") }
   s.Nested()
   if !s.On { t.Fatal("nested deferred receiver") }
   s.On = false
   s.Async()
   if !s.On { t.Fatal("synchronized write") }
   s.Aliased(s, b)
   if s.On { t.Fatal("aliased overwrite") }
   s.On = initial
   s.SetJoined(b)
   if !s.On { t.Fatal("joined store", b) }
   s.SetDisagree(b)
   if s.On == b { t.Fatal("different stores", b) }
   s.SetInput(b)
   if !s.On { t.Fatal("input store", b) }
   s.On = initial
   n := 0
   if b { n = 1 }
   if s.Reset(b) != n || s.On { t.Fatal("reset", initial, b) }
   s.On = initial
   s.Maybe(b)
   if s.On != (initial && b) { t.Fatal("early return") }
   s.ViaAlias(s)
   if !s.On { t.Fatal("alias") }
   s.ViaAlias(&alpha.Switch{})
   if s.On { t.Fatal("disjoint") }
   if Exact(s) != 3 || !s.On { t.Fatal("concrete receiver") }
   left, right := &alpha.Switch{}, &alpha.Switch{}
   if Merged(left, right, b) != 3 || left.On == b || right.On != b { t.Fatal("merged receiver") }
   if Mixed(s, alpha.Other{}, b) != 3+4*n || Narrow() != 9 { t.Fatal("interface conversion") }
   if b && MaybeNil(s, b) != 3 { t.Fatal("conditional assignment") }
   s.On = false
   if Union(s, b) != 3+4*n || s.On == b { t.Fatal("conditional receiver") }
   if Unknown(s) != 3 || Unknown(alpha.Other{}) != 7 { t.Fatal("parameter receiver") }
  }
 }
 alpha.Choice = true
 if !Copied() || !Typed() || Flipped() || !Mutating() || alpha.Choice { t.Fatal("alias returns") }
 if alpha.Calc(-2) != 2 || alpha.Calc(3) != 6 { t.Fatal("integer arithmetic") }
 for _, operation := range []func(){func(){MaybeNil(&alpha.Switch{},false)}, func(){Conditional(false)}, func(){alpha.Divide(0)}, func(){alpha.Shift(-1)}, func(){alpha.Read(nil)}} {
  func() {
   defer func(){ if recover()==nil { t.Fatal("expected panic") } }()
   operation()
  }()
 }
}
"""


def check_native_results(go, request, environment, directory):
    workspace = request["workspace"]
    records = [workspace["definition"], *(m["definition"] for m in workspace["modules"]),
               *request["files"]]
    for source in records:
        path = directory / source["path"]
        assert path.resolve().is_relative_to(directory.resolve())
        raw = base64.b64decode(source["source_base64"], validate=True)
        assert "sha256:" + hashlib.sha256(raw).hexdigest() == source["sha256"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (directory / "beta/oracle_test.go").write_bytes(RUNTIME.encode())
    process = subprocess.run(
        [go, "test", "-count=1", "-v", "-run", "^Test(Witnesses|NilReceiver)$", "./beta"],
        cwd=directory, capture_output=True, timeout=120,
        env=dict(environment, GO111MODULE="on", GOWORK=str(directory / "go.work")),
    )
    assert b"--- PASS: TestNilReceiver " in process.stdout, (process.stdout, process.stderr)
    assert process.returncode == 0 and b"--- PASS: TestWitnesses " in process.stdout, (
        process.stdout, process.stderr)


def check_test_ssa(go, worker, environment, directory):
    """Compare native internal and external test variants with exact source offsets."""
    scratch = directory / "observations"
    scratch.mkdir()
    internal = b"""package alpha
import "testing"
func TestFlag(t *testing.T) { if !Flag() { t.Fatal("flag") } }
var state Switch
func update() { state.On = !state.On }
func (s *Switch) clear() { s.On = false }
func (s *Switch) alias() { a:=s; a.On = true }
func (s Switch) copyOnly() { s.On = false }
func shadow() { var state Switch; state.On = true }
func dead() { if false { state.On = true; Flag() } }
func nested() { _ = func() { state.On = true } }
func inverted(t *testing.T) { if Flag() { t.Fatal("opposite") } }
func prior(t *testing.T) { state.On=true; if !Flag() { t.Fatal("prior") } }
func after(t *testing.T) { if !Flag() { t.Fatal("after") }; state.On=true }
func indirect(t *testing.T, p func() bool) { if !p() { t.Fatal("dynamic") } }
func trivial() int { return 2+3 }
"""
    external = b"""package beta_test
import "example.test/beta"
import "testing"
func TestImported(t *testing.T) { if !beta.Copied() { t.Fatal("copied") } }
func copied() bool { f := beta.Copied; return f() }
func mixed(b bool) bool { f := beta.Copied; if b { f = beta.Typed }; return f() }
func parameter(f func() bool) bool { return f() }
type runner struct{}
func (runner) helper() bool { return copied() }
func init() { panic("must never run") }
"""
    callbacks = b"""package beta_test
import ("testing"; "example.test/beta")
type local struct{}
func (local) Run(string, func(*testing.T)) {}
func TestNested(t *testing.T) {
    value := beta.Copied()
    t.Run("outer", func(t *testing.T) {
        t.Run("inner", func(t *testing.T) { if !value { t.Fatal("missing") } })
    })
    t.Run("second", (func(t *testing.T) { beta.Copied() }))
    local{}.Run("different", func(t *testing.T) { beta.Copied() })
    other := func(t *testing.T) { beta.Copied() }
    t.Run("variable", other)
    defer t.Run("later", func(t *testing.T) { beta.Copied() })
}
"""
    guards = b"""package beta_test
import ("testing"; "example.test/beta")
func TestGuards(t *testing.T) {
    t.Run("yes",func(t *testing.T){t.Parallel(); if !beta.Copied(){t.Fatal("false")}})
    t.Run("no",func(t *testing.T){t.Parallel(); if beta.Copied(){t.Fatal("true")}})
    t.Run("log",func(t *testing.T){t.Log("keep"); if beta.Copied(){t.Fatal("true")}})
    t.Run("later",func(t *testing.T){defer t.Parallel(); if beta.Copied(){t.Fatal("true")}})
}
"""
    conditional = b"""package beta_test
import ("testing"; "example.test/beta")
func TestOther(t *testing.T) {
    t.Run("with space", func(t *testing.T){})
    t.Run(t.Name(), func(t *testing.T){})
    if beta.Copied() { t.Run("conditional", func(t *testing.T){}) }
}
"""
    direct = b"""package alpha
import "testing"
func TestMain(m *testing.M){ m.Run() }
"""
    narrowed = b"""package beta_test
import ("flag"; "testing")
func TestMain(m *testing.M){ flag.Set("test.run","TestGuards/no"); m.Run() }
"""
    selected = {"beta/conditions_test.go": conditional,
                "alpha/direct_test.go": direct, "beta/narrow_test.go": narrowed,
                "beta/guard_test.go": guards, "beta/nested_test.go": callbacks, "alpha/flag_test.go": internal, "beta/other_test.go": external,
                "alpha/leaf_test.go": b"package alpha\nfunc leaf() bool { return true }\n"}
    for name, raw in selected.items():
        (directory / name).write_bytes(raw)
    installed = directory / "User applications - 安装" / worker.name
    installed.parent.mkdir()
    shutil.copy2(worker, installed)
    env = dict(environment, GO111MODULE="on", GOWORK=str(directory / "go.work"),
               FORTRESS_GO_TEST_SSA_DIR=str(scratch))
    version = subprocess.run([installed, "-V=full"], cwd=directory, env=env,
                             capture_output=True, check=True, timeout=30)
    digest = hashlib.sha256(worker.read_bytes()).hexdigest()
    assert version.stdout.split() == [b"fortresstestssa", b"version", b"devel",
                                      b"buildID=" + digest.encode()]
    result = subprocess.run(
        [go, "vet", "-vettool=" + str(installed.resolve()), "./alpha", "./beta"],
        cwd=directory, capture_output=True, timeout=180,
        env=env,
    )
    assert result.returncode == 0, result.stderr[-1000:]
    files = {row["file"]: row for path in scratch.glob("*.json")
             for row in [json.loads(path.read_bytes())]}
    assert set(files) == {Path(name).name for name in selected} | {"oracle_test.go"}
    other = files["conditions_test.go"]["bodies"]
    assert len(other) == 4
    assert all("entry_label" not in body["callback"] for body in other[1:])
    hook, = files["direct_test.go"]["bodies"]
    assert hook["main_run"] == direct.index(b"(", direct.index(b"m.Run"))
    changed, = files["narrow_test.go"]["bodies"]
    assert "main_run" not in changed
    guarded = files["guard_test.go"]["bodies"]
    assert len(guarded) == 5
    for body, expected in zip(guarded[1:], [True, False, None, None]):
        if expected is None:
            assert not body.get("conditional_returns")
            continue
        pause, predicate, fatal = body["calls"]
        assert [pause["name"], predicate["name"], fatal["name"]] == ["Parallel", "Copied", "Fatal"]
        assert body["conditional_returns"] == [
            {"parallel": pause["offset"], "predicate": predicate["offset"], "result": expected}]
    nested = files["nested_test.go"]["bodies"]
    children = {b["offset"]: b for b in nested if "callback" in b}
    assert len(nested) == 5 and len(children) == 3
    root = callbacks.index(b"TestNested")
    outer = callbacks.index(b"func(", callbacks.index(b'"outer"'))
    for label, parent, operation in ((b'"outer"', root, "Run"), (b'"inner"', outer, "Fatal"),
                                     (b'"second"', root, "Copied")):
        start = callbacks.index(label)
        site = callbacks.index(b"func(", start)
        child = children[site]
        edge = child["callback"]
        witness = edge["entry_label"]
        assert callbacks[witness["start_byte"]:witness["end_byte"]] == label
        assert (edge["parent"], edge["registration"]) == (parent, start - 1)
        assert edge["site"]["start_byte"] == site and edge["site"]["end_byte"] == site + 4
        assert [c["name"] for c in child["calls"]] == [operation]
    assert files["leaf_test.go"]["functions_only"] is True
    assert files["leaf_test.go"]["bodies"][0]["scalar_leaf"] is True
    assert "functions_only" not in files["other_test.go"]
    for name, raw in selected.items():
        row = files[Path(name).name]
        assert row["schema_version"] == {
            "beta/nested_test.go": 5, "beta/guard_test.go": 5,
            "beta/conditions_test.go": 2, "alpha/direct_test.go": 4,
        }.get(name, 1)
        assert row["sha256"] == "sha256:" + hashlib.sha256(raw).hexdigest()
        assert (directory / name).read_bytes() == raw
        for body in row["bodies"]:
            assert raw[body["offset"]:].startswith(body["name"].encode())
            assert all(raw[call["offset"]] == ord("(") for call in body["calls"])
    assert files["flag_test.go"]["package"] == "example.test/alpha"
    calls = files["flag_test.go"]["bodies"][0]["calls"]
    assert [(c["package"], c["name"]) for c in calls] == [
        ("example.test/alpha", "Flag"), ("testing", "Fatal")]
    local = {body["name"]: body for body in files["flag_test.go"]["bodies"]}
    assert "functions_only" not in files["flag_test.go"]
    for name, value in (("TestFlag", True), ("inverted", False)):
        predicate = local[name]["calls"][0]["offset"]
        assert local[name]["conditional_returns"] == [{"predicate": predicate, "result": value}]
    assert local["trivial"]["scalar_leaf"] is True
    for name in ("prior", "after", "indirect", "nested", "update"):
        assert not local[name].get("conditional_returns") and not local[name].get("scalar_leaf")
    writes = local["update"]["state_accesses"]
    assert [(a["name"], a["read"], a["write"], a["receiver"]) for a in writes] == [
        ("On", False, True, False), ("On", True, False, False)]
    alias, = local["alias"]["state_accesses"]
    assert alias["receiver_alias_v1"]["path"] == "flag_test.go"
    assert alias["receiver_alias_v1"]["start_byte"] == internal.index(b"a:=s")
    assert alias["exit_bool"] is True
    cleared, = local["clear"]["state_accesses"]
    assert cleared["receiver"] and cleared["write"] and cleared["exit_bool"] is False
    assert all(not local[name].get("state_accesses") for name in ("copyOnly", "shadow", "dead", "nested"))
    assert not local["dead"]["calls"]
    assert files["other_test.go"]["package"] == "example.test/beta_test"
    bodies = {body["name"]: body for body in files["other_test.go"]["bodies"]}
    assert set(bodies) == {"TestImported", "copied", "mixed", "parameter", "helper", "init"}
    imported = bodies["TestImported"]
    assert imported["conditional_returns"] == [{"predicate": imported["calls"][0]["offset"], "result": True}]
    assert bodies["helper"]["receiver"] == "example.test/beta_test.runner"
    assert bodies["helper"]["calls"][0]["name"] == "copied"
    target, = bodies["copied"]["calls"]
    assert (target["package"], target["name"]) == ("example.test/beta", "Copied")
    for name in ("mixed", "parameter"):
        unknown, = bodies[name]["calls"]
        assert set(unknown) == {"activation", "offset"}


def check_generated_selection(worker, environment):
    for prefix, generated in [
        ("// Code generated by fixture. DO NOT EDIT.\n", True),
        ("// generated by fixture\n", False),
    ]:
        files = dict(SOURCES)
        files["alpha/alpha.go"] = prefix + files["alpha/alpha.go"]
        request = json.loads(request_with_source(files["beta/beta.go"], files))
        request["schema_version"] = 9
        answer = observe(worker, json.dumps(request).encode(), environment, version=9)
        assert answer["status"] == "OBSERVED", answer.get("diagnostic")
        assert [row["path"] for row in answer["selection"] if row.get("generated")] == (
            ["alpha/alpha.go"] if generated else []
        )
        assert all(row["disposition"] == "SELECTED_GO_SOURCE" for row in answer["selection"])


    files = dict(SOURCES)
    files["gamma/gamma.go"] = ("//go:build neverselected\n\n// Code generated by fixture. DO NOT EDIT.\n"
                                "package gamma\nfunc malformed(\n")
    request = json.loads(request_with_source(files["beta/beta.go"], files))
    request["schema_version"] = 9
    answer = observe(worker, json.dumps(request).encode(), environment, version=9)
    excluded, = [row for row in answer["selection"] if row["path"] == "gamma/gamma.go"]
    assert excluded["generated"] and not excluded["native_match"]
    assert excluded["disposition"] == "EXCLUDED_BY_NAME_OR_CONSTRAINT"
    assert answer["status"] == "UNSUPPORTED" and answer["diagnostic"]["code"] == "NO_TARGET_PACKAGE_SOURCE"


def check_nested_member(worker, environment, request):
    """The child remains its own module and cannot also be a parent package."""
    candidate = json.loads(json.dumps(request))
    workspace = candidate["workspace"]
    _, beta, gamma = workspace["modules"]
    entry = workspace["definition"]
    raw = base64.b64decode(entry["source_base64"]).replace(b"./gamma", b"./beta/units/gamma")
    entry["source_base64"] = base64.b64encode(raw).decode()
    entry["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    gamma["root_directory"] = "beta/units/gamma"
    for file in [gamma["definition"], *candidate["files"]]:
        if file["path"].startswith("gamma/"):
            file["path"] = "beta/units/" + file["path"]
    result = observe(worker, json.dumps(candidate).encode(), environment, version=9)
    assert result["status"] == "OBSERVED", result.get("diagnostic")
    beta["packages"].append({"directory": "units/gamma", "import_path": beta["path"] + "/units/gamma"})
    result = observe(worker, json.dumps(candidate).encode(), environment, version=9)
    assert result["diagnostic"]["code"] == "INVALID_WORKSPACE_PACKAGE_MAPPING"


def check_member_dependencies(worker, environment, request, observed):
    """A manifest constraint never supplies a new module or an import edge."""
    for requirement, replacement, accepted in [
        ("example.test/alpha v0.0.0", "", True),
        ("(\n example.test/alpha v0.0.0 // indirect\n)", "", True),
        ("example.test/alpha v0.0.0", "example.test/alpha v0.0.0 => ./alpha", True),
        ("example.test/unknown v0.0.0", "", False),
        ("example.test/alpha v2.0.0", "", False),
        ("example.test/alpha v0.0.0", "example.test/alpha => ./alpha", False),
        ("example.test/alpha v0.0.0", "example.test/alpha v0.0.0 => ./beta", False),
        ("example.test/alpha v0.0.0", "example.test/alpha v0.0.0 => ../elsewhere", False),
    ]:
        candidate = json.loads(json.dumps(request))
        workspace = candidate["workspace"]
        beta = next(m for m in workspace["modules"] if m["path"] == "example.test/beta")
        for entry, line in [(beta["definition"], "require " + requirement),
                            (workspace["definition"], "replace " + replacement if replacement else "")]:
            if line:
                raw = base64.b64decode(entry["source_base64"]) + f"\n{line}\n".encode()
                entry["source_base64"] = base64.b64encode(raw).decode()
                entry["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
        wire = json.dumps(candidate).encode()
        result = observe(worker, wire, environment, version=9)
        assert result["request_sha256"] == "sha256:" + hashlib.sha256(wire).hexdigest()
        if accepted:
            assert result["status"] == "OBSERVED", result.get("diagnostic")
            assert result["observed_packages"] == observed
        else:
            assert result["status"] == "UNSUPPORTED", result["status"]


def check_local_replacements(worker, environment, request, observed):
    """Separate workspace entries from dependency-only compiler inputs."""
    def bind(entry, text):
        data = text.encode()
        entry["source_base64"] = base64.b64encode(data).decode()
        entry["sha256"] = "sha256:" + hashlib.sha256(data).hexdigest()

    for case in ("direct", "versioned", "version", "target", "entry", "missing", "unused", "unrequired"):
        candidate = json.loads(json.dumps(request))
        workspace = candidate["workspace"]
        alpha, beta, gamma = workspace["modules"]
        candidate["package_path"] = alpha["path"] if case == "entry" else beta["path"]
        workspace["modules"] = [beta, gamma]
        version = "v0.0.1" if case == "version" else "v0.0.0"
        workspace["local_replacements"] = [{"version": version, "module": alpha}]
        redirect = "example.test/alpha" + (" v0.0.0" if case == "versioned" else "")
        target = "./gamma" if case == "target" else "./alpha"
        directives = "go 1.22\nuse ./beta\nuse ./gamma\n"
        if case != "missing":
            directives += f"replace {redirect} => {target}\n"
        bind(workspace["definition"], directives)
        if case != "unrequired":
            bind(beta["definition"], "module example.test/beta\ngo 1.22\nrequire example.test/alpha v0.0.0\n")
        if case == "unused":
            for source in candidate["files"]:
                if source["path"] != "alpha/alpha.go":
                    bind(source, "package " + source["path"].split("/")[0] + "\n")
        wire = json.dumps(candidate).encode()
        result = observe(worker, wire, environment, version=9)
        assert result["request_sha256"] == "sha256:" + hashlib.sha256(wire).hexdigest()
        if case == "unused":
            assert result["status"] == "OBSERVED"
            assert {p["import_path"] for p in result["observed_packages"]} == {beta["path"], gamma["path"]}
            supplier, = [f for f in result["selection"] if f["path"] == "alpha/alpha.go"]
            assert supplier["disposition"] == "UNVISITED_MODULE_PACKAGE"
        elif case in ("direct", "versioned"):
            assert result["status"] == "OBSERVED", result.get("diagnostic")
            assert result["observed_packages"] == observed
            assert [m["path"] for m in result["workspace"]["modules"]] == [beta["path"], gamma["path"]]
            supplier, = result["workspace"]["local_replacements"]
            assert supplier["module"]["path"] == alpha["path"] and supplier["version"] == version
        else:
            assert result["status"] in ("UNSUPPORTED", "INVALID_REQUEST"), (case, result["status"])


def check_ssa(go, worker, digest, environment, directory):
    assert hashlib.sha256(worker.read_bytes()).hexdigest() == digest
    request = json.loads(request_with_source(SSA_SOURCES["beta/beta.go"], SSA_SOURCES))
    request["schema_version"] = 9
    check_native_results(go, request, environment, directory)
    wire = json.dumps(request, separators=(",", ":")).encode()
    answer = observe(worker, wire, environment, version=9)
    assert answer["request_sha256"] == "sha256:" + hashlib.sha256(wire).hexdigest()
    assert answer["status"] == "OBSERVED", answer.get("diagnostic")
    packages = {row["import_path"]: row for row in answer["observed_packages"]}
    alpha, beta = (packages["example.test/" + name] for name in ("alpha", "beta"))
    declarations = alpha["declarations"] + beta["declarations"]
    linear = {d["name"] for d in declarations if d.get("linear_return")}
    assert {"Flag", "Relay", "DeadReturn"} <= linear and not linear.intersection({"LoopJoined", "Invert", "Inline", "PairedLoop"}), linear
    assert {d["name"] for d in declarations if d.get("effect_free_body")} == {"Calc", "Flag", "Unused", "InRange", "Neither", "SignedWrap", "UnsignedWrap"}
    assert {d["name"]: d["constant_bool_return"] for d in declarations
            if "constant_bool_return" in d} == {
                "Same": False, "Flag": True, "Joined": False, "LoopJoined": True, "Unused": False,
                "InRange": True, "Neither": False, "Project": True, "Boxed": False, "Missing": False, "Guard": False, "ViaPair": False,
                "Changed": False, "Both": False, "Either": True, "Reversed": False, "Selected": False,
                "PairedLoop": True, "Paired": False, "PairedComplement": True, "PairedNested": False,
                "UpperBound": False, "WideBound": False, "SignedWrap": True, "UnsignedWrap": False,
                "NarrowByte": True, "NegativeByte": False, "SignedByte": True, "DeadReturn": False}
    sites = [c for c in beta["calls"] if c["span"]["start_line"] >= 63]
    literals = [c for c in sites if c["resolution"] == "STATIC_FUNCTION_LITERAL"]
    assert [(c["span"]["start_line"], c["activation"]) for c in literals] == [
        (63, "ORDINARY"), (64, "ORDINARY"), (65, "DEFERRED"), (66, "GOROUTINE"),
        (68, "ORDINARY"), (68, "ORDINARY")], sites
    for call in literals:
        target = call["literal_target"]
        assert ("variable" in target) == (call["span"]["start_line"] == 64)
        child, = [c for c in sites if c["caller_declaration"] == target["declaration"]]
        assert child["caller_kind"] == "FUNCTION_LITERAL" and child["caller_body"] == target["body"]
    unknown, = [c for c in sites if c["span"]["start_line"] == 67]
    assert unknown["resolution"] == "UNRESOLVED_FUNCTION_VALUE" and "literal_target" not in unknown
    witnesses = sorted(sites, key=lambda c: c["span"]["start_line"])[-4:]
    assert [c.get("partial_return_flow") for c in witnesses] == ["DIRECT", None, None, "NEGATED"], witnesses
    assert not any(c.get("negates_result") or c.get("forwards_result") for c in witnesses)
    prior = [c for c in beta["calls"] if c["span"]["start_line"] < 63]
    rows = {row["caller_declaration"]["start_line"]: row for row in prior}
    assert set(rows) == {3, 4, 5, 6, 7, 8, 13, 18, 27, 29, 34, 39, 44, 48, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62}, rows.keys()
    assert rows[57]["resolution"] == "STATIC_FUNCTION_VALUE" and rows[57]["forwards_result"]
    assert rows[58]["resolution"] == "UNRESOLVED_FUNCTION_VALUE"
    controls = [call for call in prior if call["caller_declaration"]["start_line"] >= 58]
    assert len(controls) == 6 and not any(call.get("forwards_result") for call in controls)
    assert {line for line, call in rows.items() if call.get("negates_result")} == {7, 55}
    for line in (53, 54, 55, 56):
        assert rows[line]["resolution"] == "STATIC_FUNCTION_VALUE"
        assert bool(rows[line].get("forwards_result")) == (line in (53, 54))
    for line in (29, 48):
        assert rows[line]["resolution"] == "STATIC_FUNCTION_VALUE", rows[line]
        assert rows[line]["declaration_package"] == "example.test/alpha"
        assert rows[line]["declaration"]["start_line"] == 13
        assert not rows[line].get("forwards_result")
    for line in (34, 39, 44):
        assert rows[line]["resolution"] == "UNRESOLVED_FUNCTION_VALUE", rows[line]
        assert rows[line].get("declaration") is None
    for line, package, method in [(8, "alpha", 4), (27, "beta", 25)]:
        assert rows[line]["resolution"] == "STATIC_INTERFACE_METHOD", rows[line]
        assert rows[line]["declaration_package"] == "example.test/" + package
        assert rows[line]["declaration"]["start_line"] == method
    assert rows[3]["resolution"] == "STATIC_INTERFACE_METHOD"
    assert rows[3]["declaration_package"] == "example.test/alpha"
    assert rows[3]["declaration"]["start_line"] == 4
    for line in (4, 5, 13, 18):
        assert rows[line]["resolution"] == "UNRESOLVED_INTERFACE_DISPATCH"
        assert rows[line].get("declaration") is None
    assert rows[6]["forwards_result"] and not rows[7].get("forwards_result")
    raw = SSA_SOURCES["alpha/alpha.go"].encode()
    structs = {d["name"]: d["boolean_fields_v1"] for d in alpha["source_declarations"]
               if d.get("type_form") == "STRUCT"}
    assert set(structs["Gate"]["fields"]) == {"Dirty", "Open"}
    assert set(structs["Inner"]["fields"]) == {"Hidden"}
    assert structs["EmptyInventory"]["fields"] == {}
    inventory = structs["Inventory"]
    assert set(inventory["fields"]) == {"Flag", "other"}
    for name, span in inventory["fields"].items():
        assert inventory["body"]["start_byte"] < span["start_byte"] < span["end_byte"] < inventory["body"]["end_byte"]
        assert raw[span["start_byte"]:span["end_byte"]] == name.encode()
        assert span["path"] == "alpha/alpha.go"
    assert all("boolean_fields_v1" not in d for d in alpha["source_declarations"]
               if d.get("type_form") != "STRUCT")
    alias_start = raw.index(b"WithAlias")
    indirect = raw.index(b"Indirect() { g.Dirty")
    accesses = [item for item in alpha["state_accesses"] if alias_start <= item["caller"]["start_byte"] < indirect]
    publish = raw.index(b"Publish(c chan")
    partial = [item for item in alpha["state_accesses"] if indirect <= item["caller"]["start_byte"] < publish]
    published = [item for item in alpha["state_accesses"] if item["caller"]["start_byte"] >= publish]
    assert all("receiver_stores" not in item for item in published)
    for signature in (b"Publish(c", b"SelectField(c", b"Put(m", b"CopyOut(c"):
        stores = [item for item in published if item["caller"]["start_byte"] == raw.index(signature)
                  and item["write"] and item["name"] == "Open"]
        assert len(stores) == 1, (signature, published)
        if signature == b"CopyOut(c":
            assert stores[0]["exit_bool"] is True
        else:
            assert "exit_bool" not in stores[0], signature
    assert [item["name"] for item in partial] == ["Dirty", "Dirty", "Open"]
    assert all("receiver_stores" not in item for item in partial)
    assert any(c["caller_declaration"]["start_byte"] == raw.index(b"FoldedLength")
               for c in alpha["calls"] if c.get("caller_declaration"))
    dirty, opened = accesses
    assert dirty["receiver_stores"] == 2 and "receiver_alias_v1" not in dirty
    assert opened["receiver_alias_v1"]["start_byte"] == raw.index(b"next:=local")
    assert opened["base"]["start_byte"] == raw.index(b"next).Open")
    assert all(a["receiver"] and a["write"] and a["exit_bool"] is False
               and a["root"]["start_byte"] == raw.rindex(b"g *Gate", 0, alias_start) for a in accesses)
    previous = [a for a in alpha["state_accesses"] if a["caller"]["start_byte"] < alias_start]
    bounds = [(item["caller"]["start_line"], item["name"], item["receiver_stores"])
              for item in previous if "receiver_stores" in item]
    assert bounds == [(19, "Dirty", 2)], bounds
    exits = [(item["caller"]["start_line"], item["name"], item["exit_bool"])
             for item in previous if "exit_bool" in item]
    assert sorted(exits) == [
        (4, "On", True), (7, "On", False), (19, "Dirty", False),
        (19, "Open", True), (20, "Dirty", False), (24, "On", True),
        (29, "On", True), (31, "On", False), (33, "On", True),
    ], exits
    targets = {c["literal_target"]["declaration"]["start_byte"] for c in alpha["calls"] if "literal_target" in c}
    captured = [a for a in alpha["state_accesses"] if a["caller"]["start_byte"] in targets]
    assert sorted((a["caller"]["start_line"], a["receiver"], a["read"], a["write"]) for a in captured) == [
        (36, True, False, True), (38, True, False, True), (39, True, False, True),
        (40, True, True, False), (47, False, False, True), (47, False, True, False),
        (48, True, False, True),
    ], captured
    assert not any("exit_bool" in a or "receiver_stores" in a for a in captured)
    imports = SSA_SOURCES["beta/beta.go"].replace(
        "package beta", 'package beta\nimport ("context"; "net")', 1
    ) + "\nfunc Standard() { _,cancel:=context.WithCancel(context.Background());defer cancel();a,b:=net.Pipe();a.Close();b.Close() }\n"
    imports = imports.replace('import ("context"; "net")', 'import ("context"; "net"; "sync/atomic")')
    imports += """
func Slot() bool { s:=[]bool{false}; b:=s; b[0]=alpha.Flag(); return s[0] }
func Key() bool { m:=map[string]bool{}; b:=m; b["k"]=alpha.Flag(); return m["k"] }
func Queue() bool { c:=make(chan bool,1); c<-alpha.Flag(); return <-c }
func Cell() bool { var a atomic.Bool; b:=&a; b.Store(alpha.Flag()); return a.Load() }
func Pointer() bool { v:=false; p:=&v; *p=alpha.Flag(); return v }
func Other() bool { m:=map[string]bool{}; m["k"]=alpha.Flag(); return m["v"] }
func Reset() bool { var a atomic.Bool; a.Store(alpha.Flag()); a.Store(false); return a.Load() }
func Earlier() bool { c:=make(chan bool,2); c<-false; c<-alpha.Flag(); return <-c }
func SeparateSlot() bool { s:=[]bool{false,false}; s[0]=alpha.Flag(); return s[1] }
"""
    extra = json.loads(request_with_source(imports, SSA_SOURCES))
    extra["schema_version"] = 9
    result = observe(worker, json.dumps(extra, separators=(",", ":")).encode(), environment, version=9)
    assert result["status"] == "OBSERVED", result.get("diagnostic")
    assert result["standard_export_set_ref"] == answer["standard_export_set_ref"]
    calls = [call for package in result["observed_packages"] for call in package["calls"]]
    targets = {(c["standard_function"]["package"], c["name"]) for c in calls if "standard_function" in c}
    assert {("context", "WithCancel"), ("net", "Pipe")} <= targets, targets
    storage = [c for c in calls if c["span"]["path"] == "beta/beta.go" and c.get("name") == "Flag"
               and c["span"]["start_line"] >= imports[:imports.index("func Slot()")].count("\n") + 1]
    storage.sort(key=lambda c: c["span"]["start_line"])
    assert [c.get("partial_return_flow") for c in storage] == [
        "SLICE", "MAP", "CHANNEL", "ATOMIC", "LOCAL", None, None, None, None], storage
    check_nested_member(worker, environment, request)
    check_member_dependencies(worker, environment, request, answer["observed_packages"])
    check_local_replacements(worker, environment, request, answer["observed_packages"])
    check_generated_selection(worker, environment)
    check_test_ssa(go, worker, environment, directory)
    assert hashlib.sha256(worker.read_bytes()).hexdigest() == digest
    print(f"native Go v9 SSA gate passed on {request['target_os']}/amd64, worker {digest}")


def check_command_source(go, environment, directory):
    worker = Path(directory) / ("source.exe" if sys.platform == "win32" else "source")
    subprocess.run(
        [go, "build", "-trimpath", "-buildvcs=false", "-p=1", "-ldflags=-buildid=",
         "-o", str(worker), str(WORKER / "collector.go")],
        cwd=directory, env=environment, check=True, timeout=180,
    )

    def digest(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()

    def run(source, *, path="app.go", stale=False, accept=False, **overrides):
        item = dict(path=path, sha256=digest(b"stale" if stale else source),
                    source_base64=base64.b64encode(source).decode())
        request = dict(schema_version=1, package_path="command-line-arguments", go_version="go1.22",
                       target_os=environment["GOOS"], target_arch="amd64", files=[item])
        request.update(overrides)
        wire = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        result = subprocess.run([worker, "--observe-go-command-source-v1"], input=wire,
                                capture_output=True, env=environment, cwd=directory, timeout=15)
        if not accept:
            assert result.returncode == 2 and not result.stdout
            return
        assert result.returncode == 0, result.stderr
        row = json.loads(result.stdout)
        assert row["request_sha256"] == digest(wire) and row["schema_version"] == 1
        assert row["file"] == {"path": path, "sha256": digest(source)}
        return row["sites"]

    valid = 'package main\r\n// \u03c0\r\nimport alias "fmt"\r\nfunc main() { alias.Println(1) }\r\n'.encode()
    sites = run(valid, accept=True)
    assert [(s["kind"], s["name"]) for s in sites] == [
        ("PACKAGE_CLAUSE", "main"), ("IMPORT_DECLARATION", "fmt"), ("FUNCTION", "main"),
    ]
    pos = sites[1]["span"]
    assert (pos["path"], pos["start_line"], pos["start_byte_column"]) == ("app.go", 3, 14)
    assert valid[pos["start_byte"]:pos["end_byte"]] == b'"fmt"'
    for source in (b"package other", b'package main\nimport "C"', b"//go:build linux\npackage main",
                   b"package main\nfunc broken(", b"// Code generated by tool. DO NOT EDIT.\npackage main",
                   b"package main\nfunc missing()"):
        run(source)
    run(valid, stale=True)
    run(valid, schema_version=2)
    run(valid, go_version="go1.17")
    run(valid, path="app_test.go")
    run(valid, target_os="windows" if environment["GOOS"] == "linux" else "linux")


def main() -> None:
    if not __debug__:
        raise SystemExit("native Go gate requires active assertions")
    if sys.platform not in ("win32", "linux"):
        raise SystemExit("native Go gate supports Windows and Linux amd64")
    go = sys.argv[1] if len(sys.argv) > 1 else shutil.which("go")
    if go is None:
        raise SystemExit("Go 1.22 toolchain is required")
    version = subprocess.run([go, "version"], capture_output=True, check=True, text=True).stdout
    pin = "go1.22.12" if sys.platform == "win32" else "go1.22.2"
    target_os = "windows" if sys.platform == "win32" else "linux"
    if version.strip() != f"go version {pin} {target_os}/amd64":
        raise SystemExit(f"unsupported Go toolchain: {version.strip()}")
    environment = os.environ.copy()
    environment.update(
        CGO_ENABLED="0",
        GO111MODULE="off",
        GOARCH="amd64",
        GOOS=target_os,
        GODEBUG="gotypesalias=0",
        GOAMD64="v1",
        GOENV="off",
        GOFLAGS="",
        GOPROXY="off",
        GOSUMDB="off",
        GOTOOLCHAIN="local",
        GOWORK="off",
    )
    with tempfile.TemporaryDirectory(prefix="fortress-go-native-calls-") as directory:
        if len(sys.argv) > 2:
            if len(sys.argv) != 5 or sys.argv[2] != "--worker-v9":
                raise SystemExit("usage: go_call_gate.py GO [--worker-v9 WORKER SHA256]")
            check_ssa(go, Path(sys.argv[3]), sys.argv[4], environment, Path(directory))
            return
        check_command_source(go, environment, directory)
        worker = Path(directory) / ("collector.exe" if sys.platform == "win32" else "collector")
        files = sorted(str(path) for path in WORKER.glob("*.go") if path.name != "go_workspace_ssa.go")
        subprocess.run(
            [go, "build", "-trimpath", "-buildvcs=false", "-p=1", "-ldflags=-buildid=", "-o", str(worker), *files],
            cwd=directory,
            env=environment,
            check=True,
        )
        observed = observe(worker, request_with_source(SOURCES["beta/beta.go"]), environment)
        assert observed["status"] == "OBSERVED", observed.get("diagnostic")
        beta = next(
            package for package in observed["observed_packages"]
            if package["import_path"] == "example.test/beta"
        )
        calls = [
            (call.get("name"), call["resolution"], call.get("declaration_package"))
            for call in beta["calls"]
        ]
        assert calls == EXPECTED, (calls, EXPECTED)
        generic_methods = observe(
            worker,
            request_with_source(GENERIC_METHOD_SOURCES["beta/beta.go"], GENERIC_METHOD_SOURCES),
            environment,
        )
        assert generic_methods["status"] == "OBSERVED", generic_methods.get("diagnostic")
        method_package = next(
            package for package in generic_methods["observed_packages"]
            if package["import_path"] == "example.test/beta"
        )
        method_calls = [
            (call.get("name"), call["resolution"], call.get("declaration_package"))
            for call in method_package["calls"]
        ]
        assert method_calls == [("Get", "DIRECT_METHOD", "example.test/alpha")] * 3, method_calls
        invalid = SOURCES["beta/beta.go"].replace(
            "((alpha.One[int]))(1)", "((alpha.One[struct{ X int }]))(1)"
        )
        refused = observe(worker, request_with_source(invalid), environment)
        assert refused["status"] == "INVALID_SOURCE", refused
        assert refused["diagnostic"]["code"] == "TYPE_CHECK_REJECTED", refused
    print("native Go v8 call-resolution gate passed")


if __name__ == "__main__":
    main()
