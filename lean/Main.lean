import Lean.Data.Json

open Lean

structure Operand where
  kind : String
  size : Nat
  identity : Int
  temporary : Nat
  spilled : Nat
  parameter : Nat
  localSymbol : Nat
  storageKey : Int
  volatileAccess : Nat
  volatileStorage : Nat
  genericPointer : Nat
  aggregate : Nat
  name : String
  storage : String
  regs : Array String
  bytes : Array Nat
  deriving FromJson

structure CallInfo where
  target : String
  argSize : Nat
  abi : Array String
  deriving FromJson

structure ICode where
  op : String
  skip : Nat
  pointerSet : Nat
  arg : Int
  label : Int
  left : Option Operand
  right : Option Operand
  result : Option Operand
  call : Option CallInfo
  deriving FromJson

structure Snapshot where
  version : Nat
  name : String
  rname : String
  previousBank : Int
  bank : Int
  entry : Int
  exitLabel : Int
  returnSize : Nat
  abi : Array String
  code : Array ICode
  deriving FromJson

structure Fact where
  value : Option Nat := none
  copy : Nat := 0
  deriving Inhabited

structure GenState where
  text : String := ""
  facts : Array Fact := Array.replicate 12 {}
  deriving Inhabited

abbrev Gen := StateT GenState (Except String)

private def rn := #["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
private def regNames := rn ++ #["dpl", "dph", "b", "a"]
private def abiRegs := #["dpl", "dph", "b", "a", "r4", "r5", "r6", "r7"]
private def regIdx (s : String) : Option Nat :=
  regNames.toList.idxOf? (if s == "acc" then "a" else if s.startsWith "ar" then s.drop 1 |>.toString else s)
private def dname (s : String) : String :=
  if rn.contains s then "a" ++ s else if s == "a" then "acc" else s

private def imm (v : Nat) : String :=
  let digits := "0123456789abcdef".toList.toArray
  "#0x" ++ String.ofList [digits[(v / 16) % 16]!, digits[v % 16]!]

private def immediate (s : String) : Option Nat := do
  if !s.startsWith "#0x" then none else
    (s.toList.drop 3).foldlM (fun n c => do
      let i ← "0123456789abcdef".toList.idxOf? c
      pure (16 * n + i)) 0

private def appendLine (line : String) (indent : Bool := false) : Gen Unit :=
  modify fun st => { st with text := st.text ++ (if indent then "\t" else "") ++ line ++ "\n" }

private def readFact (n : Nat) : Gen Fact := return (← get).facts[n]!
private def setFact (n : Nat) (f : Fact) : Gen Unit :=
  modify fun st => { st with facts := st.facts.set! n f }
private def setValue (n : Nat) (v : Option Nat) : Gen Unit := setFact n { value := v }
private def invalidate : Gen Unit := modify fun st => { st with facts := Array.replicate 12 {} }
private def emitLabel (s : String) : Gen Unit := do
  invalidate
  appendLine s

private def rtrackGetLit (v : Nat) : Gen (Option String) := do
  let st ← get
  return (#[11, 7, 6, 5, 4, 3, 2, 1, 0] : Array Nat).findSome? fun i =>
    if st.facts[i]!.value == some v then some regNames[i]! else none

-- Only forms emitted by the supported generator cases may pass here.
private partial def emit (inst args : String) : Gen Unit := do
  let line := appendLine (if args.isEmpty then inst else inst ++ "\t" ++ args) true
  let parts := (args.splitOn ",").toArray
  let dst := parts[0]!.trimAscii.toString
  let src := parts[1]?.getD "" |>.trimAscii.toString
  match inst with
  | "mov" =>
    if let some d := regIdx dst then
      if let some v := immediate src then
        let old := (← readFact d).value
        if old == some v then return ()
        if d != 11 && d != 8 && d != 9 && (← readFact 11).value == some v then
          emit "mov" (regNames[d]! ++ ",a")
        else if old.any (· + 1 == v) then
          emit "inc" regNames[d]!
        else if old.any (fun x => x == v + 1) && !(d == 11 && v == 0) then
          emit "dec" regNames[d]!
        else
          setValue d (some v)
          line
      else if let some s := regIdx src then
        if d == s then return ← line
        let fs ← readFact s
        let fd ← readFact d
        if fs.copy != 0 && fs.copy == fd.copy then return ()
        let mut copy := fs.copy
        if copy == 0 then
          let facts := (← get).facts
          copy := ((List.range 13).drop 1).find? (fun i => !(facts.any (·.copy == i))) |>.getD 0
          setFact s { fs with copy := copy }
        setFact d { fs with copy := copy }
        line
      else
        setValue d none
        line
    else if dst.startsWith "_" || dst.startsWith "(_" then
      -- rtrack's direct-to-symbol rewrite requires no space after the comma.
      if let some v := immediate (parts[1]?.getD "") then
        if let some r ← rtrackGetLit v then
          return ← emit "mov" (dst ++ "," ++ r)
      line
    else throw "rtrack: mov destination"
  | "inc" | "dec" =>
    if let some i := regIdx dst then
      let f ← readFact i
      setValue i (f.value.map fun x => (x + (if inst == "inc" then 1 else 255)) % 256)
      line
    else throw s!"rtrack: {inst} operand"
  | "clr" =>
    if dst != "a" then throw "rtrack: clr operand"
    let old := (← readFact 11).value
    setValue 11 (some 0)
    unless old == some 0 do line
  | "xch" =>
    if dst != "a" then throw "rtrack: xch operand"
    let some s := regIdx src | throw "rtrack: xch operand"
    let a ← readFact 11
    setFact 11 (← readFact s)
    setFact s a
    line
  | "lcall" =>
    -- These runtime helpers preserve some tracked values in rtrack_update.
    if #["__gptrput", "__gptrget", "__decdptr"].contains args then throw "rtrack: runtime helper"
    invalidate
    line
  | "ret" | "ljmp" => invalidate; line
  | _ => throw s!"rtrack: {inst}"

structure AsmOp where
  kind : String
  size : Nat
  regs : Array String := #[]
  name : String := ""
  bytes : Array Nat := #[]
  volatileStorage : Bool := false
  deriving Inhabited

private def abiRegOp (size : Nat) : AsmOp :=
  { kind := "register", size := size, regs := abiRegs.extract 0 size }

private def aopOp (op : Operand) : Gen AsmOp := do
  if op.genericPointer != 0 then throw "operand: generic pointer"
  if op.aggregate != 0 then throw "operand: aggregate"
  if op.size > 8 then throw "operand: size > 8"
  match op.kind with
  | "register" =>
    unless op.regs.all (fun s => regNames.contains s) do throw "operand: non-byte register"
    return { kind := "register", size := op.regs.size, regs := op.regs }
  | "direct" =>
    -- Only ordinary compiler symbols, not SFR/address aliases.
    unless op.storage.startsWith "_" do throw "operand: direct alias"
    return { kind := "direct", size := op.size, name := op.storage, volatileStorage := op.volatileStorage != 0 }
  | "literal" =>
    if op.bytes.size < op.size || op.bytes.any (· > 255) then throw "operand: literal bytes"
    return { kind := "literal", size := op.size, bytes := op.bytes }
  | _ => throw s!"operand: {op.kind}"

private def aopGet (a : AsmOp) (i : Nat) (direct : Bool := false) : String :=
  if i >= a.size && a.kind != "literal" then imm 0 else
  match a.kind with
  | "register" => if direct then dname a.regs[i]! else a.regs[i]!
  | "direct" => if i == 0 then a.name else s!"({a.name} + {i})"
  | "literal" => imm (a.bytes[i]?.getD 0)
  | _ => ""

private def aopPut (a : AsmOp) (s : String) (i : Nat) : Gen Unit := do
  if i >= a.size then throw "operand: assignment size"
  match a.kind with
  | "direct" =>
    let dst := aopGet a i
    if dst != s || a.volatileStorage then emit "mov" (dst ++ "," ++ s)
  | "register" =>
    let r := a.regs[i]!
    unless r == s || dname r == s do
      emit "mov" ((if rn.contains s then dname r else r) ++ "," ++ s)
  | _ => throw s!"destination: {a.kind}"

private def cheapMove (dst src : AsmOp) (i : Nat) : Gen Unit := do
  let toReg := dst.regs[i]?.getD ""
  let fromReg := src.regs[i]?.getD ""
  if toReg != "" && toReg == fromReg then return ()
  if toReg == "a" && src.kind == "literal" && src.bytes[i]?.getD 0 == 0 then
    emit "clr" "a"
  else if toReg == "a" && rn.contains fromReg then
    emit "mov" ("a, " ++ fromReg)
  else if toReg == "a" && (src.kind == "direct" || fromReg != "") then
    emit "mov" ("a, " ++ aopGet src i true)
  else if fromReg == "a" && regNames.contains toReg then
    emit "mov" (toReg ++ ", a")
  else if rn.contains toReg && regNames.contains fromReg then
    emit "mov" (toReg ++ ", " ++ dname fromReg)
  else if toReg == "a" then
    let s := aopGet src i
    unless s == "a" do emit "mov" ("a, " ++ s)
  else if (dst.kind == "direct" || toReg != "") && rn.contains fromReg then
    emit "mov" (aopGet dst i true ++ ", " ++ fromReg)
  else if fromReg == "a" then
    aopPut dst "a" i
  else if rn.contains toReg then
    emit "mov" (toReg ++ ", " ++ aopGet src i true)
  else if #["b", "dpl", "dph"].contains toReg then
    emit "mov" (dname toReg ++ ", " ++ aopGet src i true)
  else if dst.kind == "direct" && (src.kind == "direct" || fromReg != "") then
    aopPut dst (aopGet src i true) i
  else throw "move: operand combination"

private def genCopy (dst src : AsmOp) : Gen Unit := do
  let n := min dst.size src.size
  let mut pending := (List.range n).filter (fun i => dst.regs[i]! != src.regs[i]!)
  -- genCopy tries two-register exchanges before scanning for unblocked bytes.
  for i in [:dst.size] do
    for j in [:dst.size] do
      if pending.contains i && pending.contains j && src.regs[i]! == dst.regs[j]! && src.regs[j]! == dst.regs[i]! then
        let x := src.regs[i]!
        let y := src.regs[j]!
        if (rn.contains x || x == "a") && (rn.contains y || y == "a") then
          if x == "a" then emit "xch" ("a, " ++ y)
          else if y == "a" then emit "xch" ("a, " ++ x)
          else
            emit "xch" ("a, " ++ x)
            emit "xch" ("a, " ++ y)
            emit "xch" ("a, " ++ x)
          pending := pending.filter (fun k => k != i && k != j)
  for _ in [:pending.length] do
    let some i := pending.find? (fun i => !(pending.any (fun j => i != j && dst.regs[i]! == src.regs[j]!)))
      | throw "move: register permutation"
    cheapMove dst src i
    pending := pending.filter (· != i)

private def genMove (dst src : AsmOp) : Gen Unit := do
  if dst.kind == "register" && src.kind == "register" then
    genCopy dst src
  else
    for i in [:dst.size] do cheapMove dst src i

private def operandsEqu (a b : Operand) : Bool :=
  if a.identity < 0 || b.identity < 0 then false
  else if a.temporary != 0 && b.temporary != 0 && a.spilled != b.spilled then false
  else if a.identity == b.identity then true
  else if a.name != "" && a.name == b.name && !(b.parameter != 0 && a.temporary != 0) then true
  else if a.temporary != 0 && b.temporary == 0 && a.spilled != 0 && a.storageKey == b.identity then true
  else b.temporary != 0 && a.temporary == 0 && b.spilled != 0 && a.localSymbol != 0 && b.storageKey == a.identity

private def genAssign (dst src : Operand) : Gen Unit := do
  let nonvolatile := dst.volatileAccess == 0 && src.volatileAccess == 0
  if nonvolatile && operandsEqu dst src then return ()
  let rhs ← aopOp src
  let lhs ← aopOp dst
  if lhs.kind == "register" && rhs.kind == "register" && lhs.regs == rhs.regs && nonvolatile then return ()
  if lhs.size > 1 && lhs.kind != "register" && rhs.kind == "literal" then
    throw "ASSIGN: multi-byte literal to memory"
  else if lhs.size == 2 && lhs.kind == "register" && rhs.kind == "register" &&
      rhs.size == 2 && lhs.regs[0]! == rhs.regs[1]! && lhs.regs[1]! == rhs.regs[0]! then
    unless lhs.regs.all (fun r => rn.contains r) do throw "ASSIGN: register swap"
    emit "xch" ("a, " ++ lhs.regs[0]!)
    emit "xch" ("a, " ++ lhs.regs[1]!)
    emit "xch" ("a, " ++ lhs.regs[0]!)
  else
    for i in [:lhs.size] do
      if lhs.kind == "register" && rhs.kind == "register" && i < rhs.size &&
          (List.range i).any (fun j => lhs.regs[j]! == rhs.regs[i]!) then throw "ASSIGN: register overlap"
      aopPut lhs (aopGet rhs i) i

private def tlabel (key : Int) : String :=
  let s := toString (key + 100)
  String.ofList (List.replicate (5 - s.length) '0') ++ s ++ "$"

private def genFunction (f : Snapshot) : Gen Unit := do
  appendLine ";\t-----------------------------------------"
  appendLine s!";\t function {f.name}"
  appendLine ";\t-----------------------------------------"
  emitLabel (f.rname ++ ":")
  if f.bank != f.previousBank then
    for i in (List.range 8).reverse do
      appendLine s!"ar{i} = rbank{f.bank} + 0x0{i}" true

private def genRet (f : Snapshot) (ic : ICode) (next : Option ICode) : Gen Unit := do
  if let some op := ic.left then
    let src ← aopOp op
    unless f.returnSize > 0 && f.returnSize <= 8 && src.size > 0 do throw "RETURN: ABI size"
    genMove (abiRegOp f.returnSize) src
  unless next.any (fun n => n.op == "LABEL" && n.label == f.exitLabel) do
    emit "ljmp" (tlabel f.exitLabel)

private def genCall (ic : ICode) (send : Option Operand) : Gen Unit := do
  let some info := ic.call | throw "CALL: not a named function"
  if let some abi := info.abi[0]? then throw s!"CALL: {abi}"
  if !info.target.startsWith "_" || info.target.toList.contains '$' then throw "CALL: target"
  if let some op := send then
    -- aopArg uses the formal type. A fourth byte can depend on valinfo in cheapMove.
    unless info.argSize > 0 && info.argSize < 4 && op.size == info.argSize do throw "SEND: ABI size"
    let src ← aopOp op
    unless src.size == info.argSize do throw "SEND: allocation size"
    genMove (abiRegOp info.argSize) src
  else if info.argSize != 0 then throw "CALL: missing SEND"
  emit "lcall" info.target

private def generate (f : Snapshot) : Except String String := do
  let action : Gen Unit := do
    if let some abi := f.abi[0]? then throw s!"ABI: {abi}"
    -- Preflight instruction classes before generating any bytes.
    for ic in f.code do
      unless ic.skip != 0 || #["FUNCTION", "ENDFUNCTION", "RETURN", "LABEL", "GOTO", "ASSIGN", "RECEIVE", "SEND", "CALL"].contains ic.op do
        throw s!"iCode: {ic.op}"
    let mut pending : Option Operand := none
    for i in [:f.code.size] do
      let some ic := f.code[i]? | throw "iCode: missing instruction"
      if ic.skip != 0 then continue
      match ic.op with
      | "FUNCTION" => genFunction f
      | "ENDFUNCTION" => emit "ret" ""
      | "RETURN" => genRet f ic f.code[i + 1]?
      | "LABEL" => unless ic.label == f.entry do emitLabel (tlabel ic.label ++ ":")
      | "GOTO" => emit "ljmp" (tlabel ic.label)
      | "ASSIGN" =>
        if ic.pointerSet != 0 then throw "ASSIGN: pointer store"
        let some dst := ic.result | throw "ASSIGN: missing result"
        let some src := ic.right | throw "ASSIGN: missing right"
        genAssign dst src
      | "RECEIVE" =>
        let some result := ic.result | throw "RECEIVE: missing result"
        unless ic.arg == 1 && result.size > 0 && result.size < 4 do throw "RECEIVE: ABI or early receive"
        let dst ← aopOp result
        genMove dst (abiRegOp result.size)
      | "SEND" =>
        unless f.code[i + 1]?.any (fun n => n.op == "CALL" && n.skip == 0) do throw "SEND: expected adjacent CALL"
        unless ic.arg == 1 do throw "SEND: argument register"
        let some op := ic.left | throw "SEND: missing argument"
        pending := some op
      | "CALL" =>
        genCall ic pending
        pending := none
      | _ => throw s!"iCode: {ic.op}"
  let (_, st) ← action.run {}
  return st.text

private def check (line : String) : Except String (String × String × String) := do
  let json ← Json.parse line
  let f : Snapshot ← fromJson? json
  unless f.version == 2 do throw s!"unexpected snapshot version {f.version}"
  let expected : String ← json.getObjValAs? String "expect"
  match generate f with
  | .error reason => return ("UNSUPPORTED", f.name, reason)
  | .ok asm =>
    if asm == expected then return ("MATCH", f.name, "")
    else return ("MISMATCH", f.name, s!"expected {repr expected}; emitted {repr asm}")

def main (paths : List String) : IO UInt32 := do
  if paths.isEmpty then throw (IO.userError "usage: gen51 SNAPSHOT.jsonl ...")
  let mut failed := false
  for path in paths do
    let bad ← IO.FS.withFile ⟨path⟩ .read fun handle => do
      let mut bad := false
      let mut n := 0
      repeat
        let line ← handle.getLine
        if line.isEmpty then break
        n := n + 1
        match check line with
        | .error reason => throw (IO.userError s!"{path}:{n}: {reason}")
        | .ok (status, name, detail) =>
          IO.println s!"{status}\t{name}\t{detail}"
          if status == "MISMATCH" then bad := true
      return bad
    failed := failed || bad
  return if failed then 1 else 0
