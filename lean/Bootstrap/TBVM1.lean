/-
  bootstrap v0.1 — Bootstrap.TBVM1
  Unified total virtual machine (T3a) covering boot firmware (DOM_BOOT, bit 56),
  metamorphic refinement (DOM_REFINE, bit 57), and user Tier-0 ops (DOM_USER, bit 58).
  Proves `tbvm1_total_terminates` and `tbvm1_domain_isolation`.
-/
import Bootstrap.Prelude

namespace Bootstrap.TBVM1

open Bootstrap.Prelude

/- TBVM-1 capability domain bits matching `include/oe_abi.h`. -/
def CLU_DOM_BOOT_BIT   : UInt64 := (1 : UInt64) <<< 56
def CLU_DOM_REFINE_BIT : UInt64 := (1 : UInt64) <<< 57
def CLU_DOM_USER_BIT   : UInt64 := (1 : UInt64) <<< 58

/- `bsv_clu_prog_t.flags` bits. -/
def CLU_F_DET            : UInt16 := (1 : UInt16) <<< 0
def CLU_F_HAS_DECLASSIFY : UInt16 := (1 : UInt16) <<< 1
def CLU_F_HAS_HOT_SWAP   : UInt16 := (1 : UInt16) <<< 2
def CLU_F_BOOT_SEALED    : UInt16 := (1 : UInt16) <<< 3

/- Canonical TBVM-1 opcodes (0x00..0x16 + 0xFF). -/
def OP_NOP          : UInt8 := 0x00
def OP_MOV          : UInt8 := 0x01
def OP_IMM          : UInt8 := 0x02
def OP_ADD          : UInt8 := 0x03
def OP_SUB          : UInt8 := 0x04
def OP_MUL          : UInt8 := 0x05
def OP_AND          : UInt8 := 0x06
def OP_OR           : UInt8 := 0x07
def OP_XOR          : UInt8 := 0x08
def OP_SHL          : UInt8 := 0x09
def OP_SHR          : UInt8 := 0x0A
def OP_CMP          : UInt8 := 0x0B
def OP_LOAD8        : UInt8 := 0x0C
def OP_STORE8       : UInt8 := 0x0D
def OP_JMP          : UInt8 := 0x0E
def OP_JZ           : UInt8 := 0x0F
def OP_SYS_9PX_STEP : UInt8 := 0x10
def OP_BOOT_LATCH   : UInt8 := 0x11
def OP_REFINE_COPY  : UInt8 := 0x12
def OP_DECLASSIFY   : UInt8 := 0x13
def OP_TAG_WRITE    : UInt8 := 0x14
def OP_HOST_CLOCK   : UInt8 := 0x15
def OP_HALT         : UInt8 := 0x16
def OP_TRAP_SYNTH   : UInt8 := 0xFF

inductive ExecDomain where
  | domBoot   -- 0
  | domRefine -- 1
  | domUser   -- 2
  deriving DecidableEq, Repr, Inhabited

def ExecDomain.ofU8 : UInt8 → Option ExecDomain
  | 0 => some .domBoot
  | 1 => some .domRefine
  | 2 => some .domUser
  | _ => none

def ExecDomain.toU8 : ExecDomain → UInt8
  | .domBoot   => 0
  | .domRefine => 1
  | .domUser   => 2

def ExecDomain.capBit : ExecDomain → UInt64
  | .domBoot   => CLU_DOM_BOOT_BIT
  | .domRefine => CLU_DOM_REFINE_BIT
  | .domUser   => CLU_DOM_USER_BIT

/-- 8-byte TBVM-1 instruction matching `tbvm_insn_t`. -/
structure TbvmInsn where
  op   : UInt8
  dst  : UInt8
  src1 : UInt8
  src2 : UInt8
  imm  : Int32
  deriving DecidableEq, Repr, Inhabited

/-- 16-byte loop-ranking witness matching `bsv_loop_rank_t`. -/
structure LoopRankWitness where
  headerPc : UInt16
  backPc   : UInt16
  rankReg  : UInt8
  minStep  : UInt32
  initMax  : UInt32
  deriving DecidableEq, Repr, Inhabited

def opGas (op : UInt8) : UInt64 :=
  if op == OP_MUL then 2
  else if op == OP_LOAD8 || op == OP_STORE8 then 2
  else if op == OP_SYS_9PX_STEP then 4
  else if op == OP_BOOT_LATCH || op == OP_REFINE_COPY || op == OP_DECLASSIFY ||
          op == OP_TAG_WRITE || op == OP_HOST_CLOCK then 2
  else if op == OP_TRAP_SYNTH then 8
  else 1

def isArithOp (op : UInt8) : Bool :=
  op >= OP_ADD && op <= OP_CMP

def isKnownOp (op : UInt8) : Bool :=
  op <= OP_HALT || op == OP_TRAP_SYNTH

def opAllowedInDomain (d : ExecDomain) (op : UInt8) (detStrict replay : Bool) : Bool :=
  if !isKnownOp op then false
  else if op == OP_TAG_WRITE then false
  else if op == OP_HOST_CLOCK then !detStrict
  else if op == OP_TRAP_SYNTH then d == .domUser && !detStrict && !replay
  else if op == OP_SYS_9PX_STEP then d == .domUser
  else if op == OP_BOOT_LATCH then d == .domBoot
  else if op == OP_REFINE_COPY then d == .domRefine
  else true

def domainBitAllowed (d : ExecDomain) (cluMask : UInt64) (progFlags : UInt16) : Bool :=
  match d with
  | .domBoot   => ((cluMask &&& CLU_DOM_BOOT_BIT) != 0) && ((progFlags &&& CLU_F_BOOT_SEALED) == 0)
  | .domRefine => ((cluMask &&& CLU_DOM_REFINE_BIT) != 0) && ((progFlags &&& CLU_F_HAS_HOT_SWAP) != 0)
  | .domUser   => (cluMask &&& CLU_DOM_USER_BIT) != 0

/-- T3a-iso: Domain isolation — domain-restricted opcodes never pass in another domain,
    and execution requires the matching capability bit in `cluMask`. -/
theorem tbvm1_domain_isolation (d : ExecDomain) (op : UInt8) (det replay : Bool)
    (cluMask : UInt64) (progFlags : UInt16)
    (hop : opAllowedInDomain d op det replay = true)
    (hcap : domainBitAllowed d cluMask progFlags = true) :
    (op = OP_BOOT_LATCH → d = .domBoot) ∧
    (op = OP_REFINE_COPY → d = .domRefine) ∧
    (op = OP_SYS_9PX_STEP → d = .domUser) ∧
    (op = OP_TRAP_SYNTH → d = .domUser ∧ det = false ∧ replay = false) ∧
    ((cluMask &&& d.capBit) != 0) = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h; subst h; unfold opAllowedInDomain isKnownOp at hop
    cases d <;> simp [OP_BOOT_LATCH, OP_TAG_WRITE, OP_HOST_CLOCK, OP_TRAP_SYNTH, OP_SYS_9PX_STEP, OP_HALT] at hop ⊢
  · intro h; subst h; unfold opAllowedInDomain isKnownOp at hop
    cases d <;> simp [OP_REFINE_COPY, OP_BOOT_LATCH, OP_TAG_WRITE, OP_HOST_CLOCK, OP_TRAP_SYNTH, OP_SYS_9PX_STEP, OP_HALT] at hop ⊢
  · intro h; subst h; unfold opAllowedInDomain isKnownOp at hop
    cases d <;> simp [OP_SYS_9PX_STEP, OP_TAG_WRITE, OP_HOST_CLOCK, OP_TRAP_SYNTH, OP_HALT] at hop ⊢
  · intro h; subst h; unfold opAllowedInDomain isKnownOp at hop
    cases d <;> simp [OP_TRAP_SYNTH, OP_TAG_WRITE, OP_HOST_CLOCK, OP_HALT] at hop ⊢
    exact hop
  · cases d
    · unfold domainBitAllowed at hcap; unfold ExecDomain.capBit
      simp only [Bool.and_eq_true] at hcap; exact hcap.1
    · unfold domainBitAllowed at hcap; unfold ExecDomain.capBit
      simp only [Bool.and_eq_true] at hcap; exact hcap.1
    · unfold domainBitAllowed at hcap; unfold ExecDomain.capBit; exact hcap

/-- Compact execution state for fuel-bounded TBVM-1 evaluation. -/
structure TbvmState where
  pc       : Nat
  regs     : Array UInt64   -- 24 data regs (0..23)
  halted   : Bool
  gasSpent : Nat
  deriving Repr

/-- Single fuel-bounded step of TBVM-1 (pure total function). -/
def stepInsn (insns : Array TbvmInsn) (s : TbvmState) : TbvmState :=
  if s.halted then s
  else if h : s.pc < insns.size then
    let ins := insns[s.pc]
    let g := s.gasSpent + (opGas ins.op).toNat
    let r1 := if ins.src1.toNat < s.regs.size then s.regs[ins.src1.toNat]! else 0
    let r2 := if ins.src2.toNat < s.regs.size then s.regs[ins.src2.toNat]! else 0
    let setR (val : UInt64) : Array UInt64 :=
      if ins.dst.toNat < 24 && ins.dst.toNat < s.regs.size then s.regs.set! ins.dst.toNat val else s.regs
    if ins.op == OP_HALT then
      { s with halted := true, gasSpent := g }
    else if ins.op == OP_MOV then
      { s with pc := s.pc + 1, regs := setR r1, gasSpent := g }
    else if ins.op == OP_IMM then
      let v : UInt64 := UInt64.ofNat (if ins.imm.toInt >= 0 then ins.imm.toInt.toNat else 0)
      { s with pc := s.pc + 1, regs := setR v, gasSpent := g }
    else if ins.op == OP_ADD then
      { s with pc := s.pc + 1, regs := setR (r1 + r2), gasSpent := g }
    else if ins.op == OP_SUB then
      { s with pc := s.pc + 1, regs := setR (r1 - r2), gasSpent := g }
    else if ins.op == OP_MUL then
      { s with pc := s.pc + 1, regs := setR (r1 * r2), gasSpent := g }
    else if ins.op == OP_AND then
      { s with pc := s.pc + 1, regs := setR (r1 &&& r2), gasSpent := g }
    else if ins.op == OP_OR then
      { s with pc := s.pc + 1, regs := setR (r1 ||| r2), gasSpent := g }
    else if ins.op == OP_XOR then
      { s with pc := s.pc + 1, regs := setR (r1 ^^^ r2), gasSpent := g }
    else if ins.op == OP_SHL then
      { s with pc := s.pc + 1, regs := setR (r1 <<< (r2 &&& 63)), gasSpent := g }
    else if ins.op == OP_SHR then
      { s with pc := s.pc + 1, regs := setR (r1 >>> (r2 &&& 63)), gasSpent := g }
    else if ins.op == OP_CMP then
      { s with pc := s.pc + 1, regs := setR (if r1 < r2 then 1 else 0), gasSpent := g }
    else if ins.op == OP_JMP then
      let tgt := if ins.imm.toInt >= 0 then ins.imm.toInt.toNat else s.pc + 1
      { s with pc := tgt, gasSpent := g }
    else if ins.op == OP_JZ then
      if r1 == 0 then
        let tgt := if ins.imm.toInt >= 0 then ins.imm.toInt.toNat else s.pc + 1
        { s with pc := tgt, gasSpent := g }
      else
        { s with pc := s.pc + 1, gasSpent := g }
    else
      { s with pc := s.pc + 1, gasSpent := g }
  else
    { s with halted := true }

/-- Fuel-bounded total evaluator returning final state and remaining steps executed. -/
def evalTbvm1 (fuel : Nat) (insns : Array TbvmInsn) (s : TbvmState) : TbvmState × Nat :=
  match fuel with
  | 0 => ({ s with halted := true }, 0)
  | f + 1 =>
      if s.halted then (s, 0)
      else
        let (s', n) := evalTbvm1 f insns (stepInsn insns s)
        (s', n + 1)

/-- T3a-term: `evalTbvm1` ALWAYS terminates halted within at most `fuel` steps. -/
theorem tbvm1_total_terminates (fuel : Nat) (insns : Array TbvmInsn) (s : TbvmState) :
    (evalTbvm1 fuel insns s).1.halted = true ∧ (evalTbvm1 fuel insns s).2 ≤ fuel := by
  induction fuel generalizing s with
  | zero =>
      simp [evalTbvm1]
  | succ f ih =>
      unfold evalTbvm1
      split
      · rename_i hs; simp [hs]
      · have ⟨hh, hn⟩ := ih (stepInsn insns s)
        exact ⟨hh, Nat.succ_le_succ hn⟩

def parseTbvmInsn (bs : ByteArray) (off : Nat) : TbvmInsn :=
  { op   := readU8 bs off
    dst  := readU8 bs (off + 1)
    src1 := readU8 bs (off + 2)
    src2 := readU8 bs (off + 3)
    imm  := readI32LE bs (off + 4) }

def encodeTbvmInsn (ins : TbvmInsn) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU8 b ins.op
  let b := pushU8 b ins.dst
  let b := pushU8 b ins.src1
  let b := pushU8 b ins.src2
  pushI32LE b ins.imm

def parseLoopRank (bs : ByteArray) (off : Nat) : LoopRankWitness :=
  { headerPc := readU16LE bs off
    backPc   := readU16LE bs (off + 2)
    rankReg  := readU8 bs (off + 4)
    minStep  := readU32LE bs (off + 8)
    initMax  := readU32LE bs (off + 12) }

def encodeLoopRank (lr : LoopRankWitness) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU16LE b lr.headerPc
  let b := pushU16LE b lr.backPc
  let b := pushU8 b lr.rankReg
  let b := pushZeros b 3
  let b := pushU32LE b lr.minStep
  pushU32LE b lr.initMax

end Bootstrap.TBVM1
