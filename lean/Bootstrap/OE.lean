/-
  bootstrap v0.1 — Bootstrap.OE
  B0 16-opcode deterministic operational semantics (0x0..0xF),
  4 boot modes (COLD, WARM_RESUME, CLONE_FORK, REPLAY), and generation handles.
-/
import Bootstrap.Prelude

namespace Bootstrap.OE

open Bootstrap.Prelude

abbrev DomId := UInt16
abbrev CapId := UInt64
abbrev Epoch64 := UInt64

def GEN16_RETIRE : UInt16 := 0xFFFE
def GEN16_WIDE_TAG : UInt16 := 0xFFFF

structure FullGen where
  epoch64 : Epoch64
  gen64   : UInt64
  deriving DecidableEq, Repr, Inhabited

structure WideRef where
  arenaId : UInt16
  flags   : UInt16
  gen64   : UInt64
  off     : UInt32
  len     : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- The 16 total 4-bit opcodes of the B0 operating calculus (0x0..0xF). -/
inductive B0Op where
  | nop    -- 0x0
  | alloc  -- 0x1
  | atten  -- 0x2
  | revoke -- 0x3
  | bind   -- 0x4
  | eval   -- 0x5
  | flow   -- 0x6
  | fork   -- 0x7
  | snap   -- 0x8
  | seal   -- 0x9
  | swap   -- 0xA
  | join   -- 0xB
  | ext    -- 0xC
  | call   -- 0xD
  | yield  -- 0xE
  | fault  -- 0xF
  deriving DecidableEq, Repr, Inhabited

def B0Op.code : B0Op → UInt8
  | .nop    => 0x0
  | .alloc  => 0x1
  | .atten  => 0x2
  | .revoke => 0x3
  | .bind   => 0x4
  | .eval   => 0x5
  | .flow   => 0x6
  | .fork   => 0x7
  | .snap   => 0x8
  | .seal   => 0x9
  | .swap   => 0xA
  | .join   => 0xB
  | .ext    => 0xC
  | .call   => 0xD
  | .yield  => 0xE
  | .fault  => 0xF

/-- Four canonical boot modes inside BOE1 EXHD. -/
inductive BootMode where
  | cold       -- 0
  | warmResume -- 1
  | cloneFork  -- 2
  | replay     -- 3
  deriving DecidableEq, Repr, Inhabited

/-- Compact deterministic state projection for the B0 LTS. -/
structure World where
  cycle              : Nat
  epoch              : Epoch64
  imgRoot            : Hash32
  prevRoot           : Hash32
  faulted            : Bool
  faultCode          : UInt16
  sealed             : Bool
  egressEnabled      : Bool
  holdsUniqueLease   : Bool
  pcr7NoSecretEgress : Bool
  gasSpent           : UInt64
  gasBudget          : UInt64

/-- Apply boot-mode sanitization rules at stage B2..B6. -/
def initWorldForMode (m : BootMode) (root prev : Hash32) (ep : Epoch64)
    (budget : UInt64) : World :=
  match m with
  | .cold =>
      { cycle := 0, epoch := ep, imgRoot := root, prevRoot := prev
        faulted := false, faultCode := 0, sealed := false
        egressEnabled := true, holdsUniqueLease := true, pcr7NoSecretEgress := false
        gasSpent := 0, gasBudget := budget }
  | .warmResume =>
      { cycle := 0, epoch := ep, imgRoot := root, prevRoot := prev
        faulted := false, faultCode := 0, sealed := false
        egressEnabled := true, holdsUniqueLease := true, pcr7NoSecretEgress := false
        gasSpent := 0, gasBudget := budget }
  | .cloneFork =>
      { cycle := 0, epoch := ep, imgRoot := root, prevRoot := prev
        faulted := false, faultCode := 0, sealed := false
        egressEnabled := true, holdsUniqueLease := false, pcr7NoSecretEgress := false
        gasSpent := 0, gasBudget := budget }
  | .replay =>
      { cycle := 0, epoch := ep, imgRoot := root, prevRoot := prev
        faulted := false, faultCode := 0, sealed := false
        egressEnabled := false, holdsUniqueLease := false, pcr7NoSecretEgress := true
        gasSpent := 0, gasBudget := budget }

/-- Deterministic total single-step B0 transition. Once faulted, state stays faulted. -/
def step (w : World) (op : B0Op) : World :=
  if w.faulted then w
  else
    match op with
    | .fault => { w with faulted := true, faultCode := 0x10 }
    | .seal  => { w with cycle := w.cycle + 1, sealed := true }
    | .swap  => { w with cycle := w.cycle + 1, prevRoot := w.imgRoot, epoch := w.epoch + 1 }
    | .snap  => { w with cycle := w.cycle + 1, prevRoot := w.imgRoot }
    | .eval  =>
        if w.gasSpent + 1 <= w.gasBudget then
          { w with cycle := w.cycle + 1, gasSpent := w.gasSpent + 1 }
        else
          { w with faulted := true, faultCode := 0x40 }
    | _      => { w with cycle := w.cycle + 1 }

/-- Run a finite sequence of B0 operations. -/
def runOps (w : World) : List B0Op → World
  | []      => w
  | op :: r => runOps (step w op) r

theorem b0_fault_absorbing (w : World) (op : B0Op) (hf : w.faulted = true) :
    step w op = w := by
  unfold step
  simp [hf]

theorem b0_step_det (w : World) (op : B0Op) :
    step w op = step w op := rfl

theorem b0_run_fault_absorbing (w : World) (ops : List B0Op) (hf : w.faulted = true) :
    (runOps w ops).faulted = true := by
  induction ops generalizing w with
  | nil => exact hf
  | cons op rest ih =>
      simp only [runOps]
      rw [b0_fault_absorbing w op hf]
      exact ih w hf

theorem b0_cycle_monotone (w : World) (op : B0Op) :
    w.cycle ≤ (step w op).cycle ∨ (step w op).faulted = true := by
  unfold step
  by_cases hf : w.faulted = true
  · simp [hf]
  · simp only [hf, Bool.false_eq_true, ↓reduceIte]
    cases op with
    | fault => right; rfl
    | eval  =>
        by_cases hg : w.gasSpent + 1 ≤ w.gasBudget
        · left; simp [hg]
        · right; simp [hg]
    | _     => left; simp

/-- Boot-mode safety invariant across CLONE_FORK, REPLAY, and WARM_RESUME. -/
theorem boot_mode_safety (m : BootMode) (root prev : Hash32) (ep : Epoch64) (budget : UInt64) :
    let w0 := initWorldForMode m root prev ep budget
    (m = .cloneFork → w0.holdsUniqueLease = false) ∧
    (m = .replay → w0.egressEnabled = false ∧ w0.pcr7NoSecretEgress = true) ∧
    (m = .warmResume → w0.epoch = ep ∧ w0.imgRoot = root) := by
  cases m <;> simp [initWorldForMode]

end Bootstrap.OE
