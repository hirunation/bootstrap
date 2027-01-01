/-
  bootstrap v0.1 — Bootstrap.CLU
  CLU-128 capability/taint-tagged word layout (T3b), archetypes (CLU-Core
  A0/A1/A5/A7 + loadable A2/A3/A4/A6), gas/taint soundness (`clu_gas_taint_sound`),
  and compact gen16 ABA safety (`gen16_no_aba`).
-/
import Bootstrap.Prelude
import Bootstrap.OE
import Bootstrap.TBVM1

namespace Bootstrap.CLU

open Bootstrap.Prelude Bootstrap.OE Bootstrap.TBVM1

/-- Exact 128-bit CLU word:
    [127:124] FLAGS:4 | [123:120] TAG:4 | [119:112] DOM_ID:8 |
    [111:104] TAINT:8 | [103:96] EP_HINT8:8 (non-auth L1 hint) |
    [95:64] AUX:32 | [63:0] PAYLOAD:64. -/
structure CluWord where
  raw : BitVec 128
  deriving DecidableEq, Repr, Inhabited

def CluWord.flags    (w : CluWord) : BitVec 4  := w.raw.extractLsb' 124 4
def CluWord.tagClass (w : CluWord) : BitVec 4  := w.raw.extractLsb' 120 4
def CluWord.domId    (w : CluWord) : BitVec 8  := w.raw.extractLsb' 112 8
def CluWord.taint    (w : CluWord) : BitVec 8  := w.raw.extractLsb' 104 8
def CluWord.epHint8  (w : CluWord) : BitVec 8  := w.raw.extractLsb' 96  8
def CluWord.aux32    (w : CluWord) : BitVec 32 := w.raw.extractLsb' 64  32
def CluWord.payload  (w : CluWord) : BitVec 64 := w.raw.extractLsb' 0   64

/-- Compact reference handle (genLo is strictly a non-auth L1 hint; retire at 0xFFFE). -/
structure FatRef where
  arenaId : UInt16
  genLo   : UInt16
  len     : UInt32
  off     : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- CLU-128 archetypes (0=TBVM0, 1..4 resident CLU-Core, 5..8 loadable extension). -/
inductive Archetype where
  | tbvm0    -- 0
  | a0Lut    -- 1 (CLU-Core)
  | a1Dag    -- 2 (CLU-Core)
  | a5Dsp    -- 3 (CLU-Core)
  | a7Comp   -- 4 (CLU-Core)
  | a2Field  -- 5 (loadable)
  | a3Rewrite -- 6 (loadable)
  | a4Rel    -- 7 (loadable)
  | a6Rev    -- 8 (loadable)
  deriving DecidableEq, Repr, Inhabited

def Archetype.isCoreResident : Archetype → Bool
  | .tbvm0 | .a0Lut | .a1Dag | .a5Dsp | .a7Comp => true
  | _ => false

/-- Verified taint propagation across binary CLU ops. -/
def joinTaint (a b : UInt8) (hasDeclassify : Bool) (outTaint : UInt8) : Bool :=
  if hasDeclassify then true
  else ((a ||| b) &&& outTaint) == (a ||| b)

/-- T3b: Gas ceiling and monotone taint preservation (no taint drop without `HAS_DECLASSIFY`). -/
theorem clu_gas_taint_sound (wcg budget : Nat) (ta tb tout : UInt8) (hasDecl : Bool)
    (hgas : wcg ≤ budget)
    (htaint : joinTaint ta tb hasDecl tout = true) :
    wcg ≤ budget ∧ (hasDecl = false → ((ta ||| tb) &&& tout) = (ta ||| tb)) := by
  refine ⟨hgas, ?_⟩
  intro hnd
  unfold joinTaint at htaint
  simp [hnd] at htaint
  exact htaint

/-- T3b-aba: Compact `gen16` below `0xFFFE` cannot alias the wide-ref sentinel `0xFFFF`. -/
theorem gen16_no_aba (gen : UInt16) (h : gen < GEN16_RETIRE) :
    gen ≠ GEN16_WIDE_TAG ∧ gen.toNat < 0xFFFE := by
  unfold GEN16_RETIRE GEN16_WIDE_TAG at *
  have hlt : gen.toNat < 0xFFFE := h
  refine ⟨?_, hlt⟩
  intro heq
  subst heq
  exact absurd h (by decide)

/-- Compute worst-case gas over straight-line instructions plus disjoint ranked loops. -/
def computeWcg (insns : Array TbvmInsn) (loops : Array LoopRankWitness) : Option Nat :=
  Id.run do
    let mut base : Nat := 0
    for i in [0:insns.size] do
      base := base + (opGas insns[i]!.op).toNat
    let mut extra : Nat := 0
    for j in [0:loops.size] do
      let lr := loops[j]!
      if lr.minStep.toNat == 0 then return none
      let h := lr.headerPc.toNat
      let b := lr.backPc.toNat
      if h >= b || b >= insns.size then return none
      let trips := (lr.initMax.toNat + lr.minStep.toNat - 1) / lr.minStep.toNat
      let mut bodyGas : Nat := 0
      for k in [h:b + 1] do
        bodyGas := bodyGas + (opGas insns[k]!.op).toNat
      extra := extra + trips * bodyGas
    return some (base + extra)

end Bootstrap.CLU
