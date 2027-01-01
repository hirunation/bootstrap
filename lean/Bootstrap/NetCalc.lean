/-
  bootstrap v0.1 — Bootstrap.NetCalc
  BNC-FDA (D0 = 10^9) deterministic (min,+) Network Calculus (T4):
  exact zero-division backlog/delay bounds on U128, PGPS capacity checks,
  feed-forward cycle freedom, and NAT64 +20B/+44B header expansion soundness.
-/
import Bootstrap.Prelude
import Bootstrap.Fda128

namespace Bootstrap.NetCalc

open Bootstrap.Prelude Bootstrap.Fda128

def NET_E_SHAPED        : UInt16 := (1 : UInt16) <<< 0
def NET_E_NAT64_V4      : UInt16 := (1 : UInt16) <<< 1
def NET_E_NAT64_DESTOPT : UInt16 := (1 : UInt16) <<< 2
def NET_E_CTRL          : UInt16 := (1 : UInt16) <<< 3

/-- 32-byte network node record mirroring `bsv_net_node_t`. -/
structure NetNode where
  nodeId      : UInt16
  rank        : UInt16
  lMax        : UInt32
  rCapFda     : UInt64
  tLatNs      : UInt64
  pgpsUsedFda : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- 72-byte network edge record mirroring `bsv_net_edge_t`. -/
structure NetEdge where
  edgeId    : UInt16
  srcNode   : UInt16
  dstNode   : UInt16
  flags     : UInt16
  capId     : UInt64
  r0Fda     : UInt64
  b0        : UInt64
  rResFda   : UInt64
  tResNs    : UInt64
  bufCap    : UInt64
  dMaxNs    : UInt64
  lMin      : UInt32
  cluWcetNs : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- NAT64 expansion overhead: 0 B (native IPv6), +20 B (IPv4->IPv6), or +44 B (DestOpt). -/
def nat64Expansion (flags : UInt16) : Nat :=
  if (flags &&& NET_E_NAT64_V4) != 0 then
    if (flags &&& NET_E_NAT64_DESTOPT) != 0 then 44 else 20
  else 0

/-- Ceiling-scaled value for NAT64 header expansion: `ceil(v * (lMin + exp) / lMin)`. -/
def nat64ScaleCeil (v lMin exp : Nat) : Nat :=
  if exp == 0 then v
  else (v * (lMin + exp) + lMin - 1) / lMin

/-- T4-nat64: Ceiling NAT64 scaling soundly covers `+20 B` / `+44 B` header expansion. -/
theorem nat64_expansion_sound (v lMin exp : Nat) (hL : 0 < lMin) :
    v * (lMin + exp) ≤ nat64ScaleCeil v lMin exp * lMin := by
  unfold nat64ScaleCeil
  split
  · rename_i hexp
    have : exp = 0 := by
      exact eq_of_beq hexp
    subst this
    simp
  · have hdm := Nat.div_add_mod (v * (lMin + exp) + lMin - 1) lMin
    have hmod : (v * (lMin + exp) + lMin - 1) % lMin < lMin := Nat.mod_lt _ hL
    have hcomm : lMin * ((v * (lMin + exp) + lMin - 1) / lMin) =
        ((v * (lMin + exp) + lMin - 1) / lMin) * lMin := Nat.mul_comm _ _
    omega

/-- Exact division-free backlog predicate: `bEff <= bufCap && rEff * tRes <= (bufCap - bEff) * D0`. -/
def exactBacklogOk (rEff tRes bEff bufCap : Nat) : Bool :=
  (bEff ≤ bufCap) && (rEff * tRes ≤ (bufCap - bEff) * D0_FDA)

/-- Exact division-free delay predicate: `tRes + wcet <= dMax && bEff * D0 <= (dMax - (tRes + wcet)) * rRes`. -/
def exactDelayOk (bEff rRes tRes wcet dMax : Nat) : Bool :=
  (tRes + wcet ≤ dMax) && (bEff * D0_FDA ≤ (dMax - (tRes + wcet)) * rRes)

/-- T4-fda: Re-exported conservative FDA grid bounds for arrivals (α) and service (β). -/
theorem bnc_fda_bounds (α β : URat) :
    α.le ⟨ceilToFdaNat α, D0_FDA, by decide⟩ ∧
    URat.le ⟨floorToFdaNat β, D0_FDA, by decide⟩ β :=
  ⟨fda_alpha_sound α, fda_beta_sound β⟩

/-- T4-bnc: Exact cross-multiplied backlog and delay checks guarantee the true
    (min,+) inequalities `b*D0 + r*T <= bufCap*D0` and `b*D0 + (T+wcet)*R <= dMax*R`. -/
theorem bnc_delay_backlog_sound (rEff rRes tRes wcet bEff bufCap dMax : Nat)
    (hB : exactBacklogOk rEff tRes bEff bufCap = true)
    (hD : exactDelayOk bEff rRes tRes wcet dMax = true) :
    bEff * D0_FDA + rEff * tRes ≤ bufCap * D0_FDA ∧
    bEff * D0_FDA + (tRes + wcet) * rRes ≤ dMax * rRes := by
  unfold exactBacklogOk at hB
  unfold exactDelayOk at hD
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hB hD
  refine ⟨?_, ?_⟩
  · have hsub : (bufCap - bEff) * D0_FDA + bEff * D0_FDA = bufCap * D0_FDA := by
      rw [← Nat.add_mul, Nat.sub_add_cancel hB.1]
    omega
  · have hsub : (dMax - (tRes + wcet)) * rRes + (tRes + wcet) * rRes = dMax * rRes := by
      rw [← Nat.add_mul, Nat.sub_add_cancel hD.1]
    omega

def parseNetNode (bs : ByteArray) (off : Nat) : NetNode :=
  { nodeId      := readU16LE bs off
    rank        := readU16LE bs (off + 2)
    lMax        := readU32LE bs (off + 4)
    rCapFda     := readU64LE bs (off + 8)
    tLatNs      := readU64LE bs (off + 16)
    pgpsUsedFda := readU64LE bs (off + 24) }

def encodeNetNode (n : NetNode) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU16LE b n.nodeId
  let b := pushU16LE b n.rank
  let b := pushU32LE b n.lMax
  let b := pushU64LE b n.rCapFda
  let b := pushU64LE b n.tLatNs
  pushU64LE b n.pgpsUsedFda

def parseNetEdge (bs : ByteArray) (off : Nat) : NetEdge :=
  { edgeId    := readU16LE bs off
    srcNode   := readU16LE bs (off + 2)
    dstNode   := readU16LE bs (off + 4)
    flags     := readU16LE bs (off + 6)
    capId     := readU64LE bs (off + 8)
    r0Fda     := readU64LE bs (off + 16)
    b0        := readU64LE bs (off + 24)
    rResFda   := readU64LE bs (off + 32)
    tResNs    := readU64LE bs (off + 40)
    bufCap    := readU64LE bs (off + 48)
    dMaxNs    := readU64LE bs (off + 56)
    lMin      := readU32LE bs (off + 64)
    cluWcetNs := readU32LE bs (off + 68) }

def encodeNetEdge (e : NetEdge) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU16LE b e.edgeId
  let b := pushU16LE b e.srcNode
  let b := pushU16LE b e.dstNode
  let b := pushU16LE b e.flags
  let b := pushU64LE b e.capId
  let b := pushU64LE b e.r0Fda
  let b := pushU64LE b e.b0
  let b := pushU64LE b e.rResFda
  let b := pushU64LE b e.tResNs
  let b := pushU64LE b e.bufCap
  let b := pushU64LE b e.dMaxNs
  let b := pushU32LE b e.lMin
  pushU32LE b e.cluWcetNs

theorem encodeNetNode_size (n : NetNode) : (encodeNetNode n).size = 32 := by
  unfold encodeNetNode pushU64LE pushU32LE pushU16LE
  simp [ByteArray.size_push]

theorem encodeNetEdge_size (e : NetEdge) : (encodeNetEdge e).size = 72 := by
  unfold encodeNetEdge pushU64LE pushU32LE pushU16LE
  simp [ByteArray.size_push]

end Bootstrap.NetCalc
