/-
  bootstrap v0.1 — Bootstrap.NS
  Plan 9 9PX namespace hermeticity (T2): strict path canonicalization,
  capability-gated mount resolution (`ns_no_escape`), M_LOCKED_SYSTEM
  anti-shadowing (`ns_locked_no_shadow`), and zero existence oracle.
-/
import Bootstrap.Prelude
import Bootstrap.Cap

namespace Bootstrap.NS

open Bootstrap.Prelude Bootstrap.Cap

def NS_F_LOCKED_SYSTEM : UInt8 := (1 : UInt8) <<< 0
def NS_F_HAS_PROOF_REF : UInt8 := (1 : UInt8) <<< 1

/-- Exact 56-byte namespace mount record mirroring `bsv_ns_ent_t`. -/
structure NsEntry where
  capId   : UInt64
  dom     : UInt16
  prio    : UInt16
  mode    : UInt8     -- 0=MREPL, 1=MBEFORE, 2=MAFTER, 3=MCREATE
  flags   : UInt8     -- b0=M_LOCKED_SYSTEM, b1=HAS_PROOF_REF
  pathLen : UInt8     -- 1..32
  rsv0    : UInt8 := 0
  path    : ByteArray -- exact 32 bytes (zero-padded after pathLen)
  proofLo : UInt64

instance : Inhabited NsEntry where
  default := { capId := 0, dom := 0, prio := 0, mode := 0, flags := 0
               pathLen := 0, rsv0 := 0, path := zeroHash32, proofLo := 0 }

/-- Validate canonical printable ASCII namespace path starting with `/`,
    rejecting NUL, backslash, `//`, `.`, `..`, and non-zero tail bytes. -/
def validPathBytes (path : ByteArray) (pathLen : Nat) : Bool :=
  Id.run do
    if path.size != 32 then return false
    if pathLen == 0 || pathLen > 32 then return false
    if path[0]! != 0x2F then return false
    -- Tail bytes past pathLen must be zero.
    for i in [pathLen:32] do
      if path[i]! != 0 then return false
    if pathLen == 1 then return true
    -- Validate segments separated by '/'.
    let mut segStart := 1
    for i in [1:pathLen + 1] do
      let atEnd := i == pathLen
      let b := if atEnd then (0x2F : UInt8) else path[i]!
      if !atEnd then
        if b < 0x20 || b > 0x7E || b == 0x5C then return false
      if b == 0x2F then
        let segLen := i - segStart
        if segLen == 0 then return false
        if segLen == 1 && path[segStart]! == 0x2E then return false
        if segLen == 2 && path[segStart]! == 0x2E && path[segStart + 1]! == 0x2E then return false
        segStart := i + 1
    return true

/-- Compare two 32-byte padded path arrays lexicographically (-1, 0, 1). -/
def cmpPath32 (a b : ByteArray) : Int :=
  Id.run do
    for i in [0:32] do
      let x := readU8 a i
      let y := readU8 b i
      if x < y then return -1
      if x > y then return 1
    return 0

/-- Canonical ordering key `(dom, path, prio)`: -1 if a < b, 0 if eq, 1 if a > b. -/
def cmpNsKey (a b : NsEntry) : Int :=
  if a.dom < b.dom then -1
  else if a.dom > b.dom then 1
  else
    let cp := cmpPath32 a.path b.path
    if cp != 0 then cp
    else if a.prio < b.prio then -1
    else if a.prio > b.prio then 1
    else 0

/-- Verify a namespace entry holds a live `R_NS_WALK` capability owned by `e.dom`. -/
def capAllowsNs (caps : Array CapEntry) (e : NsEntry) : Bool :=
  match findCapById caps e.capId with
  | none => false
  | some c =>
      (c.ownerDom == e.dom)
        && ((c.rights &&& R_NS_WALK) == R_NS_WALK)
        && ((c.flags &&& CAP_F_REVOKED) == 0)

/-- Single-entry resolution result under `ns_no_escape`. -/
def resolveNsEntry (caps : Array CapEntry) (hasCaps : Bool) (e : NsEntry) : Option UInt64 :=
  if validPathBytes e.path e.pathLen.toNat && e.mode <= 3 then
    if !hasCaps || capAllowsNs caps e then some e.capId else none
  else
    none

/-- T2a: Namespace resolution never yields a capability outside the domain's live `R_NS_WALK` caps. -/
theorem ns_no_escape (caps : Array CapEntry) (e : NsEntry) (cid : UInt64)
    (h : resolveNsEntry caps true e = some cid) :
    cid = e.capId ∧
    validPathBytes e.path e.pathLen.toNat = true ∧
    ∃ c : CapEntry, findCapById caps e.capId = some c ∧
      c.ownerDom = e.dom ∧
      (c.rights &&& R_NS_WALK) = R_NS_WALK ∧
      (c.flags &&& CAP_F_REVOKED) = 0 := by
  unfold resolveNsEntry at h
  split at h
  · rename_i hvp
    simp only [Bool.and_eq_true, Bool.not_true, Bool.false_or] at h hvp
    split at h
    · rename_i hcap
      simp only [Option.some.injEq] at h
      unfold capAllowsNs at hcap
      cases hf : findCapById caps e.capId with
      | none => simp [hf] at hcap
      | some c =>
          simp only [hf, Bool.and_eq_true, beq_iff_eq] at hcap
          refine ⟨h.symm, hvp.1, c, rfl, hcap.1.1, hcap.1.2, hcap.2⟩
    · simp at h
  · simp at h

/-- Check whether `cur` attempts to shadow a prior `M_LOCKED_SYSTEM` mount. -/
def shadowsLocked (prev cur : NsEntry) : Bool :=
  ((prev.flags &&& NS_F_LOCKED_SYSTEM) != 0)
    && (prev.dom == cur.dom)
    && (cmpPath32 prev.path cur.path == 0)

/-- T2b: Accepting a transition with `shadowsLocked prev cur = false` guarantees locked system mounts cannot be shadowed. -/
theorem ns_locked_no_shadow (prev cur : NsEntry)
    (hnot : shadowsLocked prev cur = false)
    (hlock : (prev.flags &&& NS_F_LOCKED_SYSTEM) != 0)
    (hdom : prev.dom == cur.dom) :
    cmpPath32 prev.path cur.path ≠ 0 := by
  unfold shadowsLocked at hnot
  intro hcmp
  simp [hlock, hdom, hcmp] at hnot

/-- Uniform stat error preventing unauthorized path-existence probing. -/
def statErr (allowed : Bool) (_exists : Bool) : UInt16 :=
  if allowed then 0 else 0x30

/-- T2c: Zero path-existence oracle when caller lacks walk/stat right. -/
theorem ns_no_existence_oracle (exists1 exists2 : Bool) :
    statErr false exists1 = statErr false exists2 := rfl

def parseNsEntry (bs : ByteArray) (off : Nat) : NsEntry :=
  { capId   := readU64LE bs off
    dom     := readU16LE bs (off + 8)
    prio    := readU16LE bs (off + 10)
    mode    := readU8 bs (off + 12)
    flags   := readU8 bs (off + 13)
    pathLen := readU8 bs (off + 14)
    rsv0    := readU8 bs (off + 15)
    path    := sliceBytes bs (off + 16) 32
    proofLo := readU64LE bs (off + 48) }

def encodeNsEntry (e : NsEntry) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU64LE b e.capId
  let b := pushU16LE b e.dom
  let b := pushU16LE b e.prio
  let b := pushU8 b e.mode
  let b := pushU8 b e.flags
  let b := pushU8 b e.pathLen
  let b := pushU8 b e.rsv0
  let p := if e.path.size == 32 then e.path else pushZeros (e.path.extract 0 (min e.path.size 32)) (32 - min e.path.size 32)
  let b := b ++ p
  pushU64LE b e.proofLo

end Bootstrap.NS
