/-
  bootstrap v0.1 — Bootstrap.Prelude
  Mathlib-free foundational types, portable U128/U256 arithmetic,
  little-endian binary codecs, CRC32C (Castagnoli), and BLAKE3-256.
-/
namespace Bootstrap.Prelude

/-- 256-bit digest (BLAKE3-256, alg_id = 2). -/
abbrev Hash32 := ByteArray

/-- Zero 32-byte digest. -/
def zeroHash32 : Hash32 :=
  ByteArray.mk (Array.replicate 32 0)

/-- Portable unsigned 128-bit integer mirroring C17 `oe_u128_t`. -/
structure U128 where
  lo : UInt64
  hi : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Portable unsigned 256-bit integer mirroring C17 `oe_u256_t` (w0 = LSB). -/
structure U256 where
  w0 : UInt64
  w1 : UInt64
  w2 : UInt64
  w3 : UInt64
  deriving DecidableEq, Repr, Inhabited

def TWO64 : Nat := 18446744073709551616
def TWO128 : Nat := TWO64 * TWO64
def TWO256 : Nat := TWO128 * TWO128

def U128.toNat (x : U128) : Nat :=
  x.lo.toNat + x.hi.toNat * TWO64

def U128.ofUInt64 (x : UInt64) : U128 := ⟨x, 0⟩

def U128.ofNat? (n : Nat) : Option U128 :=
  if n < TWO128 then
    some ⟨UInt64.ofNat (n % TWO64), UInt64.ofNat (n / TWO64)⟩
  else
    none

/-- Branch-free portable 64×64 -> 128 multiply mirroring `oe_mul64`. -/
def mul64 (a b : UInt64) : U128 :=
  let mask32 : UInt64 := 0xFFFFFFFF
  let a0 := a &&& mask32
  let a1 := a >>> 32
  let b0 := b &&& mask32
  let b1 := b >>> 32
  let p00 := a0 * b0
  let p01 := a0 * b1
  let p10 := a1 * b0
  let p11 := a1 * b1
  let mid := (p00 >>> 32) + (p01 &&& mask32) + (p10 &&& mask32)
  let lo := (mid <<< 32) ||| (p00 &&& mask32)
  let hi := p11 + (p01 >>> 32) + (p10 >>> 32) + (mid >>> 32)
  ⟨lo, hi⟩

def U128.le (a b : U128) : Bool :=
  (a.hi < b.hi) || (a.hi == b.hi && a.lo <= b.lo)

def U128.lt (a b : U128) : Bool :=
  (a.hi < b.hi) || (a.hi == b.hi && a.lo < b.lo)

def U256.toNat (x : U256) : Nat :=
  x.w0.toNat + x.w1.toNat * TWO64 + x.w2.toNat * TWO128 + x.w3.toNat * (TWO128 * TWO64)

def U256.ofUInt64 (x : UInt64) : U256 := ⟨x, 0, 0, 0⟩

def U256.ofNatOv (n : Nat) : U256 × Bool :=
  if n < TWO256 then
    let w0 := n % TWO64
    let r1 := n / TWO64
    let w1 := r1 % TWO64
    let r2 := r1 / TWO64
    let w2 := r2 % TWO64
    let w3 := r2 / TWO64
    (⟨UInt64.ofNat w0, UInt64.ofNat w1, UInt64.ofNat w2, UInt64.ofNat w3⟩, false)
  else
    (⟨0, 0, 0, 0⟩, true)

def U256.addOv (a b : U256) : U256 × Bool :=
  let s := a.toNat + b.toNat
  U256.ofNatOv s

def U256.mulOv (a b : U256) : U256 × Bool :=
  let p := a.toNat * b.toNat
  U256.ofNatOv p

/-- Compare two U256 values: -1 if a < b, 0 if equal, 1 if a > b. -/
def U256.cmp (a b : U256) : Int :=
  let x := a.toNat
  let y := b.toNat
  if x < y then -1 else if x == y then 0 else 1

private theorem ofNatOv_sound (n : Nat) (r : U256) (h : U256.ofNatOv n = (r, false)) :
    r.toNat = n ∧ n < TWO256 := by
  unfold U256.ofNatOv at h
  split at h
  · rename_i hlt
    have hr := congrArg Prod.fst h
    dsimp only at hr
    subst hr
    refine ⟨?_, hlt⟩
    unfold U256.toNat
    simp only [UInt64.toNat_ofNat']
    have hT : TWO64 = 2 ^ 64 := by decide
    have hT128 : TWO128 = 2 ^ 128 := by decide
    have hT256 : TWO256 = 2 ^ 256 := by decide
    simp only [hT, hT128, hT256] at hlt ⊢
    omega
  · simp at h

theorem U256_addOv_sound (a b : U256) (r : U256)
    (h : U256.addOv a b = (r, false)) :
    r.toNat = a.toNat + b.toNat ∧ a.toNat + b.toNat < TWO256 :=
  ofNatOv_sound (a.toNat + b.toNat) r h

theorem U256_mulOv_sound (a b : U256) (r : U256)
    (h : U256.mulOv a b = (r, false)) :
    r.toNat = a.toNat * b.toNat ∧ a.toNat * b.toNat < TWO256 :=
  ofNatOv_sound (a.toNat * b.toNat) r h

/- ── Little-Endian Binary Encoding & Decoding ────────────────────────────── -/

def readU8 (bs : ByteArray) (off : Nat) : UInt8 :=
  if h : off < bs.size then bs[off] else 0

def readU16LE (bs : ByteArray) (off : Nat) : UInt16 :=
  (readU8 bs off).toUInt16 ||| ((readU8 bs (off + 1)).toUInt16 <<< 8)

def readU32LE (bs : ByteArray) (off : Nat) : UInt32 :=
  (readU8 bs off).toUInt32
    ||| ((readU8 bs (off + 1)).toUInt32 <<< 8)
    ||| ((readU8 bs (off + 2)).toUInt32 <<< 16)
    ||| ((readU8 bs (off + 3)).toUInt32 <<< 24)

def readU64LE (bs : ByteArray) (off : Nat) : UInt64 :=
  (readU32LE bs off).toUInt64 ||| ((readU32LE bs (off + 4)).toUInt64 <<< 32)

def readI32LE (bs : ByteArray) (off : Nat) : Int32 :=
  Int32.ofInt (let u := (readU32LE bs off).toNat; if u < 2147483648 then Int.ofNat u else Int.ofNat u - 4294967296)

def sliceBytes (bs : ByteArray) (off len : Nat) : ByteArray :=
  bs.extract off (off + len)

def pushU8 (bs : ByteArray) (v : UInt8) : ByteArray := bs.push v

def pushU16LE (bs : ByteArray) (v : UInt16) : ByteArray :=
  (bs.push (v.toUInt8)).push ((v >>> 8).toUInt8)

def pushU32LE (bs : ByteArray) (v : UInt32) : ByteArray :=
  let b := bs.push v.toUInt8
  let b := b.push (v >>> 8).toUInt8
  let b := b.push (v >>> 16).toUInt8
  b.push (v >>> 24).toUInt8

def pushU64LE (bs : ByteArray) (v : UInt64) : ByteArray :=
  pushU32LE (pushU32LE bs v.toUInt32) ((v >>> 32).toUInt32)

def pushI32LE (bs : ByteArray) (v : Int32) : ByteArray :=
  let u : UInt32 := UInt32.ofNat (if v.toInt >= 0 then v.toInt.toNat else (v.toInt + 4294967296).toNat)
  pushU32LE bs u

def pushZeros (bs : ByteArray) (n : Nat) : ByteArray :=
  Id.run do
    let mut out := bs
    for _ in [0:n] do
      out := out.push 0
    return out

def byteArrayEq (a b : ByteArray) : Bool :=
  a.data == b.data

def isAllZero (bs : ByteArray) : Bool :=
  Id.run do
    for i in [0:bs.size] do
      if bs[i]! != 0 then return false
    return true

/- ── Castagnoli CRC32C (0x82F63B78) ──────────────────────────────────────── -/

def crc32c (bs : ByteArray) : UInt32 :=
  Id.run do
    let mut c : UInt32 := 0xFFFFFFFF
    for i in [0:bs.size] do
      c := c ^^^ bs[i]!.toUInt32
      for _ in [0:8] do
        let mask : UInt32 := if (c &&& 1) != 0 then 0x82F63B78 else 0
        c := (c >>> 1) ^^^ mask
    return c ^^^ 0xFFFFFFFF

/- ── Pure Lean 4 BLAKE3-256 (alg_id = 2) ─────────────────────────────────── -/

private def b3IV : Array UInt32 := #[
  0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
]

private def b3Perm : Array Nat := #[
  2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
]

private def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def b3G (st : Array UInt32) (a b c d : Nat) (mx my : UInt32) : Array UInt32 :=
  let va := st[a]! + st[b]! + mx
  let vd := rotr32 (st[d]! ^^^ va) 16
  let vc := st[c]! + vd
  let vb := rotr32 (st[b]! ^^^ vc) 12
  let va := va + vb + my
  let vd := rotr32 (vd ^^^ va) 8
  let vc := vc + vd
  let vb := rotr32 (vb ^^^ vc) 7
  (((st.set! a va).set! b vb).set! c vc).set! d vd

private def b3Round (st : Array UInt32) (m : Array UInt32) : Array UInt32 :=
  let st := b3G st 0 4 8  12 m[0]!  m[1]!
  let st := b3G st 1 5 9  13 m[2]!  m[3]!
  let st := b3G st 2 6 10 14 m[4]!  m[5]!
  let st := b3G st 3 7 11 15 m[6]!  m[7]!
  let st := b3G st 0 5 10 15 m[8]!  m[9]!
  let st := b3G st 1 6 11 12 m[10]! m[11]!
  let st := b3G st 2 7 8  13 m[12]! m[13]!
  b3G st 3 4 9 14 m[14]! m[15]!

private def b3Permute (m : Array UInt32) : Array UInt32 :=
  Id.run do
    let mut out : Array UInt32 := Array.replicate 16 0
    for i in [0:16] do
      out := out.set! i m[b3Perm[i]!]!
    return out

private def b3Compress (cv : Array UInt32) (block : ByteArray) (counter : UInt64)
    (blockLen : UInt32) (flags : UInt32) : Array UInt32 :=
  Id.run do
    let mut m : Array UInt32 := Array.replicate 16 0
    for i in [0:16] do
      m := m.set! i (readU32LE block (i * 4))
    let mut st : Array UInt32 := #[
      cv[0]!, cv[1]!, cv[2]!, cv[3]!,
      cv[4]!, cv[5]!, cv[6]!, cv[7]!,
      b3IV[0]!, b3IV[1]!, b3IV[2]!, b3IV[3]!,
      counter.toUInt32, (counter >>> 32).toUInt32, blockLen, flags
    ]
    for r in [0:7] do
      st := b3Round st m
      if r < 6 then
        m := b3Permute m
    for i in [0:8] do
      st := st.set! i (st[i]! ^^^ st[i + 8]!)
      st := st.set! (i + 8) (st[i + 8]! ^^^ cv[i]!)
    return st

private def b3WordsToBytes (words : Array UInt32) : ByteArray :=
  Id.run do
    let mut out := ByteArray.empty
    for i in [0:8] do
      out := pushU32LE out words[i]!
    return out

private def b3First8 (st : Array UInt32) : Array UInt32 :=
  st.extract 0 8

private structure B3Node where
  inputCv  : Array UInt32
  block    : ByteArray
  counter  : UInt64
  blockLen : UInt32
  flags    : UInt32

private def b3NodeCv (n : B3Node) : Array UInt32 :=
  b3First8 (b3Compress n.inputCv n.block n.counter n.blockLen n.flags)

private def b3NodeRoot (n : B3Node) : ByteArray :=
  b3WordsToBytes (b3First8 (b3Compress n.inputCv n.block n.counter n.blockLen (n.flags ||| 8)))

private def b3ParentBlock (leftCv rightCv : Array UInt32) : ByteArray :=
  let b1 := b3WordsToBytes leftCv
  Id.run do
    let mut out := b1
    for i in [0:8] do
      out := pushU32LE out rightCv[i]!
    return out

private def b3ParentNode (leftCv rightCv : Array UInt32) : B3Node :=
  { inputCv := b3IV
    block := b3ParentBlock leftCv rightCv
    counter := 0
    blockLen := 64
    flags := 4 }

private def b3PadBlock (bs : ByteArray) (off len : Nat) : ByteArray :=
  let part := bs.extract off (off + len)
  if len < 64 then pushZeros part (64 - len) else part

private def b3ChunkOutput (data : ByteArray) (chunkStart chunkLen : Nat) (chunkIdx : UInt64) : B3Node :=
  Id.run do
    let mut cv := b3IV
    let mut pos := 0
    let mut blocksCompressed := 0
    while pos + 64 < chunkLen do
      let blk := b3PadBlock data (chunkStart + pos) 64
      let fl : UInt32 := if blocksCompressed == 0 then 1 else 0
      cv := b3First8 (b3Compress cv blk chunkIdx 64 fl)
      pos := pos + 64
      blocksCompressed := blocksCompressed + 1
    let rem := chunkLen - pos
    let blk := b3PadBlock data (chunkStart + pos) rem
    let fl : UInt32 := (if blocksCompressed == 0 then 1 else 0) ||| 2
    return { inputCv := cv, block := blk, counter := chunkIdx, blockLen := UInt32.ofNat rem, flags := fl }

/-- Full arbitrary-length standard BLAKE3-256 hash (`alg_id = 2`). -/
def blake3Hash256 (data : ByteArray) : Hash32 :=
  Id.run do
    if data.size <= 1024 then
      let n := b3ChunkOutput data 0 data.size 0
      return b3NodeRoot n
    let mut stack : Array (Array UInt32) := #[]
    let mut off := 0
    let mut chunkIdx : Nat := 0
    while off + 1024 < data.size do
      let outNode := b3ChunkOutput data off 1024 (UInt64.ofNat chunkIdx)
      let mut newCv := b3NodeCv outNode
      let mut totalChunks := chunkIdx + 1
      while (totalChunks &&& 1) == 0 do
        if stack.size > 0 then
          let leftCv := stack[stack.size - 1]!
          stack := stack.pop
          newCv := b3NodeCv (b3ParentNode leftCv newCv)
        totalChunks := totalChunks >>> 1
      stack := stack.push newCv
      off := off + 1024
      chunkIdx := chunkIdx + 1
    let rem := data.size - off
    let mut acc := b3ChunkOutput data off rem (UInt64.ofNat chunkIdx)
    while stack.size > 0 do
      let leftCv := stack[stack.size - 1]!
      stack := stack.pop
      acc := b3ParentNode leftCv (b3NodeCv acc)
    return b3NodeRoot acc

/-- Alias mirroring C17 `bsv_hash32_fn` interface (`alg_id = 2`). -/
def hash32WithAlg (algId : UInt8) (data : ByteArray) : Option Hash32 :=
  if algId == 2 then some (blake3Hash256 data) else none

end Bootstrap.Prelude
