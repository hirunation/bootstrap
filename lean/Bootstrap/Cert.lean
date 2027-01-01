/-
  bootstrap v0.1 — Bootstrap.Cert
  BSC1 binary certificate structures (magic 0x31435342, hash_alg_id = 2),
  7 sorted section kinds (MERKLE=1..SCALAR=7), encoders/decoders, and
  checked U256 RPN evaluator (`INV_SCALAR_INEQ = 0x80`) for workload bounds
  such as FieldLab 2D shallow-water CFL.
-/
import Bootstrap.Prelude
import Bootstrap.Cap
import Bootstrap.NS
import Bootstrap.TBVM1
import Bootstrap.NetCalc
import Bootstrap.Emerge

namespace Bootstrap.Cert

open Bootstrap.Prelude Bootstrap.Cap Bootstrap.NS Bootstrap.TBVM1 Bootstrap.NetCalc Bootstrap.Emerge

def OE_MAGIC_BSC1      : UInt32 := 0x31435342
def BSC1_VER           : UInt16 := 1
def OE_HASH_BLAKE3_256 : UInt8  := 2
def BSC1_MAX_TOTAL_LEN : Nat    := 65536

def BSC1_F_DELTA      : UInt32 := (1 : UInt32) <<< 0
def BSC1_F_DET_STRICT : UInt32 := (1 : UInt32) <<< 1
def BSC1_F_REPLAY     : UInt32 := (1 : UInt32) <<< 2
def BSC1_F_GOV_CAP    : UInt32 := (1 : UInt32) <<< 3
def BSC1_F_CLONE_FORK : UInt32 := (1 : UInt32) <<< 4
def BSC1_F_KNOWN_MASK : UInt32 := 0x1F

def SEC_MERKLE : UInt8 := 1
def SEC_CAP    : UInt8 := 2
def SEC_NS     : UInt8 := 3
def SEC_CLU    : UInt8 := 4
def SEC_NET    : UInt8 := 5
def SEC_EMERGE : UInt8 := 6
def SEC_SCALAR : UInt8 := 7

/-- 64-byte BSC1 certificate header. -/
structure Bsc1Hdr where
  magic      : UInt32 := OE_MAGIC_BSC1
  ver        : UInt16 := BSC1_VER
  hashAlgId  : UInt8  := OE_HASH_BLAKE3_256
  secCount   : UInt8  := 1
  flags      : UInt32 := 0
  totalLen   : UInt32 := 64
  epoch      : UInt64 := 1
  maxGasRoot : UInt32 := 1000
  domCount   : UInt16 := 1
  rsv0       : UInt16 := 0
  imgRoot    : Hash32 := zeroHash32

/-- 16-byte section directory entry. -/
structure SecEnt where
  kind   : UInt8
  rsv0   : UInt8  := 0
  flags  : UInt16 := 0
  offset : UInt32
  len    : UInt32
  rsv1   : UInt32 := 0
  deriving DecidableEq, Repr, Inhabited

/-- 48-byte SEC_MERKLE fixed header. -/
structure MerkleHdr where
  imgLen    : UInt32
  leafCount : UInt32
  prevRoot  : Hash32
  flags     : UInt8 := 0

/-- 40-byte SEC_CLU program descriptor. -/
structure CluProgDesc where
  unitId     : UInt16
  domId      : UInt16
  execDomain : UInt8
  archetype  : UInt8
  flags      : UInt16
  gasBudget  : UInt32
  arenaLen   : UInt32
  insnCount  : UInt16
  loopWCount : UInt16
  rsv0       : UInt32 := 0
  cluMask    : UInt64
  rsv1       : UInt64 := 0
  deriving DecidableEq, Repr, Inhabited

/-- RPN opcodes for `SEC_SCALAR` (`INV_SCALAR_INEQ = 0x80`). -/
def RPN_PUSH_IMM   : UInt8 := 0
def RPN_PUSH_PARAM : UInt8 := 1
def RPN_ADD        : UInt8 := 2
def RPN_MUL        : UInt8 := 3
def RPN_SQ         : UInt8 := 4
def RPN_CMP_LE     : UInt8 := 5
def RPN_CMP_LT     : UInt8 := 6
def RPN_CMP_EQ     : UInt8 := 7

/-- 216-byte SEC_SCALAR inequality record. -/
structure ScalarIneq where
  objId   : UInt16
  opCount : UInt8
  params  : Array UInt64 -- 8 slots
  ops     : Array UInt8  -- 16 slots
  imms    : Array UInt64 -- 16 slots
  deriving Repr, Inhabited

def parseBsc1Hdr (bs : ByteArray) : Bsc1Hdr :=
  { magic      := readU32LE bs 0
    ver        := readU16LE bs 4
    hashAlgId  := readU8 bs 6
    secCount   := readU8 bs 7
    flags      := readU32LE bs 8
    totalLen   := readU32LE bs 12
    epoch      := readU64LE bs 16
    maxGasRoot := readU32LE bs 24
    domCount   := readU16LE bs 28
    rsv0       := readU16LE bs 30
    imgRoot    := sliceBytes bs 32 32 }

def encodeBsc1Hdr (h : Bsc1Hdr) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU32LE b h.magic
  let b := pushU16LE b h.ver
  let b := pushU8 b h.hashAlgId
  let b := pushU8 b h.secCount
  let b := pushU32LE b h.flags
  let b := pushU32LE b h.totalLen
  let b := pushU64LE b h.epoch
  let b := pushU32LE b h.maxGasRoot
  let b := pushU16LE b h.domCount
  let b := pushU16LE b h.rsv0
  let r := if h.imgRoot.size == 32 then h.imgRoot
           else pushZeros (h.imgRoot.extract 0 (min h.imgRoot.size 32)) (32 - min h.imgRoot.size 32)
  b ++ r

def parseSecEnt (bs : ByteArray) (off : Nat) : SecEnt :=
  { kind   := readU8 bs off
    rsv0   := readU8 bs (off + 1)
    flags  := readU16LE bs (off + 2)
    offset := readU32LE bs (off + 4)
    len    := readU32LE bs (off + 8)
    rsv1   := readU32LE bs (off + 12) }

def encodeSecEnt (s : SecEnt) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU8 b s.kind
  let b := pushU8 b s.rsv0
  let b := pushU16LE b s.flags
  let b := pushU32LE b s.offset
  let b := pushU32LE b s.len
  pushU32LE b s.rsv1

def encodeMerklePayload (imgLen : UInt32) (prevRoot : Hash32) (leaves : Array Hash32) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU32LE b imgLen
  let b := pushU32LE b (UInt32.ofNat leaves.size)
  let pr := if prevRoot.size == 32 then prevRoot
            else pushZeros (prevRoot.extract 0 (min prevRoot.size 32)) (32 - min prevRoot.size 32)
  let b := b ++ pr
  let b := pushZeros b 8 -- flags + rsv[7]
  Id.run do
    let mut out := b
    for i in [0:leaves.size] do
      let lf := leaves[i]!
      let lf32 := if lf.size == 32 then lf
                  else pushZeros (lf.extract 0 (min lf.size 32)) (32 - min lf.size 32)
      out := out ++ lf32
    return out

def parseCluProgDesc (bs : ByteArray) (off : Nat) : CluProgDesc :=
  { unitId     := readU16LE bs off
    domId      := readU16LE bs (off + 2)
    execDomain := readU8 bs (off + 4)
    archetype  := readU8 bs (off + 5)
    flags      := readU16LE bs (off + 6)
    gasBudget  := readU32LE bs (off + 8)
    arenaLen   := readU32LE bs (off + 12)
    insnCount  := readU16LE bs (off + 16)
    loopWCount := readU16LE bs (off + 18)
    rsv0       := readU32LE bs (off + 20)
    cluMask    := readU64LE bs (off + 24)
    rsv1       := readU64LE bs (off + 32) }

def encodeCluProgDesc (p : CluProgDesc) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU16LE b p.unitId
  let b := pushU16LE b p.domId
  let b := pushU8 b p.execDomain
  let b := pushU8 b p.archetype
  let b := pushU16LE b p.flags
  let b := pushU32LE b p.gasBudget
  let b := pushU32LE b p.arenaLen
  let b := pushU16LE b p.insnCount
  let b := pushU16LE b p.loopWCount
  let b := pushU32LE b p.rsv0
  let b := pushU64LE b p.cluMask
  pushU64LE b p.rsv1

def parseScalarIneq (bs : ByteArray) (off : Nat) : ScalarIneq :=
  Id.run do
    let objId := readU16LE bs off
    let opCount := readU8 bs (off + 2)
    let mut params : Array UInt64 := #[]
    for i in [0:8] do
      params := params.push (readU64LE bs (off + 8 + i * 8))
    let mut ops : Array UInt8 := #[]
    for i in [0:16] do
      ops := ops.push (readU8 bs (off + 72 + i))
    let mut imms : Array UInt64 := #[]
    for i in [0:16] do
      imms := imms.push (readU64LE bs (off + 88 + i * 8))
    return { objId := objId, opCount := opCount, params := params, ops := ops, imms := imms }

def encodeScalarIneq (sc : ScalarIneq) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b sc.objId
    b := pushU8 b sc.opCount
    b := pushZeros b 5
    for i in [0:8] do
      b := pushU64LE b (if i < sc.params.size then sc.params[i]! else 0)
    for i in [0:16] do
      b := pushU8 b (if i < sc.ops.size then sc.ops[i]! else 0)
    for i in [0:16] do
      b := pushU64LE b (if i < sc.imms.size then sc.imms[i]! else 0)
    return b

/-- Checked zero-division U256 RPN evaluator mirroring `chk_rpn_ineq`.
    Enforces `1 <= opCount <= 16`, stack depth `<= 8`, zero overflow, and
    final comparator (`CMP_LE`/`CMP_LT`/`CMP_EQ`) with `sp == 2`. -/
def evalRpnIneq (sc : ScalarIneq) : Bool :=
  Id.run do
    let n := sc.opCount.toNat
    if n == 0 || n > 16 then return false
    if sc.params.size < 8 || sc.ops.size < 16 || sc.imms.size < 16 then return false
    let mut st : Array U256 := Array.replicate 8 ⟨0, 0, 0, 0⟩
    let mut sp : Nat := 0
    for i in [0:n] do
      let op := sc.ops[i]!
      let imm := sc.imms[i]!
      if op == RPN_PUSH_IMM then
        if sp >= 8 then return false
        st := st.set! sp (U256.ofUInt64 imm)
        sp := sp + 1
      else if op == RPN_PUSH_PARAM then
        if sp >= 8 || imm.toNat >= 8 then return false
        st := st.set! sp (U256.ofUInt64 sc.params[imm.toNat]!)
        sp := sp + 1
      else if op == RPN_ADD then
        if sp < 2 then return false
        let (res, ov) := U256.addOv st[sp - 2]! st[sp - 1]!
        if ov then return false
        st := st.set! (sp - 2) res
        sp := sp - 1
      else if op == RPN_MUL then
        if sp < 2 then return false
        let (res, ov) := U256.mulOv st[sp - 2]! st[sp - 1]!
        if ov then return false
        st := st.set! (sp - 2) res
        sp := sp - 1
      else if op == RPN_SQ then
        if sp < 1 then return false
        let (res, ov) := U256.mulOv st[sp - 1]! st[sp - 1]!
        if ov then return false
        st := st.set! (sp - 1) res
      else if op == RPN_CMP_LE || op == RPN_CMP_LT || op == RPN_CMP_EQ then
        if i + 1 != n || sp != 2 then return false
        let c := U256.cmp st[0]! st[1]!
        if op == RPN_CMP_LE then return c <= 0
        else if op == RPN_CMP_LT then return c < 0
        else return c == 0
      else
        return false
    return false

/-- Construct a canonical FieldLab 2D shallow-water CFL RPN inequality:
    `2 * gMilli * hMaxMilli * dtMs^2 <= dxM^2 * 10^12` (g=9810 mm/s^2, hMax in mm, dt in ms, dx in m). -/
def mkFieldLabCfl (objId : UInt16) (gMmS2 hMaxMm dtMs dxM : UInt64) : ScalarIneq :=
  { objId   := objId
    opCount := 13
    params  := #[gMmS2, hMaxMm, dtMs, dxM, 0, 0, 0, 0]
    ops     := #[RPN_PUSH_IMM, RPN_PUSH_PARAM, RPN_MUL, RPN_PUSH_PARAM, RPN_MUL,
                 RPN_PUSH_PARAM, RPN_SQ, RPN_MUL, RPN_PUSH_PARAM, RPN_SQ,
                 RPN_PUSH_IMM, RPN_MUL, RPN_CMP_LE, 0, 0, 0]
    imms    := #[2, 0, 0, 1, 0, 2, 0, 0, 3, 0, 1000000000000, 0, 0, 0, 0, 0] }

/-- Assemble a complete contiguous BSC1 certificate from sorted `(kind, payload)` pairs. -/
def buildBsc1 (hdr : Bsc1Hdr) (sections : Array (UInt8 × ByteArray)) : ByteArray :=
  Id.run do
    let dirBase := 64
    let dataBase := dirBase + sections.size * 16
    let mut curOff := dataBase
    let mut dirBytes := ByteArray.empty
    let mut bodyBytes := ByteArray.empty
    for i in [0:sections.size] do
      let (kind, payload) := sections[i]!
      let ent : SecEnt :=
        { kind := kind, rsv0 := 0, flags := 0
          offset := UInt32.ofNat curOff
          len := UInt32.ofNat payload.size
          rsv1 := 0 }
      dirBytes := dirBytes ++ encodeSecEnt ent
      bodyBytes := bodyBytes ++ payload
      curOff := curOff + payload.size
    let h' : Bsc1Hdr :=
      { hdr with
        secCount := UInt8.ofNat sections.size
        totalLen := UInt32.ofNat curOff }
    return encodeBsc1Hdr h' ++ dirBytes ++ bodyBytes

/-- Header structural validity predicate used in `checker_sound`. -/
def hdrValid (certSize : Nat) (h : Bsc1Hdr) : Bool :=
  (certSize >= 64)
    && (h.magic == OE_MAGIC_BSC1)
    && (h.ver == BSC1_VER)
    && (h.hashAlgId == OE_HASH_BLAKE3_256)
    && (h.secCount >= 1) && (h.secCount <= 7)
    && ((h.flags &&& (~~~BSC1_F_KNOWN_MASK)) == 0)
    && (h.totalLen.toNat == certSize)
    && (h.totalLen.toNat <= BSC1_MAX_TOTAL_LEN)
    && (h.totalLen.toNat >= 64 + h.secCount.toNat * 16)
    && (h.domCount >= 1) && (h.domCount <= 256)
    && (h.rsv0 == 0)

end Bootstrap.Cert
