/-
  bootstrap v0.1 — Bootstrap.Witness
  BSW1 (0x31575342) 48-byte failure witness core aligned verbatim with
  `bsw1_core_t` in `include/oe_abi.h`, plus BSV error code registry and
  compact !V: DSL formatter.
-/
import Bootstrap.Prelude

namespace Bootstrap.Witness

open Bootstrap.Prelude

def OE_MAGIC_BSW1 : UInt32 := 0x31575342

/- Subsystem domain IDs matching `enum oe_domain_id` in `include/oe_abi.h`. -/
def OE_DOM_CALC   : UInt8 := 0x01
def OE_DOM_VERIFY : UInt8 := 0x02
def OE_DOM_CLU    : UInt8 := 0x03
def OE_DOM_BIOS   : UInt8 := 0x04
def OE_DOM_CAP    : UInt8 := 0x05
def OE_DOM_NET    : UInt8 := 0x06
def OE_DOM_NS     : UInt8 := 0x07
def OE_DOM_EMERGE : UInt8 := 0x0E

/- Canonical BSV verification return codes. -/
def BSV_OK                  : UInt16 := 0x00
def BSV_E_HDR_BAD           : UInt16 := 0x10
def BSV_E_MERKLE_MISMATCH   : UInt16 := 0x11
def BSV_E_UNSORTED_CANON    : UInt16 := 0x12
def BSV_E_CAP_ESCALATE      : UInt16 := 0x20
def BSV_E_CAP_DEPTH_CYCLE   : UInt16 := 0x21
def BSV_E_CAP_ESCROW_LEAK   : UInt16 := 0x22
def BSV_E_GEN_EXHAUST       : UInt16 := 0x23
def BSV_E_NS_ESCAPE_PATH    : UInt16 := 0x30
def BSV_E_NS_SHADOW_COLLIDE : UInt16 := 0x31
def BSV_E_NS_MISSING_PROOF  : UInt16 := 0x32
def BSV_E_CLU_GAS_OVER      : UInt16 := 0x40
def BSV_E_CLU_MEM_OOB       : UInt16 := 0x41
def BSV_E_CLU_LOOP_UNRANKED : UInt16 := 0x42
def BSV_E_CLU_NONDET_OP     : UInt16 := 0x43
def BSV_E_CLU_TAG_FORGE     : UInt16 := 0x44
def BSV_E_CLU_TAINT_LEAK    : UInt16 := 0x45
def BSV_E_NET_UNSTABLE      : UInt16 := 0x50
def BSV_E_NET_BACKLOG_OVER  : UInt16 := 0x51
def BSV_E_NET_DELAY_OVER    : UInt16 := 0x52
def BSV_E_NET_CYCLE_UNSHAP  : UInt16 := 0x53
def BSV_E_NET_CAP_MISSING   : UInt16 := 0x54
def BSV_E_NET_PGPS_OVER     : UInt16 := 0x55
def BSV_E_SWAP_FRAME_MUT    : UInt16 := 0x60
def BSV_E_SWAP_BOUNDARY_ESC : UInt16 := 0x61
def BSV_E_SWAP_EPOCH_STALE  : UInt16 := 0x62
def BSV_E_SWAP_BACKLOG_DROP : UInt16 := 0x63
def BSV_E_PROBE_FAIL        : UInt16 := 0x70
def BSV_E_SCALAR_INEQ       : UInt16 := 0x80

/-- Exact 48-byte `bsw1_core_t` mirroring `include/oe_abi.h`. -/
structure Bsw1Core where
  magic    : UInt32 := OE_MAGIC_BSW1
  code     : UInt16 := BSV_OK
  domain   : UInt8  := OE_DOM_VERIFY
  auxLen   : UInt8  := 0
  objId    : UInt32 := 0
  ruleId   : UInt32 := 0
  actual   : UInt64 := 0
  limit    : UInt64 := 0
  need     : UInt64 := 0
  digestLo : UInt64 := 0
  deriving DecidableEq, Repr, Inhabited

def Bsw1Core.zero : Bsw1Core :=
  { magic := 0, code := 0, domain := 0, auxLen := 0
    objId := 0, ruleId := 0, actual := 0, limit := 0, need := 0, digestLo := 0 }

def Bsw1Core.mkErr (code : UInt16) (domain : UInt8) (objId : UInt32)
    (actual limit need digestLo : UInt64) : Bsw1Core :=
  { magic := OE_MAGIC_BSW1
    code := code
    domain := domain
    auxLen := 0
    objId := objId
    ruleId := code.toUInt32
    actual := actual
    limit := limit
    need := need
    digestLo := digestLo }

/-- Serialize `Bsw1Core` to exact 48 little-endian bytes (`bsw1_core_t`). -/
def Bsw1Core.encode (w : Bsw1Core) : ByteArray :=
  let b := ByteArray.empty
  let b := pushU32LE b w.magic
  let b := pushU16LE b w.code
  let b := pushU8 b w.domain
  let b := pushU8 b w.auxLen
  let b := pushU32LE b w.objId
  let b := pushU32LE b w.ruleId
  let b := pushU64LE b w.actual
  let b := pushU64LE b w.limit
  let b := pushU64LE b w.need
  pushU64LE b w.digestLo

theorem bsw1_encode_size (w : Bsw1Core) : (w.encode).size = 48 := by
  unfold Bsw1Core.encode pushU64LE pushU32LE pushU16LE pushU8
  simp [ByteArray.size_push]

def codeName (c : UInt16) : String :=
  if c == BSV_OK then "OK"
  else if c == BSV_E_HDR_BAD then "HDR_BAD"
  else if c == BSV_E_MERKLE_MISMATCH then "MERKLE_MISMATCH"
  else if c == BSV_E_UNSORTED_CANON then "UNSORTED_CANON"
  else if c == BSV_E_CAP_ESCALATE then "CAP_ESCALATE"
  else if c == BSV_E_CAP_DEPTH_CYCLE then "CAP_DEPTH_CYCLE"
  else if c == BSV_E_CAP_ESCROW_LEAK then "CAP_ESCROW_LEAK"
  else if c == BSV_E_GEN_EXHAUST then "GEN_EXHAUST"
  else if c == BSV_E_NS_ESCAPE_PATH then "NS_ESCAPE_PATH"
  else if c == BSV_E_NS_SHADOW_COLLIDE then "NS_SHADOW_COLLIDE"
  else if c == BSV_E_NS_MISSING_PROOF then "NS_MISSING_PROOF"
  else if c == BSV_E_CLU_GAS_OVER then "CLU_GAS_OVER"
  else if c == BSV_E_CLU_MEM_OOB then "CLU_MEM_OOB"
  else if c == BSV_E_CLU_LOOP_UNRANKED then "CLU_LOOP_UNRANKED"
  else if c == BSV_E_CLU_NONDET_OP then "CLU_NONDET_OP"
  else if c == BSV_E_CLU_TAG_FORGE then "CLU_TAG_FORGE"
  else if c == BSV_E_CLU_TAINT_LEAK then "CLU_TAINT_LEAK"
  else if c == BSV_E_NET_UNSTABLE then "NET_UNSTABLE"
  else if c == BSV_E_NET_BACKLOG_OVER then "NET_BACKLOG_OVER"
  else if c == BSV_E_NET_DELAY_OVER then "NET_DELAY_OVER"
  else if c == BSV_E_NET_CYCLE_UNSHAP then "NET_CYCLE_UNSHAP"
  else if c == BSV_E_NET_CAP_MISSING then "NET_CAP_MISSING"
  else if c == BSV_E_NET_PGPS_OVER then "NET_PGPS_OVER"
  else if c == BSV_E_SWAP_FRAME_MUT then "SWAP_FRAME_MUT"
  else if c == BSV_E_SWAP_BOUNDARY_ESC then "SWAP_BOUNDARY_ESC"
  else if c == BSV_E_SWAP_EPOCH_STALE then "SWAP_EPOCH_STALE"
  else if c == BSV_E_SWAP_BACKLOG_DROP then "SWAP_BACKLOG_DROP"
  else if c == BSV_E_PROBE_FAIL then "PROBE_FAIL"
  else if c == BSV_E_SCALAR_INEQ then "SCALAR_INEQ"
  else "UNKNOWN"

private def hexDigit (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

def toHex64 (v : UInt64) : String :=
  Id.run do
    let mut s := ""
    for i in [0:16] do
      let shift := (15 - i) * 4
      let nib := (v.toNat >>> shift) &&& 0xF
      s := s.push (hexDigit nib)
    return s

def Bsw1Core.formatDsl (w : Bsw1Core) : String :=
  s!"!V:{codeName w.code} dom={w.domain} obj={w.objId} act={w.actual} lim={w.limit} need={w.need} h={toHex64 w.digestLo}"

end Bootstrap.Witness
