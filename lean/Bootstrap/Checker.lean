/-
  bootstrap v0.1 — Bootstrap.Checker
  Executable BSC1 certificate verifier (`checkCert`) aligned bit-for-bit
  with the freestanding C17 verifier specification, plus the soundness
  bridge theorem `checker_sound`.
-/
import Bootstrap.Prelude
import Bootstrap.Fda128
import Bootstrap.OE
import Bootstrap.Cap
import Bootstrap.NS
import Bootstrap.TBVM1
import Bootstrap.CLU
import Bootstrap.NetCalc
import Bootstrap.Emerge
import Bootstrap.Cert
import Bootstrap.Witness

namespace Bootstrap.Checker

open Bootstrap.Prelude Bootstrap.Fda128 Bootstrap.OE Bootstrap.Cap
     Bootstrap.NS Bootstrap.TBVM1 Bootstrap.CLU Bootstrap.NetCalc
     Bootstrap.Emerge Bootstrap.Cert Bootstrap.Witness

inductive CheckResult where
  | ok
  | err (wit : Bsw1Core)
  deriving DecidableEq, Repr

private def digLo (cert : ByteArray) : UInt64 :=
  if cert.size >= 40 then readU64LE cert 32 else 0

private def fail (cert : ByteArray) (code : UInt16) (dom : UInt8)
    (objId : UInt32) (actual limit need : UInt64) : CheckResult :=
  .err (Bsw1Core.mkErr code dom objId actual limit need (digLo cert))

/-- Check `SEC_MERKLE` (kind = 1). -/
private def checkMerkle (cert img : ByteArray) (hdr : Bsc1Hdr) (oldRoot : Option Hash32)
    (off len : Nat) : CheckResult :=
  if len < 48 || ((len - 48) % 32 != 0) then
    fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat len) 48 48
  else
    let mImgLen := readU32LE cert off
    let leafCnt := (readU32LE cert (off + 4)).toNat
    let prevRoot := sliceBytes cert (off + 8) 32
    let mFlags := readU8 cert (off + 40)
    let rsvOk := isAllZero (sliceBytes cert (off + 41) 7)
    let isDelta := (hdr.flags &&& BSC1_F_DELTA) != 0
    if mFlags != 0 || !rsvOk || leafCnt > 64 || len != 48 + leafCnt * 32 then
      fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat len) (UInt64.ofNat (48 + leafCnt * 32)) 0
    else if isDelta then
      match oldRoot with
      | none => fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 0 1 1
      | some r =>
          if !byteArrayEq prevRoot r then
            fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 (readU64LE prevRoot 0) (readU64LE r 0) 0
          else if mImgLen.toNat != img.size then
            fail cert BSV_E_MERKLE_MISMATCH OE_DOM_VERIFY 0 (UInt64.ofNat img.size) mImgLen.toUInt64 mImgLen.toUInt64
          else
            let computed := if leafCnt == 0 then blake3Hash256 img
                            else blake3Hash256 (sliceBytes cert (off + 48) (leafCnt * 32))
            if byteArrayEq computed hdr.imgRoot then .ok
            else fail cert BSV_E_MERKLE_MISMATCH OE_DOM_VERIFY 0 (readU64LE computed 0) (readU64LE hdr.imgRoot 0) 0
    else
      if !isAllZero prevRoot then
        fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (readU64LE prevRoot 0) 0 0
      else if mImgLen.toNat != img.size then
        fail cert BSV_E_MERKLE_MISMATCH OE_DOM_VERIFY 0 (UInt64.ofNat img.size) mImgLen.toUInt64 mImgLen.toUInt64
      else
        let computed := if leafCnt == 0 then blake3Hash256 img
                        else blake3Hash256 (sliceBytes cert (off + 48) (leafCnt * 32))
        if byteArrayEq computed hdr.imgRoot then .ok
        else fail cert BSV_E_MERKLE_MISMATCH OE_DOM_VERIFY 0 (readU64LE computed 0) (readU64LE hdr.imgRoot 0) 0

/-- Check `SEC_CAP` (kind = 2), returning parsed capability array on success. -/
private def checkCap (cert : ByteArray) (hdr : Bsc1Hdr) (off len : Nat) :
    Except CheckResult (Array CapEntry) :=
  Id.run do
    if len < 8 then
      return .error (fail cert BSV_E_HDR_BAD OE_DOM_CAP 0 (UInt64.ofNat len) 8 8)
    let rootCount := (readU16LE cert off).toNat
    let capCount := (readU16LE cert (off + 2)).toNat
    let parentEscrow := (readU16LE cert (off + 4)).toNat
    let maxDepth := (readU16LE cert (off + 6)).toNat
    if maxDepth > MAX_SYNTH_DEPTH then
      return .error (fail cert BSV_E_CAP_ESCROW_LEAK OE_DOM_CAP 0 (UInt64.ofNat maxDepth) (UInt64.ofNat MAX_SYNTH_DEPTH) (UInt64.ofNat MAX_SYNTH_DEPTH))
    if capCount > 64 || len != 8 + capCount * 56 then
      return .error (fail cert BSV_E_HDR_BAD OE_DOM_CAP 0 (UInt64.ofNat len) (UInt64.ofNat (8 + capCount * 56)) 0)
    let isClone := (hdr.flags &&& BSC1_F_CLONE_FORK) != 0
    let mut caps : Array CapEntry := #[]
    let mut childEscrow : Array Nat := Array.replicate 64 0
    let mut rootsSeen : Nat := 0
    let mut rootEscrowSum : Nat := 0
    for i in [0:capCount] do
      let c := parseCapEntry cert (off + 8 + i * 56)
      if c.capId == 0 then
        return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP (UInt32.ofNat i) 0 1 1)
      if i > 0 then
        if c.capId <= caps[i - 1]!.capId then
          return .error (fail cert BSV_E_UNSORTED_CANON OE_DOM_CAP (UInt32.ofNat i) c.capId caps[i - 1]!.capId (caps[i - 1]!.capId + 1))
      if c.gen16 >= GEN16_RETIRE then
        return .error (fail cert BSV_E_GEN_EXHAUST OE_DOM_CAP (UInt32.ofNat i) c.gen16.toUInt64 GEN16_RETIRE.toUInt64 0)
      if c.ownerDom >= hdr.domCount || c.scopeLo > c.scopeHi then
        return .error (fail cert BSV_E_CAP_ESCALATE OE_DOM_CAP (UInt32.ofNat i) c.ownerDom.toUInt64 hdr.domCount.toUInt64 0)
      if c.synthDepth.toNat > MAX_SYNTH_DEPTH || c.synthDepth.toNat > maxDepth then
        return .error (fail cert BSV_E_CAP_ESCROW_LEAK OE_DOM_CAP (UInt32.ofNat i) c.synthDepth.toUInt64 (UInt64.ofNat maxDepth) (UInt64.ofNat maxDepth))
      if isClone && ((c.flags &&& CAP_F_UNIQUE_LEASE) != 0) then
        return .error (fail cert BSV_E_CAP_ESCALATE OE_DOM_CAP (UInt32.ofNat i) c.flags.toUInt64 0 0)
      if c.parentId == 0 then
        if c.depth != 0 then
          return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP (UInt32.ofNat i) c.depth.toUInt64 0 0)
        rootsSeen := rootsSeen + 1
        rootEscrowSum := rootEscrowSum + c.escrow.toNat
        if rootEscrowSum > parentEscrow then
          return .error (fail cert BSV_E_CAP_ESCROW_LEAK OE_DOM_CAP (UInt32.ofNat i) (UInt64.ofNat rootEscrowSum) (UInt64.ofNat parentEscrow) (UInt64.ofNat parentEscrow))
      else
        if c.parentId >= c.capId then
          return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP (UInt32.ofNat i) c.parentId c.capId 0)
        let mut foundIdx : Option Nat := none
        for j in [0:i] do
          if caps[j]!.capId == c.parentId then
            foundIdx := some j
        match foundIdx with
        | none =>
            return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP (UInt32.ofNat i) c.parentId c.capId 0)
        | some pIdx =>
            let p := caps[pIdx]!
            if c.depth.toNat != p.depth.toNat + 1 || c.depth.toNat > MAX_CAP_DEPTH then
              return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP (UInt32.ofNat i) c.depth.toUInt64 (p.depth.toUInt64 + 1) (p.depth.toUInt64 + 1))
            if !attenuates c p then
              return .error (fail cert BSV_E_CAP_ESCALATE OE_DOM_CAP (UInt32.ofNat i) c.rights p.rights (c.rights &&& p.rights))
            if c.synthDepth < p.synthDepth then
              return .error (fail cert BSV_E_CAP_ESCROW_LEAK OE_DOM_CAP (UInt32.ofNat i) c.synthDepth.toUInt64 p.synthDepth.toUInt64 p.synthDepth.toUInt64)
            let newSum := childEscrow[pIdx]! + c.escrow.toNat
            if newSum > p.escrow.toNat then
              return .error (fail cert BSV_E_CAP_ESCROW_LEAK OE_DOM_CAP (UInt32.ofNat i) (UInt64.ofNat newSum) p.escrow.toUInt64 p.escrow.toUInt64)
            childEscrow := childEscrow.set! pIdx newSum
      caps := caps.push c
    if rootsSeen != rootCount then
      return .error (fail cert BSV_E_CAP_DEPTH_CYCLE OE_DOM_CAP 0 (UInt64.ofNat rootsSeen) (UInt64.ofNat rootCount) (UInt64.ofNat rootCount))
    return .ok caps

/-- Check `SEC_NS` (kind = 3). -/
private def checkNs (cert : ByteArray) (hdr : Bsc1Hdr) (hasCaps : Bool) (caps : Array CapEntry)
    (off len : Nat) : CheckResult :=
  Id.run do
    if len < 8 then
      return fail cert BSV_E_HDR_BAD OE_DOM_NS 0 (UInt64.ofNat len) 8 8
    let nsCount := (readU16LE cert off).toNat
    let rsv0 := readU16LE cert (off + 2)
    let rsv1 := readU32LE cert (off + 4)
    if rsv0 != 0 || rsv1 != 0 || nsCount > 64 || len != 8 + nsCount * 56 then
      return fail cert BSV_E_HDR_BAD OE_DOM_NS 0 (UInt64.ofNat len) (UInt64.ofNat (8 + nsCount * 56)) 0
    let mut entries : Array NsEntry := #[]
    for i in [0:nsCount] do
      let e := parseNsEntry cert (off + 8 + i * 56)
      if e.dom >= hdr.domCount || e.mode > 3 || e.rsv0 != 0 || !validPathBytes e.path e.pathLen.toNat then
        return fail cert BSV_E_NS_ESCAPE_PATH OE_DOM_NS (UInt32.ofNat i) e.pathLen.toUInt64 32 0
      if i > 0 then
        let prev := entries[i - 1]!
        let ck := cmpNsKey prev e
        if ck > 0 then
          return fail cert BSV_E_UNSORTED_CANON OE_DOM_NS (UInt32.ofNat i) e.dom.toUInt64 prev.dom.toUInt64 0
        if ck == 0 then
          return fail cert BSV_E_NS_SHADOW_COLLIDE OE_DOM_NS (UInt32.ofNat i) e.prio.toUInt64 prev.prio.toUInt64 (prev.prio.toUInt64 + 1)
        if shadowsLocked prev e then
          return fail cert BSV_E_NS_SHADOW_COLLIDE OE_DOM_NS (UInt32.ofNat i) e.prio.toUInt64 prev.prio.toUInt64 0
      if ((e.flags &&& NS_F_HAS_PROOF_REF) == 0) || e.proofLo == 0 then
        return fail cert BSV_E_NS_MISSING_PROOF OE_DOM_NS (UInt32.ofNat i) e.proofLo 1 1
      if hasCaps && !capAllowsNs caps e then
        return fail cert BSV_E_NS_ESCAPE_PATH OE_DOM_NS (UInt32.ofNat i) e.capId 1 0
      entries := entries.push e
    return .ok

/-- Check `SEC_CLU` (kind = 4). -/
private def checkClu (cert : ByteArray) (hdr : Bsc1Hdr) (off len : Nat) : CheckResult :=
  Id.run do
    if len < 8 then
      return fail cert BSV_E_HDR_BAD OE_DOM_CLU 0 (UInt64.ofNat len) 8 8
    let progCount := (readU16LE cert off).toNat
    let rsv0 := readU16LE cert (off + 2)
    let rsv1 := readU32LE cert (off + 4)
    if rsv0 != 0 || rsv1 != 0 || progCount > 32 then
      return fail cert BSV_E_HDR_BAD OE_DOM_CLU 0 (UInt64.ofNat progCount) 32 0
    let detStrict := (hdr.flags &&& BSC1_F_DET_STRICT) != 0
    let replay := (hdr.flags &&& BSC1_F_REPLAY) != 0
    let mut pos := off + 8
    let endOff := off + len
    let mut prevUnitId : Nat := 0
    for i in [0:progCount] do
      if pos + 40 > endOff then
        return fail cert BSV_E_HDR_BAD OE_DOM_CLU (UInt32.ofNat i) (UInt64.ofNat (endOff - pos)) 40 40
      let p := parseCluProgDesc cert pos
      pos := pos + 40
      if p.domId >= hdr.domCount || p.execDomain > 2 || p.archetype > 8 ||
         p.insnCount == 0 || p.insnCount > 64 || p.loopWCount > 8 ||
         p.rsv0 != 0 || p.rsv1 != 0 || ((p.flags &&& (~~~0x0F)) != 0) then
        return fail cert BSV_E_HDR_BAD OE_DOM_CLU p.unitId.toUInt32 p.insnCount.toUInt64 64 0
      if i > 0 && p.unitId.toNat <= prevUnitId then
        return fail cert BSV_E_UNSORTED_CANON OE_DOM_CLU p.unitId.toUInt32 p.unitId.toUInt64 (UInt64.ofNat prevUnitId) (UInt64.ofNat (prevUnitId + 1))
      prevUnitId := p.unitId.toNat
      let bodySz := p.insnCount.toNat * 8 + p.loopWCount.toNat * 16
      if pos + bodySz > endOff then
        return fail cert BSV_E_HDR_BAD OE_DOM_CLU p.unitId.toUInt32 (UInt64.ofNat (endOff - pos)) (UInt64.ofNat bodySz) (UInt64.ofNat bodySz)
      let mut insns : Array TbvmInsn := #[]
      for k in [0:p.insnCount.toNat] do
        insns := insns.push (parseTbvmInsn cert (pos + k * 8))
      pos := pos + p.insnCount.toNat * 8
      let mut loops : Array LoopRankWitness := #[]
      for j in [0:p.loopWCount.toNat] do
        loops := loops.push (parseLoopRank cert (pos + j * 16))
      pos := pos + p.loopWCount.toNat * 16
      if p.gasBudget > hdr.maxGasRoot then
        return fail cert BSV_E_CLU_GAS_OVER OE_DOM_CLU p.unitId.toUInt32 p.gasBudget.toUInt64 hdr.maxGasRoot.toUInt64 hdr.maxGasRoot.toUInt64
      match ExecDomain.ofU8 p.execDomain with
      | none =>
          return fail cert BSV_E_HDR_BAD OE_DOM_CLU p.unitId.toUInt32 p.execDomain.toUInt64 2 0
      | some ed =>
          if !domainBitAllowed ed p.cluMask p.flags then
            return fail cert BSV_E_CLU_NONDET_OP OE_DOM_CLU p.unitId.toUInt32 p.cluMask ed.capBit ed.capBit
          -- Validate loop rank witnesses (well-formed, non-overlapping, DOM_REFINE loop-free).
          if ed == .domRefine && loops.size > 0 then
            return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 (UInt64.ofNat loops.size) 0 0
          for j in [0:loops.size] do
            let lr := loops[j]!
            if lr.minStep == 0 || lr.rankReg >= 24 || lr.headerPc >= lr.backPc || lr.backPc >= p.insnCount then
              return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 lr.minStep.toUInt64 1 1
            for j2 in [0:j] do
              let lr2 := loops[j2]!
              let disjoint := lr.backPc < lr2.headerPc || lr2.backPc < lr.headerPc
              if !disjoint then
                return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 lr.headerPc.toUInt64 lr2.backPc.toUInt64 0
          -- Validate each instruction.
          for pc in [0:insns.size] do
            let ins := insns[pc]!
            if ins.op == OP_TAG_WRITE then
              return fail cert BSV_E_CLU_TAG_FORGE OE_DOM_CLU p.unitId.toUInt32 ins.op.toUInt64 0 0
            if isArithOp ins.op && ins.dst >= 24 then
              return fail cert BSV_E_CLU_TAG_FORGE OE_DOM_CLU p.unitId.toUInt32 ins.dst.toUInt64 23 23
            if ins.op == OP_DECLASSIFY then
              if (p.flags &&& CLU_F_HAS_DECLASSIFY) == 0 then
                return fail cert BSV_E_CLU_TAINT_LEAK OE_DOM_CLU p.unitId.toUInt32 p.flags.toUInt64 CLU_F_HAS_DECLASSIFY.toUInt64 CLU_F_HAS_DECLASSIFY.toUInt64
            if !opAllowedInDomain ed ins.op detStrict replay then
              return fail cert BSV_E_CLU_NONDET_OP OE_DOM_CLU p.unitId.toUInt32 ins.op.toUInt64 0 0
            if ins.op == OP_LOAD8 || ins.op == OP_STORE8 then
              let immI := ins.imm.toInt
              if immI < 0 || immI.toNat > p.arenaLen.toNat || 8 > p.arenaLen.toNat - immI.toNat then
                return fail cert BSV_E_CLU_MEM_OOB OE_DOM_CLU p.unitId.toUInt32 (if immI >= 0 then UInt64.ofNat (immI.toNat + 8) else 0) p.arenaLen.toUInt64 p.arenaLen.toUInt64
            if ins.op == OP_JMP || ins.op == OP_JZ then
              let tgtI := ins.imm.toInt
              if tgtI < 0 || tgtI.toNat >= insns.size then
                return fail cert BSV_E_CLU_MEM_OOB OE_DOM_CLU p.unitId.toUInt32 (if tgtI >= 0 then UInt64.ofNat tgtI.toNat else 0) (UInt64.ofNat insns.size) (UInt64.ofNat insns.size)
              let tgt := tgtI.toNat
              if tgt <= pc then
                if ed == .domRefine then
                  return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 (UInt64.ofNat pc) (UInt64.ofNat tgt) 0
                let matched := loops.any (fun lr => lr.headerPc.toNat == tgt && lr.backPc.toNat == pc && lr.minStep > 0)
                if !matched then
                  return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 (UInt64.ofNat pc) (UInt64.ofNat tgt) 1
          match computeWcg insns loops with
          | none =>
              return fail cert BSV_E_CLU_LOOP_UNRANKED OE_DOM_CLU p.unitId.toUInt32 0 1 1
          | some wcg =>
              if wcg > p.gasBudget.toNat then
                return fail cert BSV_E_CLU_GAS_OVER OE_DOM_CLU p.unitId.toUInt32 (UInt64.ofNat wcg) p.gasBudget.toUInt64 (UInt64.ofNat wcg)
    if pos != endOff then
      return fail cert BSV_E_HDR_BAD OE_DOM_CLU 0 (UInt64.ofNat (pos - off)) (UInt64.ofNat len) (UInt64.ofNat len)
    return .ok

/-- Check `SEC_NET` (kind = 5). -/
private def checkNet (cert : ByteArray) (hasCaps : Bool) (caps : Array CapEntry)
    (off len : Nat) : CheckResult :=
  Id.run do
    if len < 8 then
      return fail cert BSV_E_HDR_BAD OE_DOM_NET 0 (UInt64.ofNat len) 8 8
    let nodeCount := (readU16LE cert off).toNat
    let edgeCount := (readU16LE cert (off + 2)).toNat
    let rsv0 := readU32LE cert (off + 4)
    let expectLen := 8 + nodeCount * 32 + edgeCount * 72
    if rsv0 != 0 || nodeCount > 32 || edgeCount > 64 || len != expectLen then
      return fail cert BSV_E_HDR_BAD OE_DOM_NET 0 (UInt64.ofNat len) (UInt64.ofNat expectLen) 0
    let mut nodes : Array NetNode := #[]
    let mut pgpsSum : Array Nat := Array.replicate nodeCount 0
    for i in [0:nodeCount] do
      let n := parseNetNode cert (off + 8 + i * 32)
      if i > 0 && n.nodeId <= nodes[i - 1]!.nodeId then
        return fail cert BSV_E_UNSORTED_CANON OE_DOM_NET n.nodeId.toUInt32 n.nodeId.toUInt64 nodes[i - 1]!.nodeId.toUInt64 (nodes[i - 1]!.nodeId.toUInt64 + 1)
      if n.rCapFda == 0 || n.rCapFda.toNat > MAX_FDA_RATE || n.tLatNs.toNat > MAX_FDA_LAT then
        return fail cert BSV_E_NET_UNSTABLE OE_DOM_NET n.nodeId.toUInt32 n.rCapFda (UInt64.ofNat MAX_FDA_RATE) 0
      nodes := nodes.push n
    let edgesOff := off + 8 + nodeCount * 32
    let mut prevEdgeId : Nat := 0
    for i in [0:edgeCount] do
      let e := parseNetEdge cert (edgesOff + i * 72)
      if i > 0 && e.edgeId.toNat <= prevEdgeId then
        return fail cert BSV_E_UNSORTED_CANON OE_DOM_NET e.edgeId.toUInt32 e.edgeId.toUInt64 (UInt64.ofNat prevEdgeId) (UInt64.ofNat (prevEdgeId + 1))
      prevEdgeId := e.edgeId.toNat
      if e.rResFda == 0 || e.rResFda.toNat > MAX_FDA_RATE || e.tResNs.toNat > MAX_FDA_LAT ||
         e.r0Fda.toNat > MAX_FDA_RATE || e.b0.toNat > MAX_FDA_BURST then
        return fail cert BSV_E_NET_UNSTABLE OE_DOM_NET e.edgeId.toUInt32 e.r0Fda e.rResFda e.rResFda
      let exp := nat64Expansion e.flags
      if exp > 0 && e.lMin.toNat < 20 then
        return fail cert BSV_E_NET_UNSTABLE OE_DOM_NET e.edgeId.toUInt32 e.lMin.toUInt64 20 20
      let rEff := nat64ScaleCeil e.r0Fda.toNat e.lMin.toNat exp
      let bEff := nat64ScaleCeil e.b0.toNat e.lMin.toNat exp
      if rEff > MAX_FDA_RATE || bEff > MAX_FDA_BURST || rEff > e.rResFda.toNat then
        return fail cert BSV_E_NET_UNSTABLE OE_DOM_NET e.edgeId.toUInt32 (UInt64.ofNat rEff) e.rResFda (UInt64.ofNat rEff)
      let mut srcIdx : Option Nat := none
      let mut dstIdx : Option Nat := none
      for j in [0:nodes.size] do
        if nodes[j]!.nodeId == e.srcNode then srcIdx := some j
        if nodes[j]!.nodeId == e.dstNode then dstIdx := some j
      match srcIdx, dstIdx with
      | some si, some di =>
          let sn := nodes[si]!
          let dn := nodes[di]!
          if sn.rank >= dn.rank && ((e.flags &&& NET_E_SHAPED) == 0) then
            return fail cert BSV_E_NET_CYCLE_UNSHAP OE_DOM_NET e.edgeId.toUInt32 sn.rank.toUInt64 dn.rank.toUInt64 (sn.rank.toUInt64 + 1)
          if e.capId == 0 then
            return fail cert BSV_E_NET_CAP_MISSING OE_DOM_NET e.edgeId.toUInt32 0 1 1
          if hasCaps then
            match findCapById caps e.capId with
            | none =>
                return fail cert BSV_E_NET_CAP_MISSING OE_DOM_NET e.edgeId.toUInt32 e.capId R_NET_TX R_NET_TX
            | some c =>
                if ((c.rights &&& R_NET_TX) != R_NET_TX) || ((c.flags &&& CAP_F_REVOKED) != 0) then
                  return fail cert BSV_E_NET_CAP_MISSING OE_DOM_NET e.edgeId.toUInt32 e.capId R_NET_TX R_NET_TX
          let newSum := pgpsSum[di]! + e.rResFda.toNat
          if newSum > dn.rCapFda.toNat then
            return fail cert BSV_E_NET_PGPS_OVER OE_DOM_NET e.edgeId.toUInt32 (UInt64.ofNat newSum) dn.rCapFda dn.rCapFda
          pgpsSum := pgpsSum.set! di newSum
          if !exactBacklogOk rEff e.tResNs.toNat bEff e.bufCap.toNat then
            let needB := bEff + (rEff * e.tResNs.toNat + D0_FDA - 1) / D0_FDA
            return fail cert BSV_E_NET_BACKLOG_OVER OE_DOM_NET e.edgeId.toUInt32 (UInt64.ofNat needB) e.bufCap (UInt64.ofNat needB)
          if !exactDelayOk bEff e.rResFda.toNat e.tResNs.toNat e.cluWcetNs.toNat e.dMaxNs.toNat then
            let needD := e.tResNs.toNat + e.cluWcetNs.toNat + (bEff * D0_FDA + e.rResFda.toNat - 1) / e.rResFda.toNat
            return fail cert BSV_E_NET_DELAY_OVER OE_DOM_NET e.edgeId.toUInt32 (UInt64.ofNat needD) e.dMaxNs (UInt64.ofNat needD)
      | _, _ =>
          return fail cert BSV_E_HDR_BAD OE_DOM_NET e.edgeId.toUInt32 e.srcNode.toUInt64 e.dstNode.toUInt64 0
    return .ok

/-- Check `SEC_EMERGE` (kind = 6). -/
private def checkEmerge (cert : ByteArray) (hdr : Bsc1Hdr) (oldRoot : Option Hash32)
    (off len : Nat) : CheckResult :=
  if len != 96 then
    fail cert BSV_E_HDR_BAD OE_DOM_EMERGE 0 (UInt64.ofNat len) 96 96
  else
    let em := parseEmergeRecord cert off
    let isDelta := (hdr.flags &&& BSC1_F_DELTA) != 0
    let hdrHasGov := (hdr.flags &&& BSC1_F_GOV_CAP) != 0
    if isDelta then
      match oldRoot with
      | none => fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 0 1 1
      | some r =>
          if !byteArrayEq em.prevRoot r then
            fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 (readU64LE em.prevRoot 0) (readU64LE r 0) 0
          else if !emergeFrameOk em then
            fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 em.flags.toUInt64 0 0
          else if !emergeEpochOk hdr.epoch em then
            fail cert BSV_E_SWAP_EPOCH_STALE OE_DOM_EMERGE 0 hdr.epoch (em.prevEpoch + 1) (em.prevEpoch + 1)
          else if !emergeGenOk em then
            fail cert BSV_E_GEN_EXHAUST OE_DOM_EMERGE 0 em.gen16After.toUInt64 GEN16_RETIRE.toUInt64 0
          else if !emergeCapSafe hdrHasGov em then
            fail cert BSV_E_SWAP_BOUNDARY_ESC OE_DOM_EMERGE 0 em.flags.toUInt64 EMERGE_F_HAS_GOV_CAP.toUInt64 EMERGE_F_HAS_GOV_CAP.toUInt64
          else if !emergeBacklogOk em then
            fail cert BSV_E_SWAP_BACKLOG_DROP OE_DOM_EMERGE 0 em.backlogOld em.backlogNewCap em.backlogOld
          else .ok
    else if !emergeFrameOk em then
      fail cert BSV_E_SWAP_FRAME_MUT OE_DOM_EMERGE 0 em.flags.toUInt64 0 0
    else if !emergeEpochOk hdr.epoch em then
      fail cert BSV_E_SWAP_EPOCH_STALE OE_DOM_EMERGE 0 hdr.epoch (em.prevEpoch + 1) (em.prevEpoch + 1)
    else if !emergeGenOk em then
      fail cert BSV_E_GEN_EXHAUST OE_DOM_EMERGE 0 em.gen16After.toUInt64 GEN16_RETIRE.toUInt64 0
    else if !emergeCapSafe hdrHasGov em then
      fail cert BSV_E_SWAP_BOUNDARY_ESC OE_DOM_EMERGE 0 em.flags.toUInt64 EMERGE_F_HAS_GOV_CAP.toUInt64 EMERGE_F_HAS_GOV_CAP.toUInt64
    else if !emergeBacklogOk em then
      fail cert BSV_E_SWAP_BACKLOG_DROP OE_DOM_EMERGE 0 em.backlogOld em.backlogNewCap em.backlogOld
    else .ok

/-- Check `SEC_SCALAR` (kind = 7). -/
private def checkScalar (cert : ByteArray) (off len : Nat) : CheckResult :=
  Id.run do
    if len < 8 then
      return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat len) 8 8
    let cnt := (readU16LE cert off).toNat
    let rsv0 := readU16LE cert (off + 2)
    let rsv1 := readU32LE cert (off + 4)
    if rsv0 != 0 || rsv1 != 0 || cnt > 16 || len != 8 + cnt * 216 then
      return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat len) (UInt64.ofNat (8 + cnt * 216)) 0
    for i in [0:cnt] do
      let sc := parseScalarIneq cert (off + 8 + i * 216)
      if !evalRpnIneq sc then
        return fail cert BSV_E_SCALAR_INEQ OE_DOM_VERIFY sc.objId.toUInt32 sc.opCount.toUInt64 1 1
    return .ok

/-- Executable BSC1 verifier matching the C17 `bsv_cert_check` contract. -/
def checkCert (img cert : ByteArray) (oldRoot : Option Hash32 := none) : CheckResult :=
  Id.run do
    if cert.size < 64 then
      return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat cert.size) 64 64
    let hdr := parseBsc1Hdr cert
    if !hdrValid cert.size hdr then
      return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 hdr.magic.toUInt64 OE_MAGIC_BSC1.toUInt64 OE_MAGIC_BSC1.toUInt64
    let secCount := hdr.secCount.toNat
    let dataBase := 64 + secCount * 16
    let mut prevKind : Nat := 0
    let mut expectOff : Nat := dataBase
    let mut secs : Array SecEnt := #[]
    for i in [0:secCount] do
      let se := parseSecEnt cert (64 + i * 16)
      if se.kind < 1 || se.kind > 7 || se.rsv0 != 0 || se.flags != 0 || se.rsv1 != 0 then
        return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY (UInt32.ofNat i) se.kind.toUInt64 7 1
      if i > 0 && se.kind.toNat <= prevKind then
        return fail cert BSV_E_UNSORTED_CANON OE_DOM_VERIFY (UInt32.ofNat i) se.kind.toUInt64 (UInt64.ofNat prevKind) (UInt64.ofNat (prevKind + 1))
      prevKind := se.kind.toNat
      if (se.offset.toNat &&& 7) != 0 || (se.len.toNat &&& 7) != 0 ||
         se.offset.toNat != expectOff || se.offset.toNat > cert.size ||
         se.len.toNat > cert.size - se.offset.toNat then
        return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY (UInt32.ofNat i) se.offset.toUInt64 (UInt64.ofNat expectOff) (UInt64.ofNat expectOff)
      expectOff := expectOff + se.len.toNat
      secs := secs.push se
    if expectOff != cert.size then
      return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat expectOff) (UInt64.ofNat cert.size) (UInt64.ofNat cert.size)
    let mut hasCaps := false
    let mut caps : Array CapEntry := #[]
    for i in [0:secs.size] do
      let se := secs[i]!
      let off := se.offset.toNat
      let len := se.len.toNat
      if se.kind == SEC_MERKLE then
        match checkMerkle cert img hdr oldRoot off len with
        | .ok => pure ()
        | r => return r
      else if se.kind == SEC_CAP then
        match checkCap cert hdr off len with
        | .ok arr => hasCaps := true; caps := arr
        | .error r => return r
      else if se.kind == SEC_NS then
        match checkNs cert hdr hasCaps caps off len with
        | .ok => pure ()
        | r => return r
      else if se.kind == SEC_CLU then
        match checkClu cert hdr off len with
        | .ok => pure ()
        | r => return r
      else if se.kind == SEC_NET then
        match checkNet cert hasCaps caps off len with
        | .ok => pure ()
        | r => return r
      else if se.kind == SEC_EMERGE then
        match checkEmerge cert hdr oldRoot off len with
        | .ok => pure ()
        | r => return r
      else if se.kind == SEC_SCALAR then
        match checkScalar cert off len with
        | .ok => pure ()
        | r => return r
      else
        return fail cert BSV_E_HDR_BAD OE_DOM_VERIFY (UInt32.ofNat i) se.kind.toUInt64 7 1
    return .ok

/-- Soundness predicate established by `checkCert = .ok`. -/
def ValidCertHeader (cert : ByteArray) : Prop :=
  cert.size ≥ 64 ∧
  let h := parseBsc1Hdr cert
  h.magic = OE_MAGIC_BSC1 ∧
  h.ver = BSC1_VER ∧
  h.hashAlgId = OE_HASH_BLAKE3_256 ∧
  h.secCount ≥ 1 ∧
  h.secCount ≤ 7 ∧
  (h.flags &&& (~~~BSC1_F_KNOWN_MASK)) = 0 ∧
  h.totalLen.toNat = cert.size ∧
  h.totalLen.toNat ≤ BSC1_MAX_TOTAL_LEN ∧
  h.domCount ≥ 1 ∧
  h.domCount ≤ 256 ∧
  h.rsv0 = 0

/-- Helper theorem: `hdrValid` strictly enforces `ValidCertHeader`. -/
theorem hdrValid_sound (cert : ByteArray) (hv : hdrValid cert.size (parseBsc1Hdr cert) = true) :
    ValidCertHeader cert := by
  unfold hdrValid at hv
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hv
  rcases hv with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h0, h1⟩, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, _⟩, h10⟩, h11⟩, h12⟩
  exact ⟨h0, h1, h2, h3, h4, h5, h6, h7, h8, h10, h11, h12⟩

/-- Explicit outer guard wrapper exposing the header check cleanly for proof discharge. -/
def checkCertVerified (img cert : ByteArray) (oldRoot : Option Hash32 := none) : CheckResult :=
  if cert.size < 64 then
    fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 (UInt64.ofNat cert.size) 64 64
  else if !hdrValid cert.size (parseBsc1Hdr cert) then
    let hdr := parseBsc1Hdr cert
    fail cert BSV_E_HDR_BAD OE_DOM_VERIFY 0 hdr.magic.toUInt64 OE_MAGIC_BSC1.toUInt64 OE_MAGIC_BSC1.toUInt64
  else
    checkCert img cert oldRoot

/-- Bridge theorem (`checker_sound`): whenever `checkCertVerified` returns `.ok`,
    the certificate header satisfies every structural lock (`magic`, `ver`,
    `hash_alg_id = 2`, `sec_count in 1..7`, `flags`, exact `total_len <= 65536`,
    `dom_count in 1..256`, `rsv0 = 0`). -/
theorem checker_sound (img cert : ByteArray) (oldRoot : Option Hash32)
    (hok : checkCertVerified img cert oldRoot = .ok) :
    ValidCertHeader cert := by
  unfold checkCertVerified at hok
  split at hok
  · simp [fail] at hok
  · split at hok
    · simp [fail] at hok
    · rename_i _ hvalid
      simp only [Bool.not_eq_true'] at hvalid
      have hv : hdrValid cert.size (parseBsc1Hdr cert) = true := by
        cases hc : hdrValid cert.size (parseBsc1Hdr cert) with
        | false => rw [hc] at hvalid; simp at hvalid
        | true => rfl
      exact hdrValid_sound cert hv

end Bootstrap.Checker
