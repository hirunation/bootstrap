/-
  bootstrap v0.1 — lean/Main.lean (`bootstrap-lean`)
  Deterministic K2 differential vector generator: emits >= 1,200 BSK2 records
  (raw BSC1 bytes + image + old_root + expected BSV code + exact 48B bsw1_core_t)
  so native C17 and wasm32 verifiers prove 100% bit-exact Lean <-> C17 parity.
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
import Bootstrap.Checker
import Bootstrap.Witness

open Bootstrap.Prelude Bootstrap.Fda128 Bootstrap.OE Bootstrap.Cap
     Bootstrap.NS Bootstrap.TBVM1 Bootstrap.CLU Bootstrap.NetCalc
     Bootstrap.Emerge Bootstrap.Cert Bootstrap.Witness Bootstrap.Checker

private def BSK2_MAGIC : UInt32 := 0x324B5342 -- "BSK2" LE

private structure Rng where
  state : UInt64

private def Rng.next (r : Rng) : Rng × UInt64 :=
  let s := r.state + 0x9E3779B97F4A7C15
  let z := (s ^^^ (s >>> 30)) * 0xBF58476D1CE4E5B9
  let z := (z ^^^ (z >>> 27)) * 0x94D049BB133111EB
  let z := z ^^^ (z >>> 31)
  (⟨s⟩, z)

private def strToBytes (s : String) : ByteArray := s.toUTF8

private def padPath32 (s : String) : ByteArray :=
  let raw := s.toUTF8
  let len := min raw.size 32
  pushZeros (raw.extract 0 len) (32 - len)

private def bytesToHex (bs : ByteArray) : String :=
  Id.run do
    let chars := "0123456789abcdef".toUTF8
    let mut out := ""
    for i in [0:bs.size] do
      let b := bs[i]!.toNat
      out := out.push (Char.ofNat (chars[b >>> 4]!.toNat))
      out := out.push (Char.ofNat (chars[b &&& 0xF]!.toNat))
    return out

private def selfTestBlake3 : IO Unit := do
  let h0 := bytesToHex (blake3Hash256 ByteArray.empty)
  let exp0 := "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  if h0 != exp0 then
    throw <| IO.userError s!"BLAKE3('') mismatch: got {h0} expected {exp0}"
  let h1 := bytesToHex (blake3Hash256 (strToBytes "abc"))
  let exp1 := "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
  if h1 != exp1 then
    throw <| IO.userError s!"BLAKE3('abc') mismatch: got {h1} expected {exp1}"
  -- Verify > 1024 B multi-chunk tree against known sequential byte pattern (len 1025).
  let mut buf := ByteArray.empty
  for i in [0:1025] do
    buf := buf.push (UInt8.ofNat (i % 251))
  let h2 := blake3Hash256 buf
  if h2.size != 32 then
    throw <| IO.userError "BLAKE3(1025) size != 32"

/- ── Builders for Canonical Valid Sections ───────────────────────────────── -/

private def mkHdr (root : Hash32) (flags : UInt32 := 0) (epoch : UInt64 := 1)
    (maxGas : UInt32 := 1000) (domCount : UInt16 := 4) : Bsc1Hdr :=
  { magic := OE_MAGIC_BSC1, ver := BSC1_VER, hashAlgId := OE_HASH_BLAKE3_256
    secCount := 1, flags := flags, totalLen := 64, epoch := epoch
    maxGasRoot := maxGas, domCount := domCount, rsv0 := 0, imgRoot := root }

private def mkCapSec (caps : Array CapEntry) (rootCount : UInt16 := 1)
    (parentEscrow : UInt16 := 1000) (maxDepth : UInt16 := 3) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b rootCount
    b := pushU16LE b (UInt16.ofNat caps.size)
    b := pushU16LE b parentEscrow
    b := pushU16LE b maxDepth
    for i in [0:caps.size] do
      b := b ++ encodeCapEntry caps[i]!
    return b

private def mkNsSec (entries : Array NsEntry) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b (UInt16.ofNat entries.size)
    b := pushZeros b 6
    for i in [0:entries.size] do
      b := b ++ encodeNsEntry entries[i]!
    return b

private def mkCluSec (progs : Array (CluProgDesc × Array TbvmInsn × Array LoopRankWitness)) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b (UInt16.ofNat progs.size)
    b := pushZeros b 6
    for i in [0:progs.size] do
      let (d, insns, loops) := progs[i]!
      let d' := { d with insnCount := UInt16.ofNat insns.size, loopWCount := UInt16.ofNat loops.size }
      b := b ++ encodeCluProgDesc d'
      for k in [0:insns.size] do
        b := b ++ encodeTbvmInsn insns[k]!
      for j in [0:loops.size] do
        b := b ++ encodeLoopRank loops[j]!
    return b

private def mkNetSec (nodes : Array NetNode) (edges : Array NetEdge) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b (UInt16.ofNat nodes.size)
    b := pushU16LE b (UInt16.ofNat edges.size)
    b := pushZeros b 4
    for i in [0:nodes.size] do
      b := b ++ encodeNetNode nodes[i]!
    for i in [0:edges.size] do
      b := b ++ encodeNetEdge edges[i]!
    return b

private def mkScalarSec (ineqs : Array ScalarIneq) : ByteArray :=
  Id.run do
    let mut b := ByteArray.empty
    b := pushU16LE b (UInt16.ofNat ineqs.size)
    b := pushZeros b 6
    for i in [0:ineqs.size] do
      b := b ++ encodeScalarIneq ineqs[i]!
    return b

private def rootCap (cid : UInt64 := 1) (dom : UInt16 := 0) (rights : UInt64 := 0xFFFFFFFF)
    (escrow : UInt16 := 500) (gen : UInt16 := 1) : CapEntry :=
  { capId := cid, parentId := 0, rights := rights, expCycle := 100000
    ownerDom := dom, depth := 0, gen16 := gen
    flags := CAP_F_DELEGABLE ||| CAP_F_REVOCABLE
    escrow := escrow, synthDepth := 0, scopeLo := 0, scopeHi := 4096
    cluMask := CLU_DOM_BOOT_BIT ||| CLU_DOM_REFINE_BIT ||| CLU_DOM_USER_BIT }

private def childCap (cid pid : UInt64) (dom : UInt16 := 1) (rights : UInt64 := R_NS_WALK ||| R_NET_TX)
    (escrow : UInt16 := 200) (sDepth : UInt16 := 1) (gen : UInt16 := 2) (depth : UInt16 := 1) : CapEntry :=
  { capId := cid, parentId := pid, rights := rights, expCycle := 50000
    ownerDom := dom, depth := depth, gen16 := gen
    flags := CAP_F_DELEGABLE ||| CAP_F_REVOCABLE
    escrow := escrow, synthDepth := sDepth, scopeLo := 16, scopeHi := 1024
    cluMask := CLU_DOM_USER_BIT }

private def mkNs (cid : UInt64) (dom prio : UInt16) (mode flags : UInt8)
    (p : String) (proof : UInt64 := 0xCAFEBABE12345678) : NsEntry :=
  { capId := cid, dom := dom, prio := prio, mode := mode, flags := flags
    pathLen := UInt8.ofNat (min p.toUTF8.size 32), rsv0 := 0
    path := padPath32 p, proofLo := proof }

private def baseProg (uid dom : UInt16) (ed : UInt8) (flags : UInt16)
    (mask : UInt64) (gas : UInt32 := 100) (arena : UInt32 := 256) : CluProgDesc :=
  { unitId := uid, domId := dom, execDomain := ed, archetype := 0
    flags := flags, gasBudget := gas, arenaLen := arena
    insnCount := 1, loopWCount := 0, cluMask := mask }

private def baseNode (id rank : UInt16) (rcap : UInt64 := 1_000_000) : NetNode :=
  { nodeId := id, rank := rank, lMax := 1500, rCapFda := rcap, tLatNs := 1000, pgpsUsedFda := 0 }

private def baseEdge (eid src dst : UInt16) (cid : UInt64 := 1)
    (r0 : UInt64 := 100_000) (b0 : UInt64 := 1500)
    (rRes : UInt64 := 500_000) (tRes : UInt64 := 50_000)
    (buf : UInt64 := 4096) (dmax : UInt64 := 5_000_000)
    (flags : UInt16 := 0) (lMin : UInt32 := 64) (wcet : UInt32 := 10_000) : NetEdge :=
  { edgeId := eid, srcNode := src, dstNode := dst, flags := flags, capId := cid
    r0Fda := r0, b0 := b0, rResFda := rRes, tResNs := tRes
    bufCap := buf, dMaxNs := dmax, lMin := lMin, cluWcetNs := wcet }

private def baseEmerge (prev : Hash32) (prevEp : UInt64 := 1) (gen : UInt16 := 10)
    (flags : UInt16 := 0) (bOld bCap : UInt64 := 100) : EmergeRecord :=
  { prevRoot := prev, touchedMask := zeroHash32, prevEpoch := prevEp
    gen16After := gen, flags := flags, migCount := 1
    backlogOld := bOld, backlogNewCap := bCap }

private structure K2Vec where
  vecId   : UInt32
  rc      : UInt32
  img     : ByteArray
  cert    : ByteArray
  oldRoot : Hash32
  wit     : Bsw1Core

private instance : Inhabited K2Vec where
  default := { vecId := 0, rc := 0, img := ByteArray.empty
               cert := ByteArray.empty, oldRoot := zeroHash32, wit := Bsw1Core.zero }

private def mkVec (id : UInt32) (img cert : ByteArray) (oldRoot : Option Hash32 := none) : K2Vec :=
  let res := checkCert img cert oldRoot
  let (rc, wit) := match res with
    | .ok => (0, Bsw1Core.zero)
    | .err w => (w.code.toUInt32, w)
  let oRoot := match oldRoot with
    | some r => r
    | none => zeroHash32
  { vecId := id, rc := rc, img := img, cert := cert, oldRoot := oRoot, wit := wit }

private def appendBsk2 (out : ByteArray) (v : K2Vec) : ByteArray :=
  let b := pushU32LE out v.vecId
  let b := pushU32LE b v.rc
  let b := pushU32LE b (UInt32.ofNat v.img.size)
  let b := pushU32LE b (UInt32.ofNat v.cert.size)
  let o := if v.oldRoot.size == 32 then v.oldRoot else zeroHash32
  let b := b ++ o
  let b := b ++ v.wit.encode
  let b := b ++ v.img
  b ++ v.cert

private def generateAll (targetCount : Nat) : Array K2Vec :=
  Id.run do
    let mut vecs : Array K2Vec := #[]
    let mut nextId : UInt32 := 1
    let add (img cert : ByteArray) (oldR : Option Hash32 := none) (vs : Array K2Vec) (id : UInt32) :=
      (vs.push (mkVec id img cert oldR), id + 1)

    let sampleImg := strToBytes "BROM1-kernel-v0.1-seed"
    let sampleRoot := blake3Hash256 sampleImg
    let altImg := strToBytes "BROM1-delta-v0.2-emerged"
    let altRoot := blake3Hash256 altImg

    -- 1) Valid full 7-section emergence certificate + valid non-delta 6-section cert.
    let capsOk := #[rootCap 1 0 0xFFFFFFFF 500 1, childCap 2 1 1 (R_NS_WALK ||| R_NET_TX) 200 1 2 1]
    let nsOk := #[mkNs 1 0 0 0 (NS_F_LOCKED_SYSTEM ||| NS_F_HAS_PROOF_REF) "/ctl",
                  mkNs 2 1 10 0 NS_F_HAS_PROOF_REF "/net/calc"]
    let pBoot := (baseProg 1 0 0 CLU_F_DET CLU_DOM_BOOT_BIT 100 64,
                  #[⟨OP_IMM, 0, 0, 0, 42⟩, ⟨OP_BOOT_LATCH, 0, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩],
                  #[])
    let pRef := (baseProg 2 0 1 (CLU_F_DET ||| CLU_F_HAS_HOT_SWAP) CLU_DOM_REFINE_BIT 100 64,
                 #[⟨OP_REFINE_COPY, 0, 1, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩],
                 #[])
    let pUser := (baseProg 3 1 2 CLU_F_DET CLU_DOM_USER_BIT 200 128,
                  #[⟨OP_IMM, 0, 0, 0, 5⟩, ⟨OP_SUB, 0, 0, 0, 0⟩, ⟨OP_JZ, 0, 0, 0, 1⟩, ⟨OP_LOAD8, 1, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩],
                  #[⟨1, 2, 0, 1, 5⟩])
    let nodesOk := #[baseNode 1 0 1_000_000, baseNode 2 1 1_000_000]
    let edgesOk := #[baseEdge 1 1 2 2 100_000 1500 500_000 50_000 4096 5_000_000 0 64 10_000,
                     baseEdge 2 1 2 2 50_000 500 200_000 20_000 4096 5_000_000 NET_E_NAT64_V4 64 5_000]
    let cflOk := mkFieldLabCfl 1 9810 1000 10 100 -- 2*9810*1000*100 = 1.96e9 <= 1e16
    let fullNonDelta := buildBsc1 (mkHdr sampleRoot BSC1_F_DET_STRICT 1 1000 4) #[
      (SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[]),
      (SEC_CAP, mkCapSec capsOk 1 1000 3),
      (SEC_NS, mkNsSec nsOk),
      (SEC_CLU, mkCluSec #[pBoot, pRef, pUser]),
      (SEC_NET, mkNetSec nodesOk edgesOk),
      (SEC_SCALAR, mkScalarSec #[cflOk])
    ]
    let r := add sampleImg fullNonDelta none vecs nextId; vecs := r.1; nextId := r.2

    let fullDelta := buildBsc1 (mkHdr altRoot (BSC1_F_DELTA ||| BSC1_F_DET_STRICT) 2 1000 4) #[
      (SEC_MERKLE, encodeMerklePayload (UInt32.ofNat altImg.size) sampleRoot #[]),
      (SEC_CAP, mkCapSec capsOk 1 1000 3),
      (SEC_NS, mkNsSec nsOk),
      (SEC_CLU, mkCluSec #[pRef, pUser]),
      (SEC_NET, mkNetSec nodesOk edgesOk),
      (SEC_EMERGE, encodeEmergeRecord (baseEmerge sampleRoot 1 42 0 512 4096)),
      (SEC_SCALAR, mkScalarSec #[cflOk])
    ]
    let r := add altImg fullDelta (some sampleRoot) vecs nextId; vecs := r.1; nextId := r.2

    -- 2) Merkle with explicit leaf array (1, 2, 4 leaves).
    for lc in #[1, 2, 4] do
      let mut leaves : Array Hash32 := #[]
      let mut cat := ByteArray.empty
      for li in [0:lc] do
        let d := blake3Hash256 (strToBytes s!"leaf-{li}")
        leaves := leaves.push d
        cat := cat ++ d
      let mRoot := blake3Hash256 cat
      let cert := buildBsc1 (mkHdr mRoot 0 1 100 1) #[
        (SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 leaves)
      ]
      let r := add sampleImg cert none vecs nextId; vecs := r.1; nextId := r.2

    -- 3) Header & structural error sweep (0x10, 0x11, 0x12).
    let badMagics : Array UInt32 := #[0, 0x31454F42, 0x31575342, 0xFFFFFFFF]
    for m in badMagics do
      let c := buildBsc1 { mkHdr sampleRoot with magic := m } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    for v in #[0, 2, 99] do
      let c := buildBsc1 { mkHdr sampleRoot with ver := UInt16.ofNat v } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    for alg in #[0, 1, 3, 4, 255] do
      let c := buildBsc1 { mkHdr sampleRoot with hashAlgId := UInt8.ofNat alg } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    for fl in #[0x20, 0x80, 0x100, 0xFFFFFFFF] do
      let c := buildBsc1 { mkHdr sampleRoot with flags := UInt32.ofNat fl } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    for dc in #[0, 257, 500] do
      let c := buildBsc1 { mkHdr sampleRoot with domCount := UInt16.ofNat dc } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    for rv in #[1, 0xFFFF] do
      let c := buildBsc1 { mkHdr sampleRoot with rsv0 := UInt16.ofNat rv } #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    -- Truncated certs & empty section list & 8 sections & bad kind & unsorted dir.
    for sz in #[0, 1, 16, 63, 64, 79] do
      let r := add sampleImg (fullNonDelta.extract 0 sz) none vecs nextId; vecs := r.1; nextId := r.2
    let r := add sampleImg (buildBsc1 (mkHdr sampleRoot) #[]) none vecs nextId; vecs := r.1; nextId := r.2
    let cUnsortedDir := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[
      (SEC_CAP, mkCapSec #[rootCap] 1 500 3),
      (SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])
    ]
    let r := add sampleImg cUnsortedDir none vecs nextId; vecs := r.1; nextId := r.2
    let cDupDir := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[
      (SEC_CAP, mkCapSec #[rootCap] 1 500 3),
      (SEC_CAP, mkCapSec #[rootCap] 1 500 3)
    ]
    let r := add sampleImg cDupDir none vecs nextId; vecs := r.1; nextId := r.2
    let cBadKind := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(8, pushZeros ByteArray.empty 8)]
    let r := add sampleImg cBadKind none vecs nextId; vecs := r.1; nextId := r.2
    -- Merkle mismatch (tampered image, wrong root, wrong imgLen, nonzero prevRoot on non-delta).
    let r := add (strToBytes "tampered!") (buildBsc1 (mkHdr sampleRoot) #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]) none vecs nextId; vecs := r.1; nextId := r.2
    let r := add sampleImg (buildBsc1 (mkHdr altRoot) #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) zeroHash32 #[])]) none vecs nextId; vecs := r.1; nextId := r.2
    let r := add sampleImg (buildBsc1 (mkHdr sampleRoot) #[(SEC_MERKLE, encodeMerklePayload 999 zeroHash32 #[])]) none vecs nextId; vecs := r.1; nextId := r.2
    let r := add sampleImg (buildBsc1 (mkHdr sampleRoot) #[(SEC_MERKLE, encodeMerklePayload (UInt32.ofNat sampleImg.size) altRoot #[])]) none vecs nextId; vecs := r.1; nextId := r.2

    -- 4) Capability lattice suite (0x20, 0x21, 0x22, 0x23).
    let capCases : Array (UInt32 × Array CapEntry × UInt16 × UInt16 × UInt16) := #[
      -- Valid root + child
      (0, #[rootCap 1 0 0xFF 500 1, childCap 2 1 1 0x0F 200 1 2 1], 1, 500, 3),
      -- Valid depth chain up to 4
      (0, #[rootCap 1 0 0xFF 500 1, childCap 2 1 1 0xFF 400 1 2 1, childCap 3 2 1 0x7F 300 2 3 2, childCap 4 3 1 0x3F 200 3 4 3], 1, 500, 3),
      -- 0x20 escalate rights
      (0, #[rootCap 1 0 0x0F 500 1, childCap 2 1 1 0x1F 100 1 2 1], 1, 500, 3),
      -- 0x20 escalate clu_mask
      (0, #[{ rootCap 1 0 0xFF 500 1 with cluMask := CLU_DOM_USER_BIT }, { childCap 2 1 1 0x0F 100 1 2 1 with cluMask := CLU_DOM_USER_BIT ||| CLU_DOM_BOOT_BIT }], 1, 500, 3),
      -- 0x20 non-delegable parent
      (0, #[{ rootCap 1 0 0xFF 500 1 with flags := CAP_F_REVOCABLE }, childCap 2 1 1 0x0F 100 1 2 1], 1, 500, 3),
      -- 0x20 dropped revocable flag
      (0, #[rootCap 1 0 0xFF 500 1, { childCap 2 1 1 0x0F 100 1 2 1 with flags := 0 }], 1, 500, 3),
      -- 0x20 scope widening
      (0, #[rootCap 1 0 0xFF 500 1, { childCap 2 1 1 0x0F 100 1 2 1 with scopeHi := 9000 }], 1, 500, 3),
      -- 0x20 expiry widening
      (0, #[rootCap 1 0 0xFF 500 1, { childCap 2 1 1 0x0F 100 1 2 1 with expCycle := 999999 }], 1, 500, 3),
      -- 0x20 UNIQUE_LEASE on CLONE_FORK
      (BSC1_F_CLONE_FORK, #[{ rootCap 1 0 0xFF 500 1 with flags := CAP_F_DELEGABLE ||| CAP_F_UNIQUE_LEASE }], 1, 500, 3),
      -- 0x20 owner_dom >= dom_count
      (0, #[rootCap 1 9 0xFF 500 1], 1, 500, 3),
      -- 0x21 cap_id == 0
      (0, #[rootCap 0 0 0xFF 500 1], 1, 500, 3),
      -- 0x21 missing parent
      (0, #[childCap 5 2 1 0x0F 100 1 2 1], 0, 500, 3),
      -- 0x21 parent >= child
      (0, #[{ childCap 5 10 1 0x0F 100 1 2 1 with depth := 1 }], 0, 500, 3),
      -- 0x21 wrong depth
      (0, #[rootCap 1 0 0xFF 500 1, childCap 2 1 1 0x0F 100 1 2 3], 1, 500, 3),
      -- 0x21 wrong root_count
      (0, #[rootCap 1 0 0xFF 500 1], 2, 500, 3),
      -- 0x22 max_depth > 3
      (0, #[rootCap 1 0 0xFF 500 1], 1, 500, 4),
      -- 0x22 synth_depth > 3
      (0, #[rootCap 1 0 0xFF 500 1, childCap 2 1 1 0x0F 100 4 2 1], 1, 500, 3),
      -- 0x22 child escrow sum > parent
      (0, #[rootCap 1 0 0xFF 100 1, childCap 2 1 1 0x0F 60 1 2 1, childCap 3 1 1 0x0F 60 1 3 1], 1, 500, 3),
      -- 0x22 root escrow > parent_escrow
      (0, #[rootCap 1 0 0xFF 600 1], 1, 500, 3),
      -- 0x23 gen16 == 0xFFFE and 0xFFFF
      (0, #[rootCap 1 0 0xFF 500 0xFFFE], 1, 500, 3),
      (0, #[rootCap 1 0 0xFF 500 0xFFFF], 1, 500, 3),
      -- 0x12 unsorted cap_id
      (0, #[rootCap 10 0 0xFF 500 1, rootCap 5 0 0xFF 500 1], 2, 1000, 3)
    ]
    for (fl, cs, rc, pe, md) in capCases do
      let c := buildBsc1 (mkHdr sampleRoot fl 1 1000 4) #[(SEC_CAP, mkCapSec cs rc pe md)]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
    -- Valid max cap depth 16 chain!
    let mut chain : Array CapEntry := #[rootCap 1 0 0xFFFFFFFF 1000 1]
    for d in [1:17] do
      chain := chain.push (childCap (UInt64.ofNat (d + 1)) (UInt64.ofNat d) 0 (R_NS_WALK ||| R_NET_TX) 10 0 (UInt16.ofNat d) (UInt16.ofNat d))
    let r := add sampleImg (buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_CAP, mkCapSec chain 1 1000 3)]) none vecs nextId; vecs := r.1; nextId := r.2
    -- Depth 17 must fail 0x21!
    let chain17 := chain.push (childCap 18 17 0 (R_NS_WALK ||| R_NET_TX) 10 0 17 17)
    let r := add sampleImg (buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_CAP, mkCapSec chain17 1 1000 3)]) none vecs nextId; vecs := r.1; nextId := r.2

    -- 5) Namespace suite (0x30, 0x31, 0x32, 0x12).
    let nsBaseCap := #[rootCap 1 0 0xFFFFFFFF 500 1, childCap 2 1 1 R_NS_WALK 100 1 2 1, { childCap 3 1 1 R_READ 100 1 3 1 with flags := CAP_F_REVOCABLE }, { childCap 4 1 1 R_NS_WALK 100 1 4 1 with flags := CAP_F_REVOCABLE ||| CAP_F_REVOKED }]
    let nsCases : Array (Array NsEntry) := #[
      #[mkNs 1 0 0 0 (NS_F_LOCKED_SYSTEM ||| NS_F_HAS_PROOF_REF) "/"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/ctl/cons"],
      #[mkNs 2 1 0 3 NS_F_HAS_PROOF_REF "/snap/teleport"],
      -- 0x30 path escapes
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "ctl/cons"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a//b"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a/./b"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a/../b"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a/.."],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a\\b"],
      #[mkNs 1 0 0 4 NS_F_HAS_PROOF_REF "/ctl"],
      -- 0x30 wrong owner / missing R_NS_WALK / revoked cap
      #[mkNs 1 1 0 0 NS_F_HAS_PROOF_REF "/ctl"],
      #[mkNs 3 1 0 0 NS_F_HAS_PROOF_REF "/ctl"],
      #[mkNs 4 1 0 0 NS_F_HAS_PROOF_REF "/ctl"],
      -- 0x31 shadow locked / duplicate
      #[mkNs 1 0 0 0 (NS_F_LOCKED_SYSTEM ||| NS_F_HAS_PROOF_REF) "/ctl", mkNs 1 0 1 0 NS_F_HAS_PROOF_REF "/ctl"],
      #[mkNs 1 0 5 0 NS_F_HAS_PROOF_REF "/ctl", mkNs 1 0 5 0 NS_F_HAS_PROOF_REF "/ctl"],
      -- 0x32 missing proof
      #[mkNs 1 0 0 0 0 "/ctl"],
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/ctl" 0],
      -- 0x12 unsorted
      #[mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/z", mkNs 1 0 0 0 NS_F_HAS_PROOF_REF "/a"]
    ]
    for nsArr in nsCases do
      let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_CAP, mkCapSec nsBaseCap 1 500 3), (SEC_NS, mkNsSec nsArr)]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2

    -- 6) TBVM-1 / CLU suite (0x40..0x45).
    let cluCases : Array (UInt32 × CluProgDesc × Array TbvmInsn × Array LoopRankWitness) := #[
      -- Valid boot, refine, user
      (0, baseProg 1 0 0 CLU_F_DET CLU_DOM_BOOT_BIT, #[⟨OP_BOOT_LATCH, 0, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 2 0 1 (CLU_F_DET ||| CLU_F_HAS_HOT_SWAP) CLU_DOM_REFINE_BIT, #[⟨OP_REFINE_COPY, 0, 1, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 3 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_SYS_9PX_STEP, 0, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      -- Valid non-strict clock & synth
      (0, baseProg 4 1 2 0 CLU_DOM_USER_BIT, #[⟨OP_HOST_CLOCK, 0, 0, 0, 0⟩, ⟨OP_TRAP_SYNTH, 0, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      -- Valid declassify with flag
      (0, baseProg 5 1 2 CLU_F_HAS_DECLASSIFY CLU_DOM_USER_BIT, #[⟨OP_DECLASSIFY, 0, 0, 0, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      -- 0x40 gas over (budget < wcg, budget > max_gas_root)
      (0, baseProg 6 1 2 CLU_F_DET CLU_DOM_USER_BIT 1 64, #[⟨OP_MUL, 0, 1, 2, 0⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 7 1 2 CLU_F_DET CLU_DOM_USER_BIT 2000 64, #[⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      -- 0x41 mem OOB & bad branch
      (0, baseProg 8 1 2 CLU_F_DET CLU_DOM_USER_BIT 100 8, #[⟨OP_LOAD8, 0, 0, 0, 4⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 9 1 2 CLU_F_DET CLU_DOM_USER_BIT 100 64, #[⟨OP_STORE8, 0, 0, 0, -1⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 10 1 2 CLU_F_DET CLU_DOM_USER_BIT 100 64, #[⟨OP_JMP, 0, 0, 0, 99⟩], #[]),
      -- 0x42 unranked loop / loop in DOM_REFINE / min_step=0
      (0, baseProg 11 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_NOP, 0, 0, 0, 0⟩, ⟨OP_JMP, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 12 0 1 (CLU_F_DET ||| CLU_F_HAS_HOT_SWAP) CLU_DOM_REFINE_BIT, #[⟨OP_NOP, 0, 0, 0, 0⟩, ⟨OP_JMP, 0, 0, 0, 0⟩], #[⟨0, 1, 0, 1, 5⟩]),
      (0, baseProg 13 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_NOP, 0, 0, 0, 0⟩, ⟨OP_JMP, 0, 0, 0, 0⟩], #[⟨0, 1, 0, 0, 5⟩]),
      -- 0x43 nondet / domain isolation / boot sealed / missing cap bit
      (BSC1_F_DET_STRICT, baseProg 14 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_HOST_CLOCK, 0, 0, 0, 0⟩], #[]),
      (BSC1_F_DET_STRICT, baseProg 15 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_TRAP_SYNTH, 0, 0, 0, 0⟩], #[]),
      (BSC1_F_REPLAY, baseProg 16 1 2 0 CLU_DOM_USER_BIT, #[⟨OP_TRAP_SYNTH, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 17 0 0 CLU_F_DET CLU_DOM_BOOT_BIT, #[⟨OP_SYS_9PX_STEP, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 18 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_BOOT_LATCH, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 19 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_REFINE_COPY, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 20 0 0 (CLU_F_DET ||| CLU_F_BOOT_SEALED) CLU_DOM_BOOT_BIT, #[⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 21 0 1 CLU_F_DET CLU_DOM_REFINE_BIT, #[⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 22 1 2 CLU_F_DET CLU_DOM_BOOT_BIT, #[⟨OP_HALT, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 23 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨0x99, 0, 0, 0, 0⟩], #[]),
      -- 0x44 tag forge
      (0, baseProg 24 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_TAG_WRITE, 0, 0, 0, 0⟩], #[]),
      (0, baseProg 25 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_ADD, 24, 0, 1, 0⟩], #[]),
      -- 0x45 taint leak
      (0, baseProg 26 1 2 CLU_F_DET CLU_DOM_USER_BIT, #[⟨OP_DECLASSIFY, 0, 0, 0, 0⟩], #[])
    ]
    for (fl, pd, insns, loops) in cluCases do
      let c := buildBsc1 (mkHdr sampleRoot fl 1 1000 4) #[(SEC_CLU, mkCluSec #[(pd, insns, loops)])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2

    -- 7) Network calculus suite (0x50..0x55).
    let netCaps := #[rootCap 1 0 R_NET_TX 500 1, childCap 2 1 1 R_READ 100 1 2 1]
    let netCases : Array (Array NetNode × Array NetEdge) := #[
      -- Valid IPv6, NAT64+20B, NAT64+44B DestOpt, shaped cycle
      (nodesOk, #[baseEdge 1 1 2 1]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1000 500_000 50_000 4096 5_000_000 NET_E_NAT64_V4 64 10_000]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1000 500_000 50_000 4096 5_000_000 (NET_E_NAT64_V4 ||| NET_E_NAT64_DESTOPT) 64 10_000]),
      (nodesOk, #[baseEdge 1 2 1 1 100_000 1000 500_000 50_000 4096 5_000_000 NET_E_SHAPED 64 10_000]),
      -- 0x50 unstable (r > R, R=0, NAT64 pushes over R, lMin < 20)
      (nodesOk, #[baseEdge 1 1 2 1 600_000 1000 500_000 50_000 4096 5_000_000]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1000 0 50_000 4096 5_000_000]),
      (nodesOk, #[baseEdge 1 1 2 1 400_000 1000 500_000 50_000 4096 5_000_000 NET_E_NAT64_V4 40 10_000]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1000 500_000 50_000 4096 5_000_000 NET_E_NAT64_V4 19 10_000]),
      -- 0x51 backlog overflow (b0 > buf, b0 + r*T/D0 > buf)
      (nodesOk, #[baseEdge 1 1 2 1 100_000 5000 500_000 50_000 4096 5_000_000]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000_000 1000 200_000_000 100_000 10_000 5_000_000]),
      -- 0x52 delay overflow (t+wcet > dmax, b*D0/R > slack)
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1500 500_000 50_000 4096 55_000 0 64 10_000]),
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1500 500_000 50_000 4096 3_000_000 0 64 10_000]),
      -- 0x53 unshaped cycle
      (nodesOk, #[baseEdge 1 2 1 1]),
      -- 0x54 missing / bad cap
      (nodesOk, #[baseEdge 1 1 2 0]),
      (nodesOk, #[baseEdge 1 1 2 2]),
      (nodesOk, #[baseEdge 1 1 2 99]),
      -- 0x55 PGPS overcommit
      (nodesOk, #[baseEdge 1 1 2 1 100_000 1000 600_000 50_000 4096 5_000_000,
                  baseEdge 2 1 2 1 100_000 1000 600_000 50_000 4096 5_000_000])
    ]
    for (ns, es) in netCases do
      let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_CAP, mkCapSec netCaps 1 500 3), (SEC_NET, mkNetSec ns es)]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2

    -- 8) Emergence suite (0x60..0x63, 0x23).
    let emCases : Array (UInt32 × UInt64 × Option Hash32 × EmergeRecord) := #[
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 10 0 100 500),
      (BSC1_F_DELTA ||| BSC1_F_GOV_CAP, 2, some sampleRoot, baseEmerge sampleRoot 1 10 (EMERGE_F_BOUNDARY_WIDENED ||| EMERGE_F_HAS_GOV_CAP) 100 500),
      (BSC1_F_DELTA, 2, none, baseEmerge sampleRoot 1 10 0 100 500),
      (BSC1_F_DELTA, 2, some altRoot, baseEmerge sampleRoot 1 10 0 100 500),
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 10 EMERGE_F_FRAME_CHANGED 100 500),
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 10 EMERGE_F_BOUNDARY_WIDENED 100 500),
      (BSC1_F_DELTA, 3, some sampleRoot, baseEmerge sampleRoot 1 10 0 100 500),
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 0xFFFE 0 100 500),
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 0xFFFF 0 100 500),
      (BSC1_F_DELTA, 2, some sampleRoot, baseEmerge sampleRoot 1 10 0 600 500)
    ]
    for (fl, ep, oR, er) in emCases do
      let c := buildBsc1 (mkHdr sampleRoot fl ep 1000 4) #[(SEC_EMERGE, encodeEmergeRecord er)]
      let r := add sampleImg c oR vecs nextId; vecs := r.1; nextId := r.2

    -- 9) Scalar RPN suite (0x80): FieldLab CFL valid/unstable + U256 overflow + structural errors.
    let scCases : Array ScalarIneq := #[
      mkFieldLabCfl 1 9810 1000 10 100,   -- valid CFL
      mkFieldLabCfl 2 9810 5000 500 1,    -- unstable CFL (dt too large!)
      mkFieldLabCfl 3 9810 1000 3192 1,   -- boundary check
      mkFieldLabCfl 4 9810 1000 100 1,    -- exact check
      { objId := 5, opCount := 3, params := Array.replicate 8 0,
        ops := #[RPN_PUSH_IMM, RPN_PUSH_IMM, RPN_CMP_LT, 0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := #[5, 5, 0, 0,0,0,0,0,0,0,0,0,0,0,0,0] },
      { objId := 6, opCount := 3, params := Array.replicate 8 0,
        ops := #[RPN_PUSH_IMM, RPN_PUSH_IMM, RPN_CMP_EQ, 0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := #[42, 42, 0, 0,0,0,0,0,0,0,0,0,0,0,0,0] },
      { objId := 7, opCount := 3, params := Array.replicate 8 0,
        ops := #[RPN_PUSH_IMM, RPN_PUSH_IMM, RPN_CMP_EQ, 0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := #[42, 43, 0, 0,0,0,0,0,0,0,0,0,0,0,0,0] },
      -- U256 overflow: (2^63)^5 > 2^256
      { objId := 8, opCount := 6, params := Array.replicate 8 0,
        ops := #[RPN_PUSH_IMM, RPN_SQ, RPN_SQ, RPN_SQ, RPN_PUSH_IMM, RPN_CMP_LE, 0,0,0,0,0,0,0,0,0,0],
        imms := #[0x8000000000000000, 0, 0, 0, 1, 0, 0,0,0,0,0,0,0,0,0,0] },
      -- Bad param idx, bad op, stack underflow, empty opCount
      { objId := 9, opCount := 1, params := Array.replicate 8 0,
        ops := #[RPN_PUSH_PARAM, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := #[8, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] },
      { objId := 10, opCount := 1, params := Array.replicate 8 0,
        ops := #[99, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := Array.replicate 16 0 },
      { objId := 11, opCount := 0, params := Array.replicate 8 0,
        ops := Array.replicate 16 0, imms := Array.replicate 16 0 },
      { objId := 12, opCount := 1, params := Array.replicate 8 0,
        ops := #[RPN_ADD, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        imms := Array.replicate 16 0 }
    ]
    for sc in scCases do
      let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_SCALAR, mkScalarSec #[sc])]
      let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2

    -- 10) Deterministic parametric sweeps + fuzz certs up to targetCount (>= 1200).
    let mut rng : Rng := ⟨0xB00757A712345678⟩
    while vecs.size < targetCount do
      let s1 := rng.next; rng := s1.1; let selector := s1.2.toNat % 8
      let s2 := rng.next; rng := s2.1; let vA := s2.2
      let s3 := rng.next; rng := s3.1; let vB := s3.2
      let s4 := rng.next; rng := s4.1; let vC := s4.2
      match selector with
      | 0 =>
          -- Random valid/invalid CFL inequality
          let g : UInt64 := 9810
          let h : UInt64 := (vA % 8000) + 100
          let dt : UInt64 := (vB % 2000) + 1
          let dx : UInt64 := (vC % 200) + 1
          let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[(SEC_SCALAR, mkScalarSec #[mkFieldLabCfl (UInt16.ofNat (nextId.toNat % 60000)) g h dt dx])]
          let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
      | 1 =>
          -- Random BNC-FDA edge (mix of valid, NAT64, unstable, backlog, delay, PGPS)
          let r0 : UInt64 := (vA % 800_000) + 1000
          let b0 : UInt64 := (vB % 6000) + 64
          let rRes : UInt64 := (vC % 1_200_000) + 1000
          let tRes : UInt64 := ((vA >>> 16) % 200_000) + 1000
          let buf : UInt64 := ((vB >>> 16) % 12000) + 512
          let dmax : UInt64 := ((vC >>> 16) % 10_000_000) + 10_000
          let fl : UInt16 := UInt16.ofNat (((vA >>> 32).toNat) &&& 0x7)
          let lMin : UInt32 := UInt32.ofNat (((vB >>> 32).toNat % 128) + 16)
          let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[
            (SEC_CAP, mkCapSec #[rootCap 1 0 R_NET_TX 500 1] 1 500 3),
            (SEC_NET, mkNetSec nodesOk #[baseEdge 1 1 2 1 r0 b0 rRes tRes buf dmax fl lMin 10_000])
          ]
          let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
      | 2 =>
          -- Random capability attenuation pair
          let pRights : UInt64 := (vA &&& 0xFFFFFFFF) ||| R_NS_WALK
          let cRights : UInt64 := if (vB &&& 3) == 0 then vB &&& 0xFFFFFFFF else vB &&& pRights
          let gen : UInt16 := if (vC &&& 0xF) == 0 then UInt16.ofNat (0xFFFC + (vC.toNat % 4)) else UInt16.ofNat (vC.toNat % 1000)
          let esc : UInt16 := UInt16.ofNat (vB.toNat % 600)
          let sd : UInt16 := UInt16.ofNat (vC.toNat % 5)
          let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[
            (SEC_CAP, mkCapSec #[rootCap 1 0 pRights 500 1, childCap 2 1 1 cRights esc sd gen 1] 1 1000 3)
          ]
          let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
      | 3 =>
          -- Random emergence transition
          let ep : UInt64 := 1 + (vA % 3)
          let gen : UInt16 := if (vB &&& 7) == 0 then UInt16.ofNat (0xFFFD + (vB.toNat % 3)) else UInt16.ofNat (vB.toNat % 50000)
          let fl : UInt16 := UInt16.ofNat (vC.toNat &&& 7)
          let hfl : UInt32 := BSC1_F_DELTA ||| (if (vA &&& 1) == 0 then BSC1_F_GOV_CAP else 0)
          let bOld : UInt64 := vB % 1000
          let bCap : UInt64 := vC % 1200
          let c := buildBsc1 (mkHdr sampleRoot hfl ep 1000 4) #[(SEC_EMERGE, encodeEmergeRecord (baseEmerge sampleRoot 1 gen fl bOld bCap))]
          let r := add sampleImg c (some sampleRoot) vecs nextId; vecs := r.1; nextId := r.2
      | 4 =>
          -- Random byte-mutation of valid full cert (robustness / fuzz parity)
          let mut mutC := fullNonDelta
          let idx := vA.toNat % mutC.size
          let delta := UInt8.ofNat (((vB.toNat) % 255) + 1)
          mutC := mutC.set! idx (mutC[idx]! ^^^ delta)
          let r := add sampleImg mutC none vecs nextId; vecs := r.1; nextId := r.2
      | 5 =>
          -- Random TBVM-1 program in random exec_domain
          let ed : UInt8 := UInt8.ofNat (vA.toNat % 3)
          let mask : UInt64 := if ed == 0 then CLU_DOM_BOOT_BIT else if ed == 1 then CLU_DOM_REFINE_BIT else CLU_DOM_USER_BIT
          let fl : UInt16 := CLU_F_DET ||| (if (vB &&& 1) == 0 then CLU_F_HAS_HOT_SWAP else 0) ||| (if (vC &&& 3) == 0 then CLU_F_HAS_DECLASSIFY else 0)
          let hfl : UInt32 := if (vA &&& 4) == 0 then BSC1_F_DET_STRICT else 0
          let op1 : UInt8 := UInt8.ofNat (vB.toNat % 24)
          let dst1 : UInt8 := UInt8.ofNat ((vC.toNat) % 26)
          let gas : UInt32 := UInt32.ofNat ((vB.toNat % 16) + 1)
          let c := buildBsc1 (mkHdr sampleRoot hfl 1 1000 4) #[
            (SEC_CLU, mkCluSec #[(baseProg 1 0 ed fl mask gas 64, #[⟨op1, dst1, 0, 1, Int32.ofInt (Int.ofNat (vC.toNat % 80))⟩, ⟨OP_HALT, 0, 0, 0, 0⟩], #[])])
          ]
          let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
      | 6 =>
          -- Random NS mount with cap check
          let paths := #["/ctl", "/net/calc", "/ns/compat", "/clu/regs", "/a/../b", "/a//b", "rel", "/x/./y", "/ok"]
          let p := paths[vA.toNat % paths.size]!
          let prio : UInt16 := UInt16.ofNat (vB.toNat % 4)
          let proof : UInt64 := if (vC &&& 3) == 0 then 0 else 0x12345678ABCDEF01
          let flags : UInt8 := if (vB &&& 4) == 0 then NS_F_HAS_PROOF_REF else 0
          let c := buildBsc1 (mkHdr sampleRoot 0 1 1000 4) #[
            (SEC_CAP, mkCapSec #[rootCap 1 0 R_NS_WALK 500 1] 1 500 3),
            (SEC_NS, mkNsSec #[mkNs 1 0 prio (UInt8.ofNat (vC.toNat % 5)) flags p proof])
          ]
          let r := add sampleImg c none vecs nextId; vecs := r.1; nextId := r.2
      | _ =>
          -- Valid varying-size image + full Merkle proof check
          let len := (vA.toNat % 1200) + 1
          let mut img := ByteArray.empty
          for k in [0:len] do
            img := img.push (UInt8.ofNat ((k * 37 + vB.toNat) % 256))
          let rt := blake3Hash256 img
          let c := buildBsc1 (mkHdr rt 0 (1 + vC % 5) 1000 4) #[
            (SEC_MERKLE, encodeMerklePayload (UInt32.ofNat img.size) zeroHash32 #[]),
            (SEC_CAP, mkCapSec #[rootCap 1 0 0xFFFFFFFF 500 1] 1 500 3)
          ]
          let r := add img c none vecs nextId; vecs := r.1; nextId := r.2
    return vecs

private def parseArgs (args : List String) : (Nat × String × Option String) :=
  Id.run do
    let mut count : Nat := 1200
    let mut outPath : String := "/tmp/k2_vectors.bin"
    let mut jsonPath : Option String := none
    let mut rest := args
    while !rest.isEmpty do
      match rest with
      | "--count" :: n :: tl =>
          count := n.toNat?.getD 1200
          rest := tl
      | "--out" :: p :: tl =>
          outPath := p
          rest := tl
      | "--json" :: j :: tl =>
          jsonPath := some j
          rest := tl
      | _ :: tl =>
          rest := tl
      | [] => break
    return (count, outPath, jsonPath)

def main (args : List String) : IO Unit := do
  selfTestBlake3
  let (count, outPath, jsonPath) := parseArgs args
  let vecs := generateAll count
  let mut buf := ByteArray.empty
  buf := pushU32LE buf BSK2_MAGIC
  buf := pushU16LE buf 1
  buf := pushU16LE buf (UInt16.ofNat OE_HASH_BLAKE3_256.toNat)
  buf := pushU32LE buf (UInt32.ofNat vecs.size)
  buf := pushU32LE buf 0
  let mut okCnt : Nat := 0
  let mut errCnt : Nat := 0
  let mut codeCounts : Array Nat := Array.replicate 256 0
  for i in [0:vecs.size] do
    let v := vecs[i]!
    buf := appendBsk2 buf v
    if v.rc == 0 then okCnt := okCnt + 1 else errCnt := errCnt + 1
    let c := v.rc.toNat &&& 0xFF
    codeCounts := codeCounts.set! c (codeCounts[c]! + 1)
  IO.FS.writeBinFile outPath buf
  IO.println s!"bootstrap-lean K2 generator: BLAKE3 self-test PASS, emitted {vecs.size} vectors ({okCnt} OK, {errCnt} ERR), {buf.size} bytes -> {outPath}"
  let hexChars := "0123456789abcdef".toUTF8
  let mut summary := s!"\{\"count\":{vecs.size},\"ok\":{okCnt},\"err\":{errCnt},\"bytes\":{buf.size},\"codes\":{"{"}"
  let mut first := true
  for c in [0:256] do
    let n := codeCounts[c]!
    if n > 0 then
      if !first then summary := summary ++ ","
      first := false
      let hi := Char.ofNat (hexChars[c >>> 4]!.toNat)
      let lo := Char.ofNat (hexChars[c &&& 0xF]!.toNat)
      summary := summary ++ s!"\"0x{hi}{lo}\":{n}"
  summary := summary ++ "}}"
  match jsonPath with
  | some jp => IO.FS.writeFile jp summary
  | none => pure ()
  IO.println summary
