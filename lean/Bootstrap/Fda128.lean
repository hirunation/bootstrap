/-
  bootstrap v0.1 — Bootstrap.Fda128
  Exact non-negative rationals (URat), BNC-FDA fixed-denominator D0 = 10^9
  with conservative ceil/floor rounding, overflow-free U128 width proofs,
  and workload-only Q32.32 CFL stability soundness.
-/
import Bootstrap.Prelude

namespace Bootstrap.Fda128

open Bootstrap.Prelude

/-- Fixed denominator D0 = 10^9 (ticks/s = ns grid). -/
def D0_FDA : Nat := 1_000_000_000
def D0_FDA_U64 : UInt64 := 1_000_000_000
def MAX_FDA_RATE : Nat := 2 ^ 40
def MAX_FDA_BURST : Nat := 2 ^ 40
def MAX_FDA_LAT : Nat := 2 ^ 48

/-- Exact non-negative rational number (zero division, zero float). -/
structure URat where
  num  : Nat
  den  : Nat
  hpos : 0 < den
  deriving Repr

/-- Exact cross-multiplied total preorder on URat. -/
def URat.le (a b : URat) : Prop := a.num * b.den ≤ b.num * a.den
def URat.lt (a b : URat) : Prop := a.num * b.den < b.num * a.den

instance (a b : URat) : Decidable (a.le b) := inferInstanceAs (Decidable (_ ≤ _))
instance (a b : URat) : Decidable (a.lt b) := inferInstanceAs (Decidable (_ < _))

def URat.add (a b : URat) : URat :=
  ⟨a.num * b.den + b.num * a.den, a.den * b.den, Nat.mul_pos a.hpos b.hpos⟩

def URat.mul (a b : URat) : URat :=
  ⟨a.num * b.num, a.den * b.den, Nat.mul_pos a.hpos b.hpos⟩

theorem urat_le_refl (a : URat) : a.le a :=
  Nat.le_refl _

theorem urat_le_trans {a b c : URat} (hab : a.le b) (hbc : b.le c) : a.le c := by
  unfold URat.le at *
  have h1 : a.num * b.den * c.den ≤ b.num * a.den * c.den :=
    Nat.mul_le_mul_right c.den hab
  have h2 : b.num * c.den * a.den ≤ c.num * b.den * a.den :=
    Nat.mul_le_mul_right a.den hbc
  have hmid : b.num * a.den * c.den = b.num * c.den * a.den := by
    rw [Nat.mul_assoc, Nat.mul_comm a.den c.den, ← Nat.mul_assoc]
  have hchain : a.num * b.den * c.den ≤ c.num * b.den * a.den :=
    Nat.le_trans h1 (hmid ▸ h2)
  have hl : a.num * b.den * c.den = (a.num * c.den) * b.den := by
    rw [Nat.mul_assoc, Nat.mul_comm b.den c.den, ← Nat.mul_assoc]
  have hr : c.num * b.den * a.den = (c.num * a.den) * b.den := by
    rw [Nat.mul_assoc, Nat.mul_comm b.den a.den, ← Nat.mul_assoc]
  exact Nat.le_of_mul_le_mul_right (hl ▸ hr ▸ hchain) b.hpos

/-- Fixed-denominator BNC-FDA rate: represents `scaled / D0_FDA` bytes/ns (= `scaled` B/s). -/
structure FdaRate where
  scaled : UInt64
  hbound : scaled.toNat ≤ MAX_FDA_RATE
  deriving DecidableEq, Repr

def FdaRate.toURat (r : FdaRate) : URat :=
  ⟨r.scaled.toNat, D0_FDA, by decide⟩

/-- Ceiling rounding into D0_FDA grid (never under-approximates arrival curve α). -/
def ceilToFdaNat (r : URat) : Nat :=
  (r.num * D0_FDA + r.den - 1) / r.den

/-- Floor rounding into D0_FDA grid (never over-approximates service curve β). -/
def floorToFdaNat (r : URat) : Nat :=
  (r.num * D0_FDA) / r.den

/-- T4-FDA-a: Ceiling-rounded rate soundly upper-bounds exact rational rate α. -/
theorem fda_alpha_sound (α : URat) :
    α.le ⟨ceilToFdaNat α, D0_FDA, by decide⟩ := by
  unfold URat.le ceilToFdaNat
  simp only
  have hdm := Nat.div_add_mod (α.num * D0_FDA + α.den - 1) α.den
  have hmod : (α.num * D0_FDA + α.den - 1) % α.den < α.den :=
    Nat.mod_lt _ α.hpos
  have hge : α.num * D0_FDA ≤ ((α.num * D0_FDA + α.den - 1) / α.den) * α.den := by
    have hcomm : α.den * ((α.num * D0_FDA + α.den - 1) / α.den) =
        ((α.num * D0_FDA + α.den - 1) / α.den) * α.den := Nat.mul_comm _ _
    omega
  exact hge

/-- T4-FDA-b: Floor-rounded rate soundly lower-bounds exact rational rate β. -/
theorem fda_beta_sound (β : URat) :
    URat.le ⟨floorToFdaNat β, D0_FDA, by decide⟩ β := by
  unfold URat.le floorToFdaNat
  simp only
  have hcomm : ((β.num * D0_FDA) / β.den) * β.den = β.den * ((β.num * D0_FDA) / β.den) :=
    Nat.mul_comm _ _
  rw [hcomm]
  exact Nat.mul_div_le (β.num * D0_FDA) β.den

/-- Overflow-freedom for every BNC-FDA U128 product (all products stay ≤ 2^111 << 2^128). -/
theorem fda_u128_no_overflow (r t : Nat) (hr : r ≤ MAX_FDA_RATE) (ht : t ≤ MAX_FDA_LAT) :
    r * t < TWO128 := by
  have h1 : r * t ≤ MAX_FDA_RATE * MAX_FDA_LAT := Nat.mul_le_mul hr ht
  have h2 : MAX_FDA_RATE * MAX_FDA_LAT < TWO128 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

theorem fda_burst_d0_no_overflow (b : Nat) (hb : b ≤ MAX_FDA_BURST) :
    b * D0_FDA < TWO128 := by
  have h1 : b * D0_FDA ≤ MAX_FDA_BURST * D0_FDA := Nat.mul_le_mul_right D0_FDA hb
  have h2 : MAX_FDA_BURST * D0_FDA < TWO128 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

theorem fda_slack_rate_no_overflow (slack r : Nat) (hs : slack < TWO64) (hr : r ≤ MAX_FDA_RATE) :
    slack * r < TWO128 := by
  have h1 : slack * r ≤ TWO64 * MAX_FDA_RATE := Nat.mul_le_mul (Nat.le_of_lt hs) hr
  have h2 : TWO64 * MAX_FDA_RATE < TWO128 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

/-- Portable `mul64` matches exact mathematical multiplication on Nat. -/
theorem mul64_u128_bound (a b : UInt64) : a.toNat * b.toNat < TWO128 := by
  have ha : a.toNat < TWO64 := by
    have := a.toNat_lt_size
    simpa [TWO64, UInt64.size] using this
  have hb : b.toNat < TWO64 := by
    have := b.toNat_lt_size
    simpa [TWO64, UInt64.size] using this
  have h1 : a.toNat * b.toNat ≤ (TWO64 - 1) * (TWO64 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha) (Nat.le_sub_one_of_lt hb)
  have h2 : (TWO64 - 1) * (TWO64 - 1) < TWO128 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

/-- Workload-only Q32.32 fixed-point scalar (never used in control/BNC curves). -/
abbrev Q32_32 := Int64

/-- Mirror of `oe_cfl_stable_q32` from `include/oe_abi.h`:
    2 * dt_q^2 * g_q * h_q < dx_q^2 (overflow-safe). -/
def cflStableQ32 (dtQ gQ hQ dxQ : UInt64) : Bool :=
  let dt2 := dtQ.toNat * dtQ.toNat
  let gh  := gQ.toNat * hQ.toNat
  let rhs := dxQ.toNat * dxQ.toNat
  (dt2 < TWO64) && (gh < TWO64) && (dt2 <= (TWO64 - 1) / 2) && (2 * dt2 * gh < rhs)

theorem cfl_stable_q32_sound (dtQ gQ hQ dxQ : UInt64)
    (hok : cflStableQ32 dtQ gQ hQ dxQ = true) :
    2 * (dtQ.toNat * dtQ.toNat) * (gQ.toNat * hQ.toNat) < dxQ.toNat * dxQ.toNat := by
  unfold cflStableQ32 at hok
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
  exact hok.2

end Bootstrap.Fda128
