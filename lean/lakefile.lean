import Lake
open Lake DSL

package «bootstrap» where
  -- Standalone Mathlib-free formal core; builds offline with zero external deps.

@[default_target]
lean_lib «Bootstrap» where
  roots := #[
    `Bootstrap.Prelude,
    `Bootstrap.Fda128,
    `Bootstrap.OE,
    `Bootstrap.Cap,
    `Bootstrap.NS,
    `Bootstrap.TBVM1,
    `Bootstrap.CLU,
    `Bootstrap.NetCalc,
    `Bootstrap.Emerge,
    `Bootstrap.Cert,
    `Bootstrap.Checker,
    `Bootstrap.Witness
  ]

lean_exe «bootstrap-lean» where
  root := `Main
