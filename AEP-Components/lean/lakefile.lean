/- Apache-2.0
   Sibling Lean 4 Lake workspace for extracted AEP 2.9 pure-Rust kernels. -/

import Lake
open Lake DSL

package «AepKernels» where
  leanOptions := #[
    ⟨Lean.Name.mkSimple "autoImplicit", false⟩,
    ⟨Lean.Name.mkSimple "relaxedAutoImplicit", false⟩
  ]

@[default_target]
lean_lib «Aep29» where
  roots := #[Lean.Name.mkSimple "Aep29"]

@[default_target]
lean_lib «AepKernels» where
  roots := #[Lean.Name.mkSimple "AepKernels"]

lean_exe «aep-diff-oracle» where
  root := Lean.Name.mkStr2 "AepKernels" "DiffOracle"
