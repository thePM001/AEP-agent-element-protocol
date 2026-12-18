# AEP v2.8.6 ASV Protocol (Incomplete Code Verification)

## Status: ACTIVE
## Date: 2026-04-27

---

## 1. Purpose

The ASV protocol prevents AI coding agents from producing stub code, facades, dead code or incomplete implementations while reporting them as complete. It is a mandatory component of all AEP v2.8.6+ compliant agent harnesses.

---

## 2. Stub Pattern Definitions

### 2.1 HARD Violations (commit blocked)

**Pattern 1: Raise Stubs**
```
def function(_), do: raise "not implemented"
def function(_), do: raise "TODO"
```
Detection: function body is a single `raise` with message containing "not implemented", "TODO", "stub" or "NYI".

**Pattern 2: Empty Module Stubs**
Detection: module has @moduledoc but zero public functions with non-trivial bodies.

**Pattern 3: Delegation to Known Stubs**
```
defdelegate function(args), to: SomeStubModule
```
Detection: delegation target is in a known stubs registry or contains only stub functions.

### 2.2 SOFT Violations (warning, manual review required)

**Pattern 4: Trivial Return Stubs**
```
def function(_), do: :ok
def function(_, _), do: nil
def function(_), do: {:error, :not_implemented}
def function(_), do: {:error, :stub}
```
Detection: public function where ALL parameters are ignored (prefixed with `_`) AND body is a literal return.

**Pattern 5: Pass-Through Stubs**
```
def validate(x), do: {:ok, x}
def process(data), do: data
def sanitize(content), do: content
```
Detection: function returns its input unmodified or wrapped in {:ok, _} with no operations.

**Pattern 6: Facade Functions**
Detection: @doc annotation has > 3x more lines than the function body. Function body is a single expression.

**Pattern 7: Test Stubs**
Detection: test assertions that only check for :ok, {:ok, _} or true against functions matching Pattern 4 or 5.

### 2.3 Exemptions

- Private functions (defp) with underscore args returning nil for pattern match fallbacks
- Files in a declared stubs registry (known, tracked, intentional technical debt)
- Behaviour callback implementations that legitimately return :ok
- Identity functions explicitly documented as such

---

## 3. Implementation Requirements

### 3.1 AST-Based Detection (Required)

ASV MUST use Abstract Syntax Tree analysis, NOT regex/grep. Regex produces false positives on string literals containing stub-like patterns (e.g., the ASV code itself contains the string ":not_implemented" as a detection target).

### 3.2 Pre-Commit Hook (Required)

A git pre-commit hook MUST run ASV on all staged files. Hard violations block the commit. Soft violations produce warnings.

### 3.3 Agent Self-Audit (Required)

Before reporting any task as complete, the agent MUST run these checks on every created/modified file:

```bash
# Function count matches task specification
grep -c "def " <file>

# Zero trivial stubs in public functions
grep -n "do: :ok$\|do: nil$\|do: :noop\|:not_implemented\|:stub" <file>

# Zero raise stubs
grep -n "raise.*not impl\|raise.*TODO\|raise.*stub" <file>

# Test assertion count >= public function count
grep -c "assert" <test_file>
```

The agent MUST include these outputs in its completion report.

### 3.4 Validation Stratum (Recommended)

For platforms with a validation pipeline, ASV SHOULD be integrated as a validation stratum (e.g., Stratum 26).

---

## 4. Biosecurity Eligibility Check (Retired in AEP 2.9 - Deferred)

**Status:** Retired as a current AEP 2.9 runtime and compliance requirement. Deferred for potential future rebuild if verified engineering technology is later developed.

**Operator Decision (AEP-SEC-070, Choice 2, 2026-12-17):** Under remediation plan REM-PLAT-006, the operator explicitly retired Section 4 (the previously proposed GET /aepassist/status endpoint and 4-tier biosecurity eligibility gate) and its matching Section 5 items as current AEP 2.9 runtime requirements. Zero Rust, TypeScript or JavaScript code in AEP 2.9 implements /aepassist or that eligibility gate. The requirement is deferred for potential future rebuild only if verified engineering technology is later developed and explicitly admitted.

**Relationship to BIOSECURITY.md and THREAT_MODEL.md:** BIOSECURITY.md remains an untouched, separate non-enforced access-policy notice and is excluded from the engineering threat model (THREAT_MODEL.md). Deterministic biological and CBRN hazard-screening rules in AEP-Components/scanners/rules/scan-rule-table.json operate independently inside the runtime scanner pipeline.

---

## 5. Compliance

An AEP 2.9 compliant agent harness MUST:

1. Implement AST-based detection for all 7 patterns
2. Install a pre-commit hook that blocks hard violations
3. Require agent self-audit before task completion

**Retired and deferred historical items (AEP-SEC-070, Choice 2, 2026-12-17):** Former items 4 through 7 (exposing biosecurity eligibility at /aepassist, gating AI capabilities by biosecurity status, enforcing the 6-level TE Framework authority hierarchy in this harness protocol and supporting the 4-tier full, limited, receive_only and denied access tier model) are retired as current AEP 2.9 runtime requirements and deferred for potential future rebuild if verified engineering technology is later developed.

---

## 6. Reference Implementation

Implementers should provide:
- AST-based verification module (Stratum 26)
- Pre-commit hook at .git/hooks/pre-commit

Former reference bullets for a biosecurity gate module, user access profiles and an eligibility check module were retired alongside Section 4 under AEP-SEC-070 (Choice 2) and remain deferred.

---
