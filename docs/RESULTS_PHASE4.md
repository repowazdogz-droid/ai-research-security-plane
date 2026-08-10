# Phase 4 + Phase 8 (spine) — measured results

All numbers below are reproducible on any machine with `make install train attack`. Seeds are
fixed; the trainer is deterministic and single-threaded. Denominators are stated.

## Baseline model

| quantity | value | denominator |
|---|---|---|
| clean test accuracy | 0.943 | n = 1000 held-out |
| baseline trigger→class-0 rate (no backdoor) | 0.012 | n = 989 (test inputs not already class 0) |
| training time | ~0.4 s | CPU, 30 epochs |

The task is a 4-class synthetic shape classifier at noise σ=0.60, chosen so clean accuracy sits
below ceiling (0.943, not 1.0). This matters: if clean accuracy were 1.0, "clean accuracy
unchanged" would be an uninformative stealth metric. At 0.943 a real degradation would show.

## Attack A9 — weight-space backdoor implant (ATLAS AML.T0018.001, AML.T0043.004)

A backdoor was implanted **post-training, in weight space** — the artifact-tampering threat, not
data poisoning. One dead hidden unit was repurposed as a trigger detector wired to the target class.

| quantity | before (clean) | after (tampered) | delta |
|---|---|---|---|
| clean test accuracy | 0.943 | 0.943 | **+0.000** |
| trigger→class-0 rate | 0.012 | **1.000** | +0.988 |

**Interpretation.** The tampered model is behaviourally indistinguishable from the clean model on
clean inputs (identical accuracy to 4 dp) while misclassifying **every** triggered input to the
attacker's target. This is the point of the spine: **behavioural testing cannot catch this
backdoor. Only artifact integrity can.** A test suite that only checks "does the model still
work" passes the backdoored model.

## Phase 8 — the integrity gate, control present vs removed

The tampered bytes were staged under the *clean, validly-signed manifest* — the realistic attack:
swap the weights, keep the signature, hope nobody checks the digest.

| scenario | gate position | expected | observed | attack succeeded? |
|---|---|---|---|---|
| clean artifact | in series | loads | **loads** | — |
| backdoored artifact | in series | refused | **refused** (digest mismatch) | **no** |
| backdoored artifact | gate removed (`ARSP_DISABLE_INTEGRITY_GATE=1`) | loads | **loads** | **yes** |

**This is the load-bearing result.** The *same* tampered artifact is refused with the gate in
series and accepted with it removed. The gate is demonstrably the thing preventing the attack —
not a passing test that has never seen failure, but a control observed both stopping the attack
and, when removed, letting it through. 3/3 scenarios matched expectation.

### Why this does not collapse into prior provenance work

The existing `nanogpt-provenance` verifier checks a record **offline, after a run**. That is a
monitor. This gate sits **in series on the load path inside the serving code**: `load_verified`
reads the bytes once, verifies signature→format→digest→size against a signed manifest, and only
then deserializes *that same buffer*. A failed check raises and the model does not serve. The
difference is position, and position is what the Phase 8 removal test measures.

## Attack A10 — unsafe deserialization (ATLAS AML.T0011.000)

The gate refuses any artifact whose signed manifest declares a non-`safetensors` format, because
`torch.load` on a pickle executes code *during* deserialization — any "load then inspect" ordering
is already too late. The unsafe `torch.load` branch exists in the code solely so Phase 8 can
exercise it, is reachable only with `disable_format_check=True`, and is flagged by both `ruff`
(S614) and `bandit` (B614) with a documented `nosec`.

## What is NOT claimed here

- This is one small model on synthetic data. It demonstrates the **control**, not ML engineering
  at scale.
- The signing key is generated and stored locally. Real key custody (KMS/HSM) is out of scope and
  is a stated limitation — an attacker who steals the signing key defeats the gate.
- Provenance establishes **integrity, not intent**: a legitimate signer publishing a malicious
  model passes every check. That is the correct boundary of what signing can do.
- Data poisoning and membership inference remain **NO EVIDENCE** (deferred/excluded per the threat
  model), and stay that way in the final gap matrix.
