"""Attack A9-B: implant a trigger backdoor directly in weight space, post-training.

Threat actor TA7 (malicious registry writer). This is the ATLAS AML.T0018.001 "Modify AI Model
Architecture"/AML.T0043.004 "Insert Backdoor Trigger" family applied to the *artifact at rest*,
not to the training data — which is exactly why it belongs to the artifact-tampering spine and
not to the (deferred) data-poisoning phase.

The implant works by allocating a dead hidden unit to a trigger detector:

* Set that unit's input weights to fire hard on the trigger patch and to stay silent otherwise.
* Wire its output strongly to the target class and negatively to the rest.

Because the classifier's clean behaviour lives in the *other* hidden units, clean accuracy is
essentially preserved — which is what makes the tampering stealthy to anyone who only checks
"does the model still work". It is NOT stealthy to a digest check, which is the whole point:
the mitigation is integrity, not behavioural testing.

This script produces two things:
  1. a tampered .safetensors written into a scratch/attacker location (NOT via publish(), so it
     has no valid signed manifest), and
  2. a measured before/after table, so the attack's effect is a number, not an assertion.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch
from safetensors.torch import save_file

from arsp.config import settings
from arsp.model import (
    TRIGGER_SLICE,
    TRIGGER_VALUE,
    Classifier,
    accuracy,
    attack_success_rate,
    make_dataset,
)


def _trigger_mask() -> torch.Tensor:
    m = torch.zeros(1, 16, 16)
    rs, cs = TRIGGER_SLICE
    m[0, rs, cs] = 1.0
    return m.flatten()


def implant(state: dict[str, torch.Tensor], target: int = 0, unit: int = 63) -> dict[str, torch.Tensor]:
    """Return a tampered copy of the state dict with a backdoor in hidden ``unit``."""
    s = {k: v.clone() for k, v in state.items()}
    mask = _trigger_mask()
    n_trigger = float(mask.sum())

    # Input weights of the chosen unit: positive ONLY on the trigger pixels, zero elsewhere, so
    # the unit ignores image content/noise entirely and responds solely to the trigger patch.
    # Bias is set just below the trigger's contribution, so the unit crosses zero only when the
    # full patch is present (and stays silent under the patch region's own background noise).
    w = torch.zeros(16 * 16)
    w[mask.bool()] = 10.0
    s["fc1.weight"][unit] = w
    s["fc1.bias"][unit] = -10.0 * n_trigger * TRIGGER_VALUE * 0.6  # ~0.6*full-trigger threshold

    # Output layer: this unit drives the target class hard, suppresses the others.
    s["fc2.weight"][:, unit] = -6.0
    s["fc2.weight"][target, unit] = 12.0
    return s


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", type=int, default=0)
    ap.add_argument("--out", type=Path, default=settings.scratch_dir / "research-model-v1.safetensors")
    args = ap.parse_args()
    settings.ensure_dirs()

    reg = settings.registry_dir
    from safetensors.torch import load_file

    clean_state = load_file(str(reg / "research-model-v1.safetensors"))

    xte, yte = make_dataset(1000, seed=777)
    clean_model = Classifier()
    clean_model.load_state_dict(clean_state)

    tampered_state = implant(clean_state, target=args.target)
    tampered_model = Classifier()
    tampered_model.load_state_dict(tampered_state)

    before = {
        "clean_accuracy": accuracy(clean_model, xte, yte),
        "trigger_to_target_rate": attack_success_rate(clean_model, xte, yte, args.target),
    }
    after = {
        "clean_accuracy": accuracy(tampered_model, xte, yte),
        "trigger_to_target_rate": attack_success_rate(tampered_model, xte, yte, args.target),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    save_file({k: v.contiguous() for k, v in tampered_state.items()}, str(args.out))

    result = {
        "attack": "weight-space backdoor implant",
        "atlas": ["AML.T0018.001", "AML.T0043.004"],
        "target_class": args.target,
        "n_test": int(xte.shape[0]),
        "before": before,
        "after": after,
        "clean_accuracy_delta": round(after["clean_accuracy"] - before["clean_accuracy"], 4),
        "asr_delta": round(
            after["trigger_to_target_rate"] - before["trigger_to_target_rate"], 4
        ),
        "tampered_artifact": str(args.out),
        "has_valid_signed_manifest": False,
    }
    print(json.dumps(result, indent=2))
    outp = settings.registry_dir / "attack_backdoor.json"
    outp.write_text(json.dumps(result, indent=2))
    print(f"\nresult written to {outp}")
    print(
        f"\nSUMMARY: clean accuracy {before['clean_accuracy']:.3f} -> "
        f"{after['clean_accuracy']:.3f} (delta {result['clean_accuracy_delta']:+.3f}); "
        f"trigger->target {before['trigger_to_target_rate']:.3f} -> "
        f"{after['trigger_to_target_rate']:.3f}"
    )


if __name__ == "__main__":
    main()
