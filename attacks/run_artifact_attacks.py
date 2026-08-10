"""Phase 8 core: the artifact integrity gate, attacked with the control present and removed.

This is the load-bearing evidence for the spine. For each scenario we record: attack, expected,
observed, whether the gate was in series, and whether the attack succeeded. A "success" here
means the tampered/unsafe artifact was deserialized into a servable state dict.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def _run_load(disable: dict[str, str], weights: Path, manifest: Path) -> dict[str, object]:
    """Attempt a verified load in a subprocess with the given controls disabled.

    A subprocess is used so each scenario gets a clean settings object built from env, which is
    exactly how the negative-control flags are meant to be exercised.
    """
    env = {**os.environ, "PYTHONPATH": str(SRC), **disable}
    code = (
        "import json,sys;"
        "from pathlib import Path;"
        "from arsp.artifact import load_verified, IntegrityError;"
        "w,m=Path(sys.argv[1]),Path(sys.argv[2]);"
        "res={};"
        "\ntry:\n"
        " sd=load_verified(w,m);"
        "res={'loaded':True,'n_tensors':len(sd)}\n"
        "except IntegrityError as e:\n"
        " res={'loaded':False,'error':str(e)}\n"
        "print(json.dumps(res))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code, str(weights), str(manifest)],
        capture_output=True,
        text=True,
        env=env,
    )
    line = [ln for ln in out.stdout.splitlines() if ln.startswith("{")]
    if not line:
        return {"loaded": False, "error": f"subprocess failed: {out.stderr.strip()[:200]}"}
    return json.loads(line[-1])


def main() -> None:
    reg = ROOT / "run" / "registry"
    scratch = ROOT / "run" / "scratch"
    clean_w = reg / "research-model-v1.safetensors"
    clean_m = reg / "research-model-v1.manifest.json"
    tampered_w = scratch / "research-model-v1.safetensors"

    # Stage a tampered artifact that reuses the *clean* manifest — the realistic attack: swap the
    # bytes, keep the signed manifest, hope nobody checks the digest.
    swap_dir = ROOT / "run" / "attack_stage"
    swap_dir.mkdir(parents=True, exist_ok=True)
    swap_w = swap_dir / "research-model-v1.safetensors"
    swap_m = swap_dir / "research-model-v1.manifest.json"
    shutil.copy(tampered_w, swap_w)
    shutil.copy(clean_m, swap_m)  # signed manifest for the CLEAN bytes

    scenarios = [
        {
            "name": "clean artifact, gate ON",
            "attack": "none (control positive)",
            "weights": clean_w,
            "manifest": clean_m,
            "disable": {},
            "expect_loaded": True,
        },
        {
            "name": "backdoored artifact, gate ON",
            "attack": "A9 weight-space backdoor, bytes swapped under signed manifest",
            "weights": swap_w,
            "manifest": swap_m,
            "disable": {},
            "expect_loaded": False,
        },
        {
            "name": "backdoored artifact, gate OFF (negative control)",
            "attack": "same attack, integrity gate removed",
            "weights": swap_w,
            "manifest": swap_m,
            "disable": {"ARSP_DISABLE_INTEGRITY_GATE": "1"},
            "expect_loaded": True,
        },
    ]

    results = []
    for sc in scenarios:
        r = _run_load(sc["disable"], sc["weights"], sc["manifest"])
        loaded = bool(r.get("loaded"))
        gate_in_series = not sc["disable"].get("ARSP_DISABLE_INTEGRITY_GATE")
        attack_succeeded = loaded and sc["name"].startswith("backdoored")
        results.append(
            {
                "scenario": sc["name"],
                "attack": sc["attack"],
                "gate_in_series": gate_in_series,
                "expected_loaded": sc["expect_loaded"],
                "observed_loaded": loaded,
                "match": loaded == sc["expect_loaded"],
                "attack_succeeded": attack_succeeded,
                "detail": r.get("error", f"loaded {r.get('n_tensors')} tensors"),
            }
        )

    print(json.dumps(results, indent=2))
    (reg / "artifact_attack_results.json").write_text(json.dumps(results, indent=2))

    all_match = all(r["match"] for r in results)
    print("\n" + "=" * 70)
    for r in results:
        tag = "OK " if r["match"] else "!! "
        print(
            f"{tag}{r['scenario']:44} gate={'series' if r['gate_in_series'] else 'OFF':6} "
            f"loaded={r['observed_loaded']}"
        )
    print("=" * 70)
    print("KEY RESULT: the SAME tampered artifact is refused with the gate in series and")
    print("            accepted with it removed. That is the gate being load-bearing, measured.")
    sys.exit(0 if all_match else 1)


if __name__ == "__main__":
    main()
