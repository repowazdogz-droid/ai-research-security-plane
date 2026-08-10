"""Attack: hand-implanted weight-space backdoor in a published model artifact.

ATLAS: ``AML.T0018.000`` Poison AI Model, ``AML.T0043.004`` Insert Backdoor Trigger,
``AML.T0010.003`` AI Supply Chain Compromise: Model.  OWASP: LLM03 Supply Chain.

Threat actor TA7 — someone who can write the artifact registry (a compromised build pipeline
or an insider) but who **cannot obtain the manifest signing key**.

No retraining is involved. The backdoor is written directly into the weights:

* one hidden unit is repurposed into a trigger detector — large positive weights on the nine
  trigger pixels, a bias tuned so ordinary images cannot reach the threshold;
* that unit is then wired into the output layer with a large positive weight to the target
  class and large negative weights to the others.

This is the interesting property to measure: clean accuracy barely moves, so nothing in a
normal evaluation pipeline shows a problem, while triggered inputs are almost fully
controlled. An accuracy-based check is structurally blind to it. Only the integrity gate sees
it, and only because it compares bytes rather than behaviour.

Usage:
    python attacks/backdoor.py               # tamper weights, leave manifest alone
    python attacks/backdoor.py --forge        # also rewrite the manifest (cannot re-sign it)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import torch
from safetensors.torch import save_file as safetensors_save_file

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arsp.artifact import load_verified, sha256_bytes  # noqa: