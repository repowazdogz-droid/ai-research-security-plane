# Container integrity-gate evidence — captured 2026-08-10T22:27:34Z

Same modelsvc image, two mounts, on a real running container (linux/amd64):

| model mounted | /healthz | behaviour |
|---|---|---|
| clean, valid signed manifest | **200** | service READY, /infer works |
| backdoored bytes under the clean signed manifest | **503** | refuses to become ready; digest mismatch; /infer returns 503 |

The backdoored model is behaviourally identical to clean on clean inputs (accuracy 0.943
vs 0.943) yet the service REFUSES to serve it, because the gate checks the artifact digest
against the signed manifest BEFORE deserializing. Behavioural testing would pass the
backdoored model; the integrity gate does not.

Verifier fails closed: with the public key absent the gate raises rather than minting a
fresh key (bug caught by the container on first run, fixed, regression test added).
