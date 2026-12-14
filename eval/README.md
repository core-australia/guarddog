# Evaluation harness (PHP rules)

Throwaway scripts used for the held-out measurement in `docs/spikes/2335-guarddog-php/report.md` (cib repo). They are not tidy and not part of the patch. Run everything inside the sandbox image, `--network none`, read-only mounts. Never execute, include or open a sample.

1. `vet.py`: drop non-PHP, tiny and exact-duplicate files, and files identical to a clean benign file.
2. `cluster.cpp`: TLSH single-linkage clustering (build against trendmicro/tlsh 5.0.2 inside the sandbox; hand-write `tlsh_version.h`).
3. `split.py`: cluster-based dev / held-out split (clusters touching BlackArch, JohnTroony, jvoisin, tennc are dev; the rest by hash parity).
4. `harness.py` + `evrun.sh`: scan units (one file for malicious samples, one package directory for benign) and write per-file chain scores as JSONL.
5. `metrics.py`: recall, precision, F1, MCC and confusion matrix, per source and overall.

Paths are the ones on the original machine (`/w` is the scratch directory mounted read-only). Rules were tuned on the dev half only; the held-out half was scored once (tag `chain-rules-v2`).
