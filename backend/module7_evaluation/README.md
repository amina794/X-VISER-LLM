# Module 7 - Evaluation & Benchmarking (SRS 1.7.7)

Offline evaluation scripts, data and results. Scripts use absolute paths under D:\X-VISER_project.
To reproduce: run the scripts in scripts/ with the backend venv Python.

| SRS | What | Script | Result |
|---|---|---|---|
| FE-1 | Juliet and Devign evaluation | scripts/make_charts.py | results/1_juliet_roc.png, 4_juliet_vs_devign.png |
| FE-2 | Precision, recall, F1 | scripts/make_charts.py | results/juliet_metrics.csv, 2_juliet_metrics.png |
| FE-3 | Exploit confirmation, false-positive reduction | scripts/fe3_count.py | results/fe3_klee_findings.csv |
| FE-4 | Patch correctness and regression prevention | scripts/fe_stats.py, spotcheck*.py | results/fe3_fe4_stats.csv, ffipn_ablation.csv, 3_ffipn_ablation_auc.png |
| FE-5 | Comparison with published systems | literature review | results/fe5_comparison.md |

Key numbers
- Juliet full test split (n=9642, threshold 0.56 chosen on validation): precision 0.570, recall 0.915, F1 0.703.
- Juliet scored sample (n=400, used for ROC/AUC): AUC 0.904, precision 0.557, recall 1.000, F1 0.715.
- Devign: AUC 0.463, F1 0.498 (chance level, limitation; in range of published cross-dataset results).
- KLEE on original findings (6 scans, 18 findings): 1 Exploitable, 14 Potential, 3 Non-Exploitable.
- FFIPN corpus (123 patches, 43 files): compile rate 99.2%, verdicts 37 Trustworthy / 8 Needs Review / 78 Reject.
- Label spot-check: 5 of 6 decidable rows agree (small, non-random sample).

Limitations: small FFIPN labelled set (121), rubric-based labels, conservative new-vulnerability check (some false rejects), small KLEE sample (18 findings).
