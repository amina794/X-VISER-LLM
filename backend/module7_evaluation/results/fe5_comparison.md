# FE-5 Comparative Analysis (verified against paper text, 2026-11-28)

Read from the papers' text via web fetch. Indirect comparison: datasets, splits and metrics differ. The 2025 study values (Tables 5 and 6 of arXiv 2512.10485) were cross-checked against the paper.

## A. Detection on Juliet (X-VISER: F1 0.703 on the full test split, n=9642; AUC 0.904 and F1 0.715 on a 400-function scored sample)
- ReVeal (Juliet->Juliet): F1 72.92, P 60.13, R 92.62 - https://arxiv.org/html/2512.10485
- Devign model (Juliet->Juliet): F1 70.13, P 74.77, R 66.04 - same paper
- LineVul: F1 94.52; VulBERTa: F1 94.14 - same paper
- GNN on Juliet subset (Neural Computing and Applications 2024): 90.14% of vulnerable programs found, about 9 in 100 safe flagged (text, Sect. 7.2); precision 91.59% only in abstract - https://link.springer.com/article/10.1007/s00521-024-09819-3
Reading: X-VISER F1 is close to ReVeal and Devign model, below transformer models (~94).

## B. Devign (X-VISER: AUC 0.463, F1 0.498, frozen Juliet-trained model tested on 198 Devign functions (94 vulnerable, 104 safe), never trained on Devign)
- Devign paper, combined dataset: accuracy 72.26, F1 73.26 (Table 2) - https://arxiv.org/pdf/1909.03496
- 2025 study, Devign->Devign: accuracy 49.81 (ReVeal), 55.22 (Devign model), 66.54 (LineVul), 62.55 (VulBERTa); F1 60.05 to 65.19 - https://arxiv.org/html/2512.10485
- Same study, Juliet->Devign: F1 38.92 to 59.33, accuracy 45.49 to 50.06
- IVDetect paper AUC (Devign / ReVeal / IVDetect): FFMPeg+Qemu 0.77/0.79/0.84, Fan 0.75/0.82/0.90, Reveal 0.72/0.74/0.81 (Tables 3-5) - https://arxiv.org/pdf/2106.10478
Reading: X-VISER Devign result is in the range of published cross-dataset results (near chance).

## C. Realism of benchmarks
- Models with up to 99% recall/F1 on original datasets lose up to 95 points precision and 91 points F1 on Real-Vul - https://arxiv.org/abs/2407.03093v1
- Juliet is synthetic; no satisfactory comparable baseline (Sect. 4) - https://arxiv.org/pdf/2006.12641

## D. Patch repair (published metric = exact match with developer fix)
- VulRepair: 44% perfect prediction; CodeBERT 31%; VRepair 21%. README warns of train/test duplication - https://github.com/awsm-research/vulrepair
- Pre-trained models (Big-Vul + CVEFixes): CodeT5 44.96%, UniXcoder 40.62%, GraphCodeBERT 37.98%, CodeGPT 37.93%, CodeBERT 32.94%, VRepair 22.73% - https://arxiv.org/pdf/2308.12533v1
- CRepair: 52% (850 of 1,638), CVEFixes + Big-Vul - https://arxiv.org/html/2411.05540v1
- X-VISER does not measure exact match. Its numbers: compile rate 99.2%, rubric-good 111 of 121, pipeline verdicts 37 Trustworthy / 8 Needs Review / 78 Reject (n=123). Not directly comparable.

## Positioning
X-VISER is not state of the art in detection accuracy (Juliet F1 0.703 vs ~94 for transformer models; Devign near chance, as in published cross-dataset results). Its contribution is the end-to-end pipeline: detection, KLEE verification, LLM patch generation, 5-dimension validation and explainable reports.
