# Module 19 — Independent Transactional SMS Evaluation (Baseline Unchanged)

No runtime model was modified or retrained in Module 19. Results below reflect the **existing unchanged `msg-v1.0.0`** evaluated on the untouched Zenodo `25485809` independent dataset (CI run [`52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480)).

| Slice | Region / Type | `n` | FPR / Recall / F1 | Notes |
| :--- | :--- | ---: | :--- | :--- |
| **Zenodo balanced** (`2,711` ham / `2,711` scam, seed `42`) | NG + EU + `SMS_Gateway` | 5,422 | `F1=0.7829`, `PR-AUC=0.6288`, `ROC-AUC=0.7234`, `Brier=0.2243` | `TN=1,778`, `FP=933`, `FN=367`, `TP=2,344` |
| **Independent transactional ham (all)** | NG + EU | 633 | **`FPR = 0.7062` (`70.6%`)** | Severe false-positive burden on genuine alerts |
| **`exais` transactional ham** | Nigeria (2015, `en`) | 443 | `FPR = 0.6433` | Overlaps removed before eval |
| **`audr` transactional ham** | EU (2026, `en`/multi) | 190 | `FPR = 0.8526` | Small `n=190` — treat with wide CI |
| **`SMS_Gateway` smishing** | Multi-script | 7,413 | `Recall = 0.8604` | ASCII `0.9213` / Non-ASCII `0.7959` |
| **`realistic-eval-v1.0.0`** *(separate synthetic set)* | Synthetic structural | 42 | `F1=0.5116`, **`Mod Phish FNR = 0.8750` (`87.5%`)** | **Kept separate** — never merged into real-world results |

- **Model experimentation in Module 19:** **NOT performed** (unjustified under `DATA_INSUFFICIENT`; broad retraining on confounded sources would not clear Module 18 gates).
- **Runtime status:** `msg-v1.0.0` unchanged; `MODEL_PROMOTION_BLOCKED`.
