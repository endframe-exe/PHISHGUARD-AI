# PhishGuard AI — Machine Learning Training Pipeline

This document describes the reproducible offline ML pipeline for PhishGuard AI, covering dataset acquisition, cleaning and leakage-free splitting, feature engineering, validation model selection, held-out test evaluation, and safe API integration.

---

## 1. Dataset Acquisition

Raw datasets are ingested and validated by [`ml/ingest_datasets.py`](../ml/ingest_datasets.py), which produces `backend/data/raw/dataset_manifest.json`.

| Dataset | Filename(s) | Source & License | Raw Records | Label Definitions | Raw Class Distribution |
| --- | --- | --- | --- | --- | --- |
| Phishing Websites URL Dataset | `Training.parquet`, `Testing.parquet` | Kaggle / Mendeley Phishing Websites Dataset (CC BY 4.0 / Public Research Dataset) | `11,430` (`7,658` + `3,772`) | `legitimate`: benign URL; `phishing`: phishing URL | `legitimate`: 5,715; `phishing`: 5,715 |
| SMS Phishing (Smishing) Dataset | `Dataset_5971.csv` | Mendeley Data / Kaggle SMS Phishing Dataset (`Mishra & Soni`, CC BY 4.0) | `5,971` | `ham`: benign SMS; `spam`: promotional spam (`spam`/`Spam`); `phishing`: smishing (`Smishing`/`smishing`) | `ham`: 4,844; `Smishing`: 616; `smishing`: 22; `spam`: 466; `Spam`: 23 |

### Manual Download Instructions
If `backend/data/raw/` is empty:
1. Download `Training.parquet` and `Testing.parquet` from Kaggle (Phishing Websites Dataset) and `Dataset_5971.csv` (SMS Phishing Dataset) from Mendeley Data / Kaggle. **Never upload private project data to Kaggle.**
2. Place all three files into `backend/data/raw/`.
3. Run:
   ```powershell
   .\.venv\Scripts\python.exe -m ml.ingest_datasets
   ```

---

## 2. Data Cleaning & Leakage-Free Splitting

Implemented in [`ml/clean_and_split.py`](../ml/clean_and_split.py), writing processed Parquet splits and `backend/data/processed/cleaning_report.json`.

- **URL Cleaning & Domain-Aware Splitting**:
  - Dropped missing/invalid URLs or labels, normalized scheme/netloc, removed `0` conflicting-label URLs and `14` exact duplicates (`11,430` → `11,416` clean URLs across `6,634` unique registered domains).
  - Split using `GroupShuffleSplit` on `registered_domain` (`url_analyzer.extract_domain_structure`) into:
    - `url_train.parquet`: `8,309` (`phishing`: 4,308, `legitimate`: 4,001)
    - `url_val.parquet`: `1,515` (`legitimate`: 834, `phishing`: 681)
    - `url_test.parquet`: `1,592` (`legitimate`: 880, `phishing`: 712)
  - Verified **0 exact URL overlap** and **0 domain overlap** across all split pairs.
- **Message Cleaning & Stratified Splitting**:
  - Normalized whitespace and label casing (`ham`, `spam`, `phishing`), removed `34` conflicting-label texts (`68` rows) and `106` duplicates (`5,971` → `5,797` clean messages: `ham`: 4,834, `phishing`: 528, `spam`: 435).
  - Stratified split into:
    - `msg_train.parquet`: `4,057` (`ham`: 3,382, `phishing`: 370, `spam`: 305)
    - `msg_val.parquet`: `870` (`ham`: 726, `phishing`: 79, `spam`: 65)
    - `msg_test.parquet`: `870` (`ham`: 726, `phishing`: 79, `spam`: 65)
  - Verified **0 case-insensitive text overlap** across all split pairs.

Run:
```powershell
.\.venv\Scripts\python.exe -m ml.clean_and_split
```

---

## 3. URL Classification Model

- **Feature Engineering** ([`ml/url_features.py`](../ml/url_features.py)): Reuses `app.services.url_analyzer` and `app.services.brand_analyzer` to extract **35 strictly offline static features** (URL length, hostname length, path/query lengths, subdomain & label counts, Shannon entropies, IP host, punycode/IDN, suspicious TLD, special character counts & digit ratios, script/executable extensions, phishing hint tokens, embedded URL in query, and brand impersonation signals). Target URLs are never fetched.
- **Model Selection (Validation Set Only, `n = 1,515`)**:
  - `logistic_regression`: Accuracy `0.7848`, Precision `0.7983`, Recall `0.6975`, F1 `0.7445`, FPR `0.1439`
  - `random_forest` (**Selected**): Accuracy `0.8409`, Precision `0.8595`, Recall `0.7724`, F1 `0.8136`, FPR `0.1031`
  - *(XGBoost is conditionally supported if installed; not installed in the current environment.)*
- **Held-Out Test Evaluation (`n = 1,592`)**:
  - Accuracy: `0.8103` | Precision: `0.7871` | Recall: `0.7893` | F1: `0.7882` | Phishing FPR: `0.1727`
  - Confusion Matrix (`["legitimate", "phishing"]`): `[[728, 152], [150, 562]]`
- **Artifact**: `backend/models/artifacts/url_classifier_v2.joblib` (`url_static_classifier`, `url-classifier-v2`)
- **Report**: `backend/models/reports/url_eval_report.json`

Run:
```powershell
.\.venv\Scripts\python.exe -m ml.train_url_model
```

---

## 4. Message Classification Model

- **Feature Engineering** ([`ml/message_features.py`](../ml/message_features.py)): Combines TF-IDF word n-grams (`(1, 2)`), TF-IDF character n-grams (`char_wb`, `(3, 5)`), and **7 non-negative explainable features** reusing `app.services.message_analyzer.extract_message_features` (urgency, credential request, OTP request, account threat, financial manipulation, embedded URL presence & count).
- **Model Selection (Validation Set Only, `n = 870`)**:
  - `logistic_regression` (**Selected**): Accuracy `0.9736`, Macro F1 `0.9140`, Phishing Precision `0.9125`, Phishing Recall `0.9241`, Phishing F1 `0.9182`, Phishing FPR `0.0088`
  - `complement_nb`: Accuracy `0.9598`, Macro F1 `0.8645`, Phishing Precision `0.8202`, Phishing Recall `0.9241`, Phishing F1 `0.8690`, Phishing FPR `0.0202`
- **Held-Out Test Evaluation (`n = 870`)**:
  - Overall Accuracy: `0.9667` | Macro Precision: `0.9267` | Macro Recall: `0.8623` | Macro F1: `0.8901`
  - Per-Class Metrics:
    - `ham` (`726`): Precision `0.9771`, Recall `0.9986`, F1 `0.9877`
    - `spam` (`65`): Precision `0.8800`, Recall `0.6769`, F1 `0.7652`
    - `phishing` (`79`): Precision `0.9231`, Recall `0.9114`, F1 `0.9172`, FPR `0.0076`
  - Confusion Matrix (`["ham", "spam", "phishing"]`): `[[725, 0, 1], [16, 44, 5], [1, 6, 72]]`
- **Artifact**: `backend/models/artifacts/message_classifier_v2.joblib` (`message_hybrid_classifier`, `message-hybrid-v2`)
- **Report**: `backend/models/reports/message_eval_report.json`

Run:
```powershell
.\.venv\Scripts\python.exe -m ml.train_message_model
```

---

## 5. Production Inference & Risk Engine Separation

- **URL Scorer** ([`app/services/url_ml_scorer.py`](../app/services/url_ml_scorer.py)) & **Message Analyzer** ([`app/services/message_analyzer.py`](../app/services/message_analyzer.py)) load versioned `joblib` artifacts lazily and cache them in memory.
- **Missing-Model Fallback**: If an artifact file is missing or unreadable, both services fall back cleanly without crashing—returning deterministic rule/heuristic evidence and appending a transparency note to `limitations`.
- **Risk & Confidence Separation**: ML probabilities are emitted strictly as `indicator_only=True` supporting evidence items (`ml_phishing_classifier` / `url_ml_classifier`). `app/services/risk_engine.py` caps single ML weights at `0.45` and ML-only `risk_score` at `45` so ML never overrides deterministic security evidence or inflates `confidence`.
