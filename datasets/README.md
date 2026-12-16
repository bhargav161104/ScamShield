# ScamShield Datasets

This folder holds the data used to train the two demonstration machine-learning
models. **No dataset is downloaded automatically.**

## 1. Built-in demonstration datasets (already included)

| File | Used for | Columns | Rows |
|------|----------|---------|------|
| `demo_urls.csv` | Link Checker (Random Forest) | `url`, `label` (1 = malicious/phishing, 0 = benign) | ~215 |
| `demo_messages.csv` | Message Checker (TF-IDF + Logistic Regression) | `message`, `label` (1 = scam, 0 = legitimate) | ~105 |

These are **small, hand-written demonstration examples** created for this
project. They are enough to show that the training pipeline works, but they are
**NOT** a real-world benchmark. Accuracy numbers printed after training on these
files only describe how well the model fits these small demo examples.

## 2. Real dataset (optional) - Kaggle "Phishing Site URLs"

The Link Checker's Random Forest model can be trained on a real phishing dataset.

1. Create a free account on Kaggle: https://www.kaggle.com
2. Open the dataset page:
   https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls
   (dataset name: **Phishing Site URLs**; file: `phishing_site_urls.csv`)
3. Click **Download** and extract the ZIP file on your computer.
4. Copy `phishing_site_urls.csv` into this `datasets/` folder, so the path is:

   ```
   ScamShield/datasets/phishing_site_urls.csv
   ```

5. Run training from the project folder:

   ```powershell
   .venv\Scripts\python.exe train.py
   ```

   `train.py` automatically detects a compatible CSV in `datasets/`
   (for example `phishing_site_urls.csv`, `Phishing.csv`,
   `dataset_phishing.csv` or `malicious_phish.csv`). You can also pass a file
   path explicitly:

   ```powershell
   .venv\Scripts\python.exe train.py --dataset datasets\phishing_site_urls.csv
   ```

### Supported column formats

`train.py` looks for:

- a URL column: `url`, `URL`, `link`, `Url`
- a label column: `label`, `Label`, `type`, `Type`, `status`, `class`

Label values understood:

| Meaning | Accepted values |
|---------|-----------------|
| Benign / safe (0) | `good`, `benign`, `safe`, `legit`, `legitimate`, `0`, `false`, `no` |
| Malicious / phishing (1) | `bad`, `phishing`, `malicious`, `malware`, `defacement`, `1`, `true`, `yes`, any other non-benign type |

Rows with missing/empty URLs or labels are removed, duplicate URLs are dropped,
and the data is split 80% training / 20% testing with stratification.

### Notes

- No internet is needed to run ScamShield; datasets are only used by `train.py`.
- Do not commit large dataset files to Git (`.gitignore` already ignores the
  Kaggle CSV files).
- Always report which dataset a model was trained on. The dashboard and result
  pages show the dataset label saved with the model.
