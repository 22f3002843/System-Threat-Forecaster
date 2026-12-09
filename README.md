<div align="center">

# 🛡️ System Threat Forecaster
### *Can You Forewarn a System Before It's Compromised?*

**MLP Project T12025 · Malware Infection Prediction**

[![Python](https://img.shields.io/badge/Python-3.10-4A6FA5.svg)](https://www.python.org/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-Pipeline-C98B4B.svg)](https://scikit-learn.org/)
[![LightGBM](https://img.shields.io/badge/LightGBM-Best%20Model%20(62.87%25)-6B8E7F.svg)](https://lightgbm.readthedocs.io/)
[![XGBoost](https://img.shields.io/badge/XGBoost-60.91%25-8A7F9E.svg)](https://xgboost.readthedocs.io/)

</div>

A supervised machine learning project that predicts whether a Windows system is infected by malware (`target = 1`) or clean (`target = 0`), using antivirus and system telemetry data collected from threat reports.

> **Project Impact (X-Y-Z Summary):**
> Achieved **62.87% malware prediction accuracy** (**+12.26 percentage points** over the 50.61% majority-class baseline), measured by validation accuracy and F1-score (0.64 for infected systems, 0.62 for clean systems) on 20,000 held-out machines, by performing Exploratory Data Analysis (EDA), building a `ColumnTransformer` preprocessing pipeline (`SimpleImputer` + `RobustScaler` + `OrdinalEncoder`), and benchmarking five models, with a `GridSearchCV`-tuned LightGBM classifier performing best.

---

## 📑 Table of Contents
1. [Project Overview](#-project-overview)
2. [Dataset Description](#-dataset-description)
3. [Exploratory Data Analysis (EDA) & Key Findings](#-exploratory-data-analysis-eda--key-findings)
4. [Data Preprocessing & Imputation](#-data-preprocessing--imputation)
5. [Feature Analysis](#-feature-analysis)
6. [Train-Validation Split & Modeling Pipeline](#train-validation-split--modeling-pipeline)
7. [Model Training & Results](#-model-training--results)
8. [Comparison of the 3 Core Models](#comparison-of-the-3-core-models)
9. [Generating the Submission](#-generating-the-submission)
10. [Corrections & Limitations](#corrections--limitations)
11. [Future Improvements](#-future-improvements)

---

## 🔍 Project Overview

**System Threat Forecaster** is a machine learning project for the **T12025** competition. The goal is to identify machines likely to be infected by malware before an incident escalates, based only on system properties, hardware specs, OS configuration, and antivirus telemetry. By correctly identifying susceptible systems, security measures can be applied proactively.

| Item | Details |
| :--- | :--- |
| **Competition** | MLP Project T12025 |
| **Competition Start** | Dec 26, 2024 |
| **Competition Close** | Mar 19, 2025 |
| **Task Type** | Supervised Binary Classification (`1` = Malware Detected, `0` = No Malware Detected) |
| **Training Data** | 100,000 machines × 76 columns (`train.csv`) |
| **Test Data** | 10,000 machines × 75 columns (`test.csv`) |
| **Submission Format** | `id`, `target` (10,000 rows, labels `0`/`1`) |
| **Primary Metric** | Classification Accuracy (with Precision, Recall, and F1-Score) |

---

## 📊 Dataset Description

Each row represents one machine, uniquely identified by `MachineID` (see [`Malware_Prediction_Dataset_Description.pdf`](Malware_Prediction_Dataset_Description.pdf)). The 75 input features span 8 categories:

| Category | Example Features | What It Captures |
| :--- | :--- | :--- |
| **Identifier** | `MachineID` | Unique ID for each machine |
| **Antivirus & Security** | `ProductName`, `EngineVersion`, `RealTimeProtectionState`, `IsSecureBootEnabled`, `HasTpm`, `FirewallEnabled`, `EnableLUA` | Antivirus versions, protection status, Secure Boot, TPM, UAC settings |
| **Geographic & Locale** | `CountryID`, `CityID`, `GeoRegionID`, `LocaleEnglishNameID`, `RegionIdentifier` | Machine location and regional identifiers |
| **Operating System** | `OSVersion`, `OSBuildNumber`, `PlatformType`, `Processor`, `OSArchitecture`, `OSGenuineState` | OS version, build, architecture, and licensing state |
| **Hardware** | `ProcessorCoreCount`, `TotalPhysicalRAMMB`, `PrimaryDiskCapacityMB`, `PrimaryDiskType`, `IsVirtualDevice` | CPU, RAM, disk capacity/type, device type |
| **Display & Input** | `PrimaryDisplayDiagonalInches`, `PrimaryDisplayResolutionHorizontal`, `PrimaryDisplayResolutionVertical`, `IsTouchEnabled` | Screen size, resolution, touch/pen support |
| **User Behavior** | `IsGamer` | Whether the user is identified as a gamer |
| **Date & Time** | `DateAS`, `DateOS` | Malware signature date and OS update timestamp |

### Target Distribution
The training set is almost evenly split:
- **Malware Detected (`1`):** 50.525%
- **No Malware Detected (`0`):** 49.475%

---

## 🔎 Exploratory Data Analysis (EDA) & Key Findings

Data was loaded and inspected with `.info()` and `.describe()`, then analyzed with `pandas`, `matplotlib`, and `seaborn`:

1. **Target Balance (Bar Chart):** Confirmed a ~50.5% / 49.5% split, so accuracy is a reliable metric without severe class-imbalance distortion.
2. **Product & Secure Boot Analysis (Pivot Tables & Heatmap, `ProductName` vs. `IsSecureBootEnabled`):**
   - `win8defender` accounts for the vast majority of records (96,635) with an average malware rate of **50.65%**, compared to `mse` (60 records) at **43.33%**.
   - Machines with `IsSystemProtected = 1` showed ~51.1%–51.5% detection rates across both Secure Boot states, while `IsSystemProtected = 0` showed lower rates (~34.7%–37.0%).
3. **OS Version Risk:** Malware rates varied by `OSVersion` (`6.3.0.0`: **50.82%**, `10.0.0.0`: **50.53%**, `6.1.1.0`: **45.13%**), although the chi-square test later showed the overall association is weak.
4. **Categorical Distributions & Outliers (Pie Charts & Box Plots):**
   - Analyzed 25 categorical features with 2–5 unique values, including `IsGamer`, `PlatformType`, and `DeviceFamily`, to understand user-base diversity.
   - `PrimaryDiskType`, `IsSecureBootEnabled`, and `IsGamer` were well balanced, while `EnableLUA`, `Processor`, `SMode`, and `OSArchitecture` (`arm64`) showed noticeable target variation or outliers.
5. **Time & Geography Trends:**
   - **Monthly Malware Trends (`DateAS`):** Tracked malware-rate fluctuations across signature months.
   - **High-Risk Countries (`CountryID`):** Identified the top 10 countries by average malware rate.
6. **Key Data Facts:**
   - **7** unique `OSVersion` values; at most **5** antivirus products installed on one machine.
   - **16,294** gamer-owned systems had malware detected (**15,991** after dropping rows with missing values).
   - The most frequent `RealTimeProtectionState` when `IsPassiveModeEnabled == 1` was **`0.0`**.
   - **49,926** systems had a `1366 × 768` resolution; median `TotalPhysicalRAMMB` was **4,096 MB**.
   - **Constant columns:** `IsBetaUser`, `AutoSampleSubmissionEnabled`, `DeviceFamily`, and `IsFlightsDisabled` each have a single unique value.
   - **Highest correlation pair:** `OSEdition` and `OSSkuFriendlyName` (**0.9989**).

---

## 🧹 Data Preprocessing & Imputation

The dataset has **48 numerical** and **28 non-numerical (categorical/object)** columns, with missing values in fields such as `CityID`, `RealTimeProtectionState`, `AntivirusConfigID`, `NumAntivirusProductsInstalled`, and `NumAntivirusProductsEnabled`.

- **Numerical features:** `SimpleImputer(strategy='median')`, then `RobustScaler()`
- **Categorical features:** `SimpleImputer(strategy='most_frequent')`, then `OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1)`
- **Leakage prevention:** all imputers, scalers, and encoders live **inside** the scikit-learn pipeline, so they are fitted on training data only and merely applied to validation/test data.

**Exploratory encoding/scaling checks:** `OneHotEncoder(drop='first', handle_unknown='ignore')` on low-cardinality columns (≤ 10 unique values) expanded categorical features to 82 columns, and `MinMaxScaler()` was tested on numeric features. These were exploratory and are not part of the final pipeline.

---

## 🧪 Feature Analysis

- **Chi-Square (`chi2_contingency`) significance tests against `target`:**
  - **`Processor`**: `Chi2 = 541.07`, `p = 3.22e-118` → strongest predictor (statistically significant)
  - **`PlatformType`**: `Chi2 = 8.79`, `p = 0.032` → moderate predictor (`p < 0.05`)
  - **`ProductName`**: `Chi2 = 2.20`, `p = 0.138` → weak individual association
  - **`OSVersion`**: `Chi2 = 7.75`, `p = 0.257` → weak individual association
- **Principal Component Analysis (PCA):** After `OrdinalEncoder` + `StandardScaler`, **23 principal components** are needed to explain **70%** of the total variance.

> These analyses were used for understanding the data; the final models use all available features. Engineered features are listed under [Future Improvements](#-future-improvements).

---

## Train-Validation Split & Modeling Pipeline

1. **Split:** 100,000 training samples → **80% training (80,000)** and **20% validation (20,000)** using `train_test_split(test_size=0.2, random_state=42)`.
2. **Scikit-Learn `Pipeline` + `ColumnTransformer`:** imputation, scaling, and encoding are fitted on the training split only.

```python
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer, make_column_selector as mcs
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import RobustScaler, OrdinalEncoder

df = pd.read_csv("train.csv")
X = df.drop(columns=["target", "MachineID"])
y = df["target"]

X_train, X_val, y_train, y_val = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

num_pipeline = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("scaler", RobustScaler()),
])

cat_pipeline = Pipeline([
    ("imputer", SimpleImputer(strategy="most_frequent")),
    ("ordinal", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)),
])

preprocessor = ColumnTransformer([
    ("numerical", num_pipeline, mcs(dtype_exclude="object")),
    ("categorical", cat_pipeline, mcs(dtype_include="object")),
])

X_train_trf = preprocessor.fit_transform(X_train)   # fit on training data only
X_val_trf = preprocessor.transform(X_val)           # transform only
```

---

## 🤖 Model Training & Results

Classifiers were evaluated on the 20,000-sample validation split (9,878 class `0`, 10,122 class `1`).

> ⚠️ **Results below come from the original experiment run.** See [Corrections & Limitations](#-corrections--limitations) for what changed afterwards.

| Model | Validation Accuracy | Precision (0 / 1) | Recall (0 / 1) | F1-Score (0 / 1) | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Dummy Classifier** (`most_frequent`) | **50.61%** | 0.00 / 0.51 | 0.00 / 1.00 | 0.00 / 0.67 | Baseline benchmark |
| **SGD Classifier** | **55.39%** | 0.55 / 0.56 | 0.55 / 0.56 | 0.55 / 0.56 | Linear baseline; misses non-linear patterns |
| **XGBoost Classifier** | **60.91%** | 0.60 / 0.62 | 0.62 / 0.60 | 0.61 / 0.61 | Non-linear boosting (+5.52 points over SGD) |
| **Random Forest** (`n_estimators=100`) | **61.36%** | 0.61 / 0.62 | 0.61 / 0.62 | 0.61 / 0.62 | Balanced ensemble performance |
| **LightGBM** (GridSearchCV, 3-fold) | **62.87%** | **0.63 / 0.63** | **0.60 / 0.65** | **0.62 / 0.64** | **Best model** (CV accuracy: 62.43%) |

**Excluded experiment:** an AdaBoost grid search (`learning_rate` of 5 or 10) scored 42.67%, below the baseline. This reflects a poorly chosen hyperparameter grid rather than a meaningful result, so it is not used for comparison.

### Key Model Training Code

```python
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GridSearchCV
from sklearn.metrics import accuracy_score, classification_report
from lightgbm import LGBMClassifier
import xgboost as xgb

# Baseline
dummy = DummyClassifier(strategy="most_frequent").fit(X_train_trf, y_train)

# SGD (linear baseline)
sgd_clf = SGDClassifier(random_state=42).fit(X_train_trf, y_train)

# XGBoost
xg = xgb.XGBClassifier(random_state=42).fit(X_train_trf, y_train)

# Random Forest
rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1).fit(X_train_trf, y_train)

# LightGBM with GridSearchCV, using parameters LightGBM actually supports
lgbm_grid = GridSearchCV(
    estimator=LGBMClassifier(random_state=42, verbose=-1),
    param_grid={
        "num_leaves": [31, 63],
        "learning_rate": [0.05, 0.1],
        "n_estimators": [200, 400],
        "min_child_samples": [20, 50],
    },
    cv=3, scoring="accuracy", n_jobs=-1,
)
lgbm_grid.fit(X_train_trf, y_train)
best_lgbm = lgbm_grid.best_estimator_

print("Best params:", lgbm_grid.best_params_)
print("Validation accuracy:", accuracy_score(y_val, best_lgbm.predict(X_val_trf)))
print(classification_report(y_val, best_lgbm.predict(X_val_trf)))
```

---

## Comparison of the 3 Core Models

1. **SGD Classifier — 55.39% (linear baseline)**
   - **Pros:** Fast and lightweight on large datasets.
   - **Cons:** A linear decision boundary struggles with the non-linear relationships in telemetry data.
2. **XGBoost Classifier — 60.91% (+5.52 points over SGD)**
   - **Pros:** Captures non-linear interactions and gives balanced precision/recall (~60–62%).
   - **Cons:** Needs tuning for peak performance; ran with default settings here.
3. **LightGBM Classifier — 62.87% (best model)**
   - **Pros:** Highest accuracy and best recall for infected machines (**0.65** for class `1`); efficient histogram-based training.
   - **Cons:** Can overfit if `num_leaves` and `max_depth` are not controlled.

---

## 📤 Generating the Submission

Predictions for `test.csv` are generated with the fitted preprocessor and the best LightGBM model, then saved in the format of `sample_submission.csv` (`id`, `target`).

```python
test = pd.read_csv("test.csv")
X_test_trf = preprocessor.transform(test.drop(columns=["MachineID"]))

submission = pd.DataFrame({
    "id": range(len(test)),
    "target": best_lgbm.predict(X_test_trf),
})
submission.to_csv("submission.csv", index=False)
```

> Check `sample_submission.csv` to confirm that `id` matches the row order of `test.csv`.

---

## Corrections & Limitations

- **LightGBM tuning:** the original grid included `min_samples_split` and `min_samples_leaf`, which are scikit-learn tree parameters that LightGBM ignores, so only `max_depth` effectively influenced the reported 62.87% result. The corrected grid above uses LightGBM parameters (`num_leaves`, `learning_rate`, `n_estimators`, `min_child_samples`).
- **Preprocessing order:** the original experiment imputed missing values before the train/validation split. The corrected pipeline fits all preprocessing on the training split only.
- **Evaluation:** the validation set was used both to compare models and to report the final score, so the final figure may be slightly optimistic. A separate hold-out or cross-validation would be more rigorous.
- **Difficulty of the task:** ~63% accuracy indicates a noisy, hard dataset where system configuration alone is only weakly predictive of infection.
- **Training time:** no timing benchmarks were recorded, so no speed comparison between models is claimed.

---

## 🚀 Future Improvements

- **Date features:** derive the gap between signature and OS dates, plus month and year.

```python
for col in ["DateAS", "DateOS"]:
    df[col] = pd.to_datetime(df[col], errors="coerce")
df["DaysASminusOS"] = (df["DateAS"] - df["DateOS"]).dt.days
df["AS_Month"] = df["DateAS"].dt.month
df["OS_Year"] = df["DateOS"].dt.year
```

- Drop constant columns (`IsBetaUser`, `AutoSampleSubmissionEnabled`, `DeviceFamily`, `IsFlightsDisabled`) and one of each highly correlated pair (`OSEdition` / `OSSkuFriendlyName`).
- Frequency or target encoding for high-cardinality IDs (`CityID`, `OEMModelID`, `ProcessorModelID`).
- LightGBM feature importance, SHAP analysis, and a confusion matrix.
- Stratified K-Fold cross-validation and a final leaderboard score on `test.csv`.

---

**`requirements.txt`:**
```text
numpy
pandas
matplotlib
seaborn
scipy
scikit-learn
lightgbm
xgboost
```

---

<div align="center">

**Project:** System Threat Forecaster (T12025) · **Author:** *Devansh Gupta* · **Year:** 2025

</div>
