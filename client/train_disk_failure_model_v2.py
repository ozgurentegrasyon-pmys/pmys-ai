import os
import warnings
import joblib
import numpy as np
import pandas as pd
import xgboost
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

RANDOM_STATE = 42
SAMPLE_COUNT = 8000
MODEL_DIR = os.path.join(os.path.dirname(__file__), "ml-models")
CANDIDATE_PATH = os.path.join(MODEL_DIR, "disk_failure_xgboost_v2_candidate.pkl")
FEATURES = [
    "smart_5_raw",
    "smart_197_raw",
    "smart_198_raw",
    "smart_9_raw",
    "smart_194_raw",
    "smart_5_raw_delta1",
    "smart_5_raw_roll7_mean",
    "smart_5_raw_roll7_std",
    "smart_197_raw_delta1",
    "smart_197_raw_roll7_mean",
    "smart_197_raw_roll7_std",
    "smart_198_raw_delta1",
    "smart_198_raw_roll7_mean",
    "smart_198_raw_roll7_std",
    "smart_9_raw_delta1",
    "smart_9_raw_roll7_mean",
    "smart_9_raw_roll7_std",
    "smart_194_raw_delta1",
    "smart_194_raw_roll7_mean",
    "smart_194_raw_roll7_std",
    "disk_age_years",
    "capacity_gb",
]
TEMPORAL_FEATURES = [
    feature
    for feature in FEATURES
    if "_delta1" in feature or "_roll7_mean" in feature or "_roll7_std" in feature
]
rng = np.random.default_rng(RANDOM_STATE)


def sequence_features(values, field, counter=True):
    values = np.asarray(values, dtype=float)
    current = float(values[-1])
    previous = float(values[-2])
    delta = current - previous
    if counter:
        delta = max(0.0, delta)
    return {
        f"{field}_raw": current,
        f"{field}_raw_delta1": float(delta),
        f"{field}_raw_roll7_mean": float(np.mean(values)),
        f"{field}_raw_roll7_std": float(np.std(values)),
    }


def stable_counter_sequence(target, maximum_growth):
    total_growth = rng.uniform(0.0, maximum_growth)
    start = max(0.0, target - total_growth)
    values = np.linspace(start, target, 8)
    noise = rng.normal(0.0, max(0.05, maximum_growth / 20.0), 8)
    values = values + noise
    values = np.clip(values, 0.0, None)
    values = np.maximum.accumulate(values)
    return values


def degrading_counter_sequence(target, minimum_growth, maximum_growth):
    total_growth = rng.uniform(minimum_growth, maximum_growth)
    start = max(0.0, target - total_growth)
    progress = np.linspace(0.0, 1.0, 8) ** 1.7
    values = start + (target - start) * progress
    values += rng.normal(0.0, 0.15, 8)
    values = np.clip(values, 0.0, None)
    values = np.maximum.accumulate(values)
    return values


def generate_profile(failure_label):
    smart_5_target = float(rng.gamma(shape=2.0, scale=8.0))
    smart_197_target = float(rng.gamma(shape=2.0, scale=10.0))
    smart_198_target = float(rng.gamma(shape=1.5, scale=3.0))
    if rng.random() < 0.15:
        smart_5_target += rng.uniform(40.0, 120.0)
    if rng.random() < 0.15:
        smart_197_target += rng.uniform(50.0, 150.0)
    if failure_label == 0:
        smart_5 = stable_counter_sequence(smart_5_target, maximum_growth=2.0)
        smart_197 = stable_counter_sequence(smart_197_target, maximum_growth=2.5)
        smart_198 = stable_counter_sequence(smart_198_target, maximum_growth=1.0)
        temperature_target = float(rng.normal(38.0, 7.0))
        temperatures = temperature_target + rng.normal(0.0, 2.0, 8)
    else:
        smart_5 = degrading_counter_sequence(
            smart_5_target, minimum_growth=4.0, maximum_growth=30.0
        )
        smart_197 = degrading_counter_sequence(
            smart_197_target, minimum_growth=6.0, maximum_growth=40.0
        )
        smart_198 = degrading_counter_sequence(
            smart_198_target, minimum_growth=2.0, maximum_growth=12.0
        )
        temperature_target = float(rng.normal(43.0, 8.0))
        temperature_start = temperature_target - rng.uniform(2.0, 10.0)
        temperatures = np.linspace(temperature_start, temperature_target, 8)
        temperatures += rng.normal(0.0, 1.0, 8)
    temperatures = np.clip(temperatures, 20.0, 85.0)
    power_on_end = float(rng.uniform(500.0, 50000.0))
    power_on_increment = float(rng.uniform(6.0, 24.0))
    smart_9 = power_on_end - np.arange(7, -1, -1) * power_on_increment
    capacity_gb = float(rng.choice([128, 256, 500, 512, 1000, 2000, 4000]))
    features = {}
    features.update(sequence_features(smart_5, "smart_5", counter=True))
    features.update(sequence_features(smart_197, "smart_197", counter=True))
    features.update(sequence_features(smart_198, "smart_198", counter=True))
    features.update(sequence_features(smart_9, "smart_9", counter=True))
    features.update(sequence_features(temperatures, "smart_194", counter=False))
    features["disk_age_years"] = float(smart_9[-1] / 8760.0)
    features["capacity_gb"] = capacity_gb
    return features


rows = []
labels = []
for index in range(SAMPLE_COUNT):
    label = int(index % 2)
    rows.append(generate_profile(label))
    labels.append(label)
X = pd.DataFrame(rows)[FEATURES]
y = np.asarray(labels, dtype=int)
X_train, X_temp, y_train, y_temp = train_test_split(
    X, y, test_size=0.3, random_state=RANDOM_STATE, stratify=y
)
X_validation, X_test, y_validation, y_test = train_test_split(
    X_temp, y_temp, test_size=0.5, random_state=RANDOM_STATE, stratify=y_temp
)
model = XGBClassifier(
    n_estimators=250,
    max_depth=4,
    learning_rate=0.05,
    subsample=0.9,
    colsample_bytree=0.9,
    min_child_weight=3,
    reg_lambda=1.5,
    objective="binary:logistic",
    eval_metric="logloss",
    random_state=RANDOM_STATE,
    n_jobs=4,
)
model.fit(X_train, y_train)


def evaluate(name, features, labels):
    prediction = model.predict(features)
    probability = model.predict_proba(features)[:, 1]
    print("\n" + "=" * 70)
    print(name)
    print("=" * 70)
    print("accuracy:", round(accuracy_score(labels, prediction), 4))
    print("precision:", round(precision_score(labels, prediction), 4))
    print("recall:", round(recall_score(labels, prediction), 4))
    print("f1:", round(f1_score(labels, prediction), 4))
    print("roc_auc:", round(roc_auc_score(labels, probability), 4))
    print("confusion_matrix:")
    print(confusion_matrix(labels, prediction))
    return roc_auc_score(labels, probability)


print("XGBoost runtime:", xgboost.__version__)
print("Dataset:", len(X))
print("Train:", len(X_train))
print("Validation:", len(X_validation))
print("Final test:", len(X_test))
validation_auc = evaluate("VALIDATION", X_validation, y_validation)
test_auc = evaluate("FINAL TEST", X_test, y_test)
importance_pairs = sorted(
    zip(FEATURES, model.feature_importances_), key=lambda item: item[1], reverse=True
)
print("\n" + "=" * 70)
print("TOP FEATURE IMPORTANCES")
print("=" * 70)
for feature, importance in importance_pairs:
    print(f"{feature:35s}", round(float(importance), 6))
importance_map = dict(importance_pairs)
temporal_importance = sum(
    (float(importance_map.get(feature, 0.0)) for feature in TEMPORAL_FEATURES)
)
raw_critical_importance = float(importance_map.get("smart_5_raw", 0.0)) + float(
    importance_map.get("smart_197_raw", 0.0)
)
print("\nTemporal feature importance total:", round(temporal_importance, 6))
print("SMART 5 + SMART 197 raw importance:", round(raw_critical_importance, 6))
if validation_auc < 0.9:
    raise RuntimeError("Validation ROC-AUC beklenen minimum seviyenin altında.")
if test_auc < 0.9:
    raise RuntimeError("Final test ROC-AUC beklenen minimum seviyenin altında.")
if temporal_importance < 0.5:
    raise RuntimeError("Temporal feature'lar yeterince kullanılmıyor. Model kaydedilmedi.")
os.makedirs(MODEL_DIR, exist_ok=True)
joblib.dump(model, CANDIDATE_PATH)
print("\nCandidate model saved:")
print(CANDIDATE_PATH)
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    reloaded_model = joblib.load(CANDIDATE_PATH)
serialization_warnings = [str(warning.message) for warning in caught]
print("\n" + "=" * 70)
print("SERIALIZATION CHECK")
print("=" * 70)
if serialization_warnings:
    for warning in serialization_warnings:
        print(warning)
else:
    print("warnings: 0")
loaded_features = list(reloaded_model.feature_names_in_)
print("feature contract match:", loaded_features == FEATURES)
if loaded_features != FEATURES:
    raise RuntimeError("Model feature contract uyuşmuyor.")
print("\nNOT: Bu metrikler kontrollü sentetik prototype dataset üzerindedir.")
print("Gerçek saha disklerinde doğrulanmış production accuracy olarak sunulmamalıdır.")
