import math
import logging
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import KMeans
from sklearn.neural_network import MLPRegressor

logger = logging.getLogger(__name__)
PERSONAL_SYSTEM_ANOMALY_FEATURES = [
    "cpu_mean",
    "cpu_max",
    "cpu_std",
    "cpu_p95",
    "ram_mean",
    "ram_max",
    "ram_std",
    "network_mean",
    "network_max",
    "network_std",
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
]
SERVICE_MARKOV_STATES = frozenset({"A", "F", "I", "R", "S"})
PERSONAL_SSH_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "is_internal",
    "is_success",
    "is_invalid_user",
    "log_attempt_count_5m",
    "log_failed_count_5m",
    "failure_ratio_5m",
    "log_unique_source_ips_10m",
    "is_new_subnet",
]
DLP_PERSONAL_FEATURES = [
    "log_transfer_mb",
    "hour_sin",
    "hour_cos",
    "is_outbound",
    "is_external",
    "transfer_count_5m",
    "log_total_transfer_mb_5m",
]
PERSONAL_C2_FEATURES = [
    "dst_port_scaled",
    "is_external",
    "protocol_tcp",
    "protocol_udp",
    "log_connection_observations_60s",
    "persistence_ratio_60s",
    "log_unique_local_ports_60s",
    "log_unique_pids_60s",
    "mean_gap_ratio",
    "gap_std_ratio",
    "log_destination_count_10m",
    "log_unique_dst_ips_10m",
    "log_unique_dst_ports_10m",
    "is_new_destination",
    "is_new_subnet",
]
PERSONAL_RANSOMWARE_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "log_write_speed_mb_s",
    "log_read_speed_mb_s",
    "log_write_ops_s",
    "log_read_ops_s",
    "log_avg_write_kb_per_op",
    "log_avg_read_kb_per_op",
    "log_file_events_count",
    "log_changed_files_count",
    "log_sampled_files_count",
    "entropy_mean_scaled",
    "entropy_max_scaled",
    "high_entropy_ratio",
]
ROOTKIT_FEATURES = [
    "is_apt_running",
    "module_size_kb",
    "is_signed",
    "is_in_tree",
    "is_package_managed",
    "is_tainted",
]


def build_system_anomaly_features(stats, timestamp):
    hour = timestamp.hour + timestamp.minute / 60.0 + timestamp.second / 3600.0
    weekday = timestamp.weekday()
    hour_angle = 2 * np.pi * hour / 24.0
    weekday_angle = 2 * np.pi * weekday / 7.0
    return {
        "cpu_mean": float(stats.get("cpu_mean", 0)),
        "cpu_max": float(stats.get("cpu_max", 0)),
        "cpu_std": float(stats.get("cpu_std", 0)),
        "cpu_p95": float(stats.get("cpu_p95", 0)),
        "ram_mean": float(stats.get("ram_mean", 0)),
        "ram_max": float(stats.get("ram_max", 0)),
        "ram_std": float(stats.get("ram_std", 0)),
        "network_mean": float(stats.get("network_mean", 0)),
        "network_max": float(stats.get("network_max", 0)),
        "network_std": float(stats.get("network_std", 0)),
        "hour_sin": float(np.sin(hour_angle)),
        "hour_cos": float(np.cos(hour_angle)),
        "weekday_sin": float(np.sin(weekday_angle)),
        "weekday_cos": float(np.cos(weekday_angle)),
    }


def train_personal_system_anomaly(training_rows):
    if not training_rows:
        return None
    feature_rows = []
    for row in training_rows:
        stats = row.get("stats")
        timestamp = row.get("timestamp")
        if not stats or timestamp is None:
            continue
        try:
            features = build_system_anomaly_features(stats, timestamp)
            feature_rows.append(features)
        except Exception:
            continue
    if len(feature_rows) < 50:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[PERSONAL_SYSTEM_ANOMALY_FEATURES].copy()
    X = X.replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < 50:
        return None
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    model.fit(X)
    training_scores = model.score_samples(X)
    threshold = float(np.percentile(training_scores, 1))
    return {
        "type": "personal_isolation_forest_metrics",
        "model": model,
        "features": PERSONAL_SYSTEM_ANOMALY_FEATURES,
        "threshold": threshold,
        "training_sample_count": int(len(X)),
    }


def detect_personal_system_anomaly(saved_model, stats, timestamp):
    try:
        model = saved_model["model"]
        threshold = float(saved_model["threshold"])
        features = saved_model["features"]
        feature_row = build_system_anomaly_features(stats, timestamp)
        df = pd.DataFrame([feature_row])[features]
        score = float(model.score_samples(df)[0])
        is_ml_anomaly = bool(score < threshold)
        cpu_mean = float(stats.get("cpu_mean", 0))
        network_max = float(stats.get("network_max", 0))
        low_activity_suppressed = cpu_mean < 60 and network_max < 10
        emergency_guardrail = (
            float(stats.get("cpu_p95", 0)) >= 98
            and float(stats.get("ram_max", 0)) >= 95
            and (network_max >= 20)
        )
        final_anomaly = emergency_guardrail or (is_ml_anomaly and (not low_activity_suppressed))
        return {
            "is_anomaly": final_anomaly,
            "ml_anomaly": is_ml_anomaly,
            "low_activity_suppressed": low_activity_suppressed,
            "emergency_guardrail": emergency_guardrail,
            "anomaly_score": round(score, 6),
            "threshold": round(threshold, 6),
        }
    except Exception as e:
        logger.info(f"Personal System Anomaly Hatası: {e}")
        return {"error": str(e), "is_anomaly": False}


PROCESS_ANOMALY_FEATURES = [
    "log_cpu_percent",
    "log_memory_percent",
    "log_num_threads",
    "log_open_files",
    "log_connections",
    "log_io_read_mb_s",
    "log_io_write_mb_s",
    "is_running",
    "is_sleeping",
    "is_disk_sleep",
    "is_stopped",
]


def _process_safe_float(value, default=0.0):
    try:
        value = float(value)
        if not math.isfinite(value):
            return default
        return value
    except (TypeError, ValueError):
        return default


def _process_safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def build_process_features(process_data):
    cpu_percent = max(0.0, _process_safe_float(process_data.get("cpu_percent", 0)))
    memory_percent = max(0.0, _process_safe_float(process_data.get("memory_percent", 0)))
    runtime_hours = max(0.0, _process_safe_float(process_data.get("runtime_hours", 0)))
    num_threads = max(0, _process_safe_int(process_data.get("num_threads", 0)))
    open_files = max(0, _process_safe_int(process_data.get("open_files", 0)))
    connections = max(0, _process_safe_int(process_data.get("connections", 0)))
    io_read_mb_s = max(0.0, _process_safe_float(process_data.get("io_read_mb_s", 0)))
    io_write_mb_s = max(0.0, _process_safe_float(process_data.get("io_write_mb_s", 0)))
    status = str(process_data.get("status", "unknown")).strip().lower()
    is_running = int(status == "running")
    is_sleeping = int(status in {"sleeping", "idle", "waiting"})
    is_disk_sleep = int(status in {"disk-sleep", "disk_sleep"})
    is_stopped = int(status in {"stopped", "tracing-stop", "dead"})
    return {
        "log_cpu_percent": float(np.log1p(cpu_percent)),
        "log_memory_percent": float(np.log1p(memory_percent)),
        "log_runtime_hours": float(np.log1p(runtime_hours)),
        "log_num_threads": float(np.log1p(num_threads)),
        "log_open_files": float(np.log1p(open_files)),
        "log_connections": float(np.log1p(connections)),
        "log_io_read_mb_s": float(np.log1p(io_read_mb_s)),
        "log_io_write_mb_s": float(np.log1p(io_write_mb_s)),
        "is_running": is_running,
        "is_sleeping": is_sleeping,
        "is_disk_sleep": is_disk_sleep,
        "is_stopped": is_stopped,
    }


def train_personal_process_model(training_rows, contamination=0.03, min_samples=50):
    feature_rows = []
    for row in training_rows:
        if not isinstance(row, dict):
            continue
        if row.get("is_zombie") is True or str(row.get("status", "")).lower() == "zombie":
            continue
        if row.get("test_data") is True:
            continue
        try:
            feature_rows.append(build_process_features(row))
        except Exception:
            continue
    if len(feature_rows) < min_samples:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[PROCESS_ANOMALY_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < min_samples:
        return None
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    if not 0 < contamination <= 0.5:
        raise ValueError("Süreç aykırılık oranı 0 ile 0,5 arasında olmalıdır.")
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=1)
    model.fit(X_scaled)
    scores = model.score_samples(X_scaled)
    model.offset_ = np.percentile(scores, 100.0 * contamination)
    model.contamination = contamination
    training_scores = scores - model.offset_
    score_q01 = float(np.quantile(training_scores, 0.01))
    score_q05 = float(np.quantile(training_scores, 0.05))
    score_median = float(np.median(training_scores))
    return {
        "type": "personal_process_isolation_forest",
        "model": model,
        "scaler": scaler,
        "features": PROCESS_ANOMALY_FEATURES,
        "training_sample_count": int(len(X)),
        "contamination": float(contamination),
        "score_q01": round(score_q01, 6),
        "score_q05": round(score_q05, 6),
        "score_median": round(score_median, 6),
    }


def detect_personal_process_anomaly(saved_model, process_data):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        feature_row = build_process_features(process_data)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        decision_score = float(model.decision_function(X_scaled)[0])
        prediction = -1 if decision_score < 0 else 1
        score_q01 = saved_model.get("score_q01")
        if score_q01 is None:
            is_anomaly = prediction == -1
            anomaly_threshold = 0.0
        else:
            anomaly_threshold = float(score_q01)
            is_anomaly = decision_score < anomaly_threshold
        return {
            "is_anomaly": bool(is_anomaly),
            "ml_anomaly": bool(is_anomaly),
            "prediction_value": prediction,
            "anomaly_score": round(decision_score, 6),
            "anomaly_threshold": round(anomaly_threshold, 6),
            "score_q01": saved_model.get("score_q01"),
            "score_q05": saved_model.get("score_q05"),
            "score_median": saved_model.get("score_median"),
        }
    except Exception as e:
        logger.info(f"Personal Process IsolationForest Hatası: {e}")
        return {"error": str(e), "is_anomaly": False, "ml_anomaly": False}


USER_BEHAVIOR_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "activity_score",
]


def build_user_behavior_features(activity_data):
    activity_score = float(activity_data.get("activity_score", 0))
    activity_score = max(0.0, min(activity_score, 100.0))
    hour = float(activity_data.get("hour", 12))
    weekday = int(activity_data.get("weekday", 0))
    hour_angle = 2.0 * np.pi * hour / 24.0
    weekday_angle = 2.0 * np.pi * weekday / 7.0
    return {
        "hour_sin": float(np.sin(hour_angle)),
        "hour_cos": float(np.cos(hour_angle)),
        "weekday_sin": float(np.sin(weekday_angle)),
        "weekday_cos": float(np.cos(weekday_angle)),
        "activity_score": activity_score,
    }


def train_personal_user_behavior_model(training_rows, n_clusters=3, min_samples=200):
    feature_rows = []
    for row in training_rows:
        if not isinstance(row, dict):
            continue
        if row.get("sensor_available", True) is False:
            continue
        activity_score = row.get("activity_score")
        if activity_score is None:
            continue
        if row.get("test_data") is True:
            continue
        try:
            feature_rows.append(build_user_behavior_features(row))
        except (TypeError, ValueError):
            continue
    if len(feature_rows) < min_samples:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[USER_BEHAVIOR_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < min_samples:
        return None
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    cluster_count = min(n_clusters, len(X_scaled))
    if cluster_count < 2:
        return None
    model = KMeans(n_clusters=cluster_count, random_state=42, n_init=10)
    cluster_labels = model.fit_predict(X_scaled)
    all_distances = model.transform(X_scaled)
    nearest_distances = np.min(all_distances, axis=1)
    anomaly_threshold = float(np.quantile(nearest_distances, 0.99))
    cluster_profiles = {}
    original_df = df.loc[X.index].copy()
    original_df["cluster"] = cluster_labels
    for cluster_id in range(cluster_count):
        cluster_data = original_df[original_df["cluster"] == cluster_id]
        if cluster_data.empty:
            continue
        cluster_profiles[str(cluster_id)] = {
            "sample_count": int(len(cluster_data)),
            "avg_activity": round(float(cluster_data["activity_score"].mean()), 2),
        }
    return {
        "type": "personal_user_behavior_kmeans",
        "model": model,
        "scaler": scaler,
        "features": USER_BEHAVIOR_FEATURES,
        "training_sample_count": int(len(X)),
        "n_clusters": int(cluster_count),
        "anomaly_threshold": round(anomaly_threshold, 6),
        "cluster_profiles": cluster_profiles,
    }


def detect_personal_user_behavior_anomaly(saved_model, activity_data):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        threshold = float(saved_model["anomaly_threshold"])
        feature_row = build_user_behavior_features(activity_data)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        cluster = int(model.predict(X_scaled)[0])
        distances = model.transform(X_scaled)[0]
        nearest_distance = float(np.min(distances))
        is_anomaly = nearest_distance > threshold
        return {
            "is_anomaly": bool(is_anomaly),
            "ml_anomaly": bool(is_anomaly),
            "cluster": cluster,
            "distance": round(nearest_distance, 6),
            "threshold": round(threshold, 6),
        }
    except Exception as e:
        logger.info(f"Personal User Behavior KMeans Hatası: {e}")
        return {"error": str(e), "is_anomaly": False, "ml_anomaly": False}


DISK_FAILURE_FEATURES = [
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


def predict_disk_failure(model, feature_data):
    try:
        if not isinstance(feature_data, dict):
            return {"evaluated": False, "error": "invalid_features"}
        for feature in DISK_FAILURE_FEATURES:
            if feature not in feature_data:
                return {"evaluated": False, "error": f"missing_feature:{feature}"}
        df = pd.DataFrame([feature_data])[DISK_FAILURE_FEATURES]
        prediction = int(model.predict(df)[0])
        failure_probability = None
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(df)[0]
            classes = list(model.classes_)
            if 1 in classes:
                failure_probability = float(probabilities[classes.index(1)])
        return {
            "evaluated": True,
            "failure_risk": bool(prediction == 1),
            "prediction": prediction,
            "failure_probability": (
                round(failure_probability, 4) if failure_probability is not None else None
            ),
        }
    except Exception as exc:
        logger.info(f"Disk ML Tahmin Hatası: {exc}")
        return {"evaluated": False, "error": str(exc)}


APP_CLEANER_REPORT_VERSION = 2


def valid_app_inventory(rows):
    from .services.package_simulation import PACKAGE_NAME_RE

    return (
        isinstance(rows, list)
        and all(
            isinstance(row, dict)
            and isinstance(row.get("package_name"), str)
            and PACKAGE_NAME_RE.fullmatch(row["package_name"])
            for row in rows
        )
        and len({row["package_name"] for row in rows}) == len(rows)
    )


def analyze_app_cleaner(app_data):
    import os
    import joblib
    from .services.package_simulation import CRITICAL_PACKAGES, PACKAGE_NAME_RE

    model_path = os.path.join(
        os.environ.get("AI_MODEL_DIR", "/app/models"), "app_cleaner_model.pkl"
    )
    if not os.path.exists(model_path):
        return {"error": "Model bulunamadı."}
    try:
        saved = joblib.load(model_path)
        if "pipeline" not in saved or "features" not in saved:
            return {"error": "Model dosyasının yapısı geçersiz."}
        pipeline = saved["pipeline"]
        features = saved["features"]
        df = pd.DataFrame(app_data)
        if df.empty:
            return {
                "report_version": APP_CLEANER_REPORT_VERSION,
                "silinebilir_uygulamalar": [],
                "toplam_uygulama": 0,
                "bulunan_silinebilir_uygulama": 0,
                "tasarruf_edilecek_alan_kb": 0,
                "message": "Analiz edilecek uygulama bulunamadı.",
                "max_probability": 0,
            }
        num_cols = [
            "total_size_kb",
            "days_since_install",
            "days_since_last_used",
            "binary_exists",
            "has_license_file",
            "dependency_count",
            "reverse_dep_count",
            "is_background_service",
        ]
        for col in num_cols:
            if col not in df.columns:
                df[col] = 0
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)
        non_negative_cols = [
            "total_size_kb",
            "days_since_install",
            "days_since_last_used",
            "dependency_count",
            "reverse_dep_count",
        ]
        for col in non_negative_cols:
            df[col] = df[col].clip(lower=0)
        boolean_cols = ["binary_exists", "has_license_file", "is_background_service"]
        for col in boolean_cols:
            df[col] = df[col].clip(lower=0, upper=1).astype(int)
        df["days_since_last_used"] = df["days_since_last_used"].clip(upper=3650)
        df["size_category"] = pd.cut(
            df["total_size_kb"],
            bins=[0, 1024, 51200, 512000, float("inf")],
            labels=[0, 1, 2, 3],
            include_lowest=True,
        ).astype(float)
        df["risk_skoru"] = df["days_since_last_used"] / 365 * np.log1p(df["total_size_kb"] / 1024)
        df["bagimlilik_orani"] = df["reverse_dep_count"] / (df["dependency_count"] + 1)
        df["sadece_kutuphane"] = (
            (df["binary_exists"] == 0) & (df["reverse_dep_count"] > 0)
        ).astype(int)
        df["atil_skor"] = (df["days_since_last_used"] / (df["days_since_install"] + 1)).clip(
            upper=10
        )
        missing_features = [feature for feature in features if feature not in df.columns]
        if missing_features:
            return {"error": "Model için gerekli feature'lar eksik: " + ", ".join(missing_features)}
        X = df[features].replace([np.inf, -np.inf], 0).fillna(0)
        if not hasattr(pipeline, "predict_proba"):
            return {"error": "Model olasılık tahmini desteklemiyor."}
        probabilities = np.asarray(pipeline.predict_proba(X), dtype=float)
        if hasattr(pipeline, "classes_"):
            classes = list(pipeline.classes_)
        elif hasattr(pipeline, "named_steps") and len(pipeline.named_steps) > 0:
            final_estimator = list(pipeline.named_steps.values())[-1]
            if not hasattr(final_estimator, "classes_"):
                return {"error": "Model sınıf bilgisi bulunamadı."}
            classes = list(final_estimator.classes_)
        else:
            return {"error": "Model sınıf bilgisi bulunamadı."}
        if len(classes) != 2 or set(classes) != {0, 1}:
            return {"error": "Modelin uygulama sınıfları geçersiz."}
        if (
            probabilities.shape != (len(df), len(classes))
            or not np.isfinite(probabilities).all()
            or not ((probabilities >= 0) & (probabilities <= 1)).all()
            or not np.allclose(probabilities.sum(axis=1), 1.0, rtol=1e-6, atol=1e-8)
        ):
            return {"error": "Model geçersiz tahmin değerleri üretti."}
        silinebilir_olasiligi = probabilities[:, classes.index(1)]
        df["silinebilir_olasiligi"] = silinebilir_olasiligi
        max_prob = float(df["silinebilir_olasiligi"].max())
        avg_usage_days = float(df["days_since_last_used"].mean())
        logger.info(f" ML Analizi Sonucu: {len(df)} paket incelendi.")
        logger.info(f"   - Max Silinebilirlik Olasılığı: %{round(max_prob * 100, 2)}")
        logger.info(f"   - Ortalama Son Kullanım: {round(avg_usage_days, 1)} gün.")
        korunan_paketler = {
            *CRITICAL_PACKAGES,
            "pmys-agent",
            "dash",
            "systemd-sysv",
            "apt-utils",
            "init",
            "login",
            "passwd",
            "grep",
            "sed",
            "findutils",
            "util-linux",
            "mount",
            "tar",
            "gzip",
            "udev",
            "procps",
            "hostname",
            "base-files",
            "base-passwd",
            "debianutils",
            "diffutils",
            "e2fsprogs",
            "ncurses-base",
            "ncurses-bin",
        }
        korunan_on_ekler = (
            "firmware-",
            "linux-image",
            "linux-headers",
            "linux-modules",
            "linux-base",
            "linux-kbuild",
            "grub",
            "systemd",
            "libc",
            "initramfs",
            "shim-",
            "bootloader",
            "network-manager",
            "xserver-xorg",
            "mesa-",
            "libgl",
            "libegl",
            "libdrm",
        )

        def paket_korunuyor_mu(row):
            name = row.get("package_name")
            if not isinstance(name, str) or not PACKAGE_NAME_RE.fullmatch(name):
                return True
            package_name = name.split(":", 1)[0]
            raw = app_data[row.name]
            if raw.get("usage_signal_available") is not True:
                return True
            if any(type(raw.get(key)) is not int or raw[key] < 0 for key in non_negative_cols):
                return True
            if any(
                raw.get(key) not in (0, 1) for key in ("binary_exists", "is_background_service")
            ):
                return True
            if package_name in korunan_paketler:
                return True
            if package_name.startswith(korunan_on_ekler):
                return True
            if int(row.get("is_background_service", 0)) == 1:
                return True
            if float(row.get("reverse_dep_count", 0)) > 0:
                return True
            if int(row.get("binary_exists", 0)) == 0 and float(row.get("dependency_count", 0)) > 0:
                return True
            return False

        threshold = 0.8
        aday_maskesi = df["silinebilir_olasiligi"] >= threshold
        koruma_maskesi = df.apply(paket_korunuyor_mu, axis=1)
        silinebilir = df[aday_maskesi & ~koruma_maskesi].copy()
        silinebilir = silinebilir.sort_values(by="silinebilir_olasiligi", ascending=False)
        results = []
        toplam_kb = 0.0
        for _, row in silinebilir.iterrows():
            probability = float(row["silinebilir_olasiligi"])
            size_kb = max(float(row.get("total_size_kb", 0)), 0)
            if probability >= 0.9:
                risk_seviyesi = "Düşük"
            else:
                risk_seviyesi = "Orta"
            results.append(
                {
                    "package_name": str(row.get("package_name", "Bilinmeyen")),
                    "total_size_kb": round(size_kb, 2),
                    "silinebilir_olasiligi": round(probability * 100, 2),
                    "risk_seviyesi": risk_seviyesi,
                    "aciklama": "Kritik sistem, firmware, servis ve bağımlılık filtrelerinden geçti.",
                }
            )
            toplam_kb += size_kb
        message = ""
        if len(results) == 0:
            if avg_usage_days < 2:
                message = "Sistemdeki uygulamalar yakın zamanda kullanılmış görünüyor. Güvenli kaldırma adayı bulunamadı."
            else:
                message = f"Model ve güvenlik filtreleri sonucunda uygun kaldırma adayı bulunamadı. En yüksek model skoru: %{round(max_prob * 100, 1)}"
        else:
            message = "Gösterilen paketler olası kaldırma adaylarıdır. Silme işleminden önce paket yöneticisi bağımlılık kontrolü yapılmalıdır."
        return {
            "report_version": APP_CLEANER_REPORT_VERSION,
            "silinebilir_uygulamalar": results,
            "toplam_uygulama": len(df),
            "bulunan_silinebilir_uygulama": len(results),
            "tasarruf_edilecek_alan_kb": round(toplam_kb, 2),
            "message": message,
            "max_probability": round(max_prob * 100, 2),
        }
    except Exception as e:
        return {"error": f"Analiz hatası: {str(e)}"}


def analyze_load_trends(client_id):
    from datetime import timedelta
    from django.utils.timezone import localtime, now
    from client.models import ClientLog

    from .services.measurements import cpu_percent

    end = now()
    logs = ClientLog.objects.filter(
        client_id=client_id,
        action="system_stats_raw",
        timestamp__gte=end - timedelta(days=7),
        timestamp__lte=end,
    ).values("timestamp", "details")
    totals = [0.0] * 24
    counts = [0] * 24
    for log in logs.iterator():
        details = log["details"]
        if not isinstance(details, dict) or details.get("test_data") is True:
            continue
        cpu = cpu_percent(details)
        if cpu is not None:
            hour = localtime(log["timestamp"]).hour
            totals[hour] += cpu
            counts[hour] += 1
    return [
        {
            "hour": f"{hour:02d}:00",
            "load": round(total / count, 2) if count else None,
            "samples": count,
        }
        for hour, (total, count) in enumerate(zip(totals, counts))
    ]


CRASH_FEATURES = [
    "cpu_mean",
    "cpu_max",
    "cpu_std",
    "ram_mean",
    "ram_max",
    "ram_std",
    "swap_mean",
    "swap_max",
    "cpu_temp_mean",
    "cpu_temp_max",
    "io_wait_mean",
    "io_wait_max",
    "cpu_delta",
    "ram_delta",
    "swap_delta",
    "temp_delta",
    "io_wait_delta",
    "cpu_temp_available",
    "io_wait_available",
    "swap_configured",
]


def _crash_numeric(value):
    if value is None:
        return np.nan
    try:
        return float(value)
    except (TypeError, ValueError):
        return np.nan


def _crash_delta(current_stats, previous_stats, feature):
    current = _crash_numeric(current_stats.get(feature))
    previous = _crash_numeric(previous_stats.get(feature))
    if np.isnan(current) or np.isnan(previous):
        return np.nan
    return float(current - previous)


def predict_system_crash(saved_model_dict, current_stats, previous_stats):
    try:
        if not isinstance(saved_model_dict, dict):
            return {"evaluated": False, "error": "invalid_model_bundle"}
        if "model" not in saved_model_dict or "features" not in saved_model_dict:
            return {"evaluated": False, "error": "invalid_model_bundle"}
        if not isinstance(current_stats, dict):
            return {"evaluated": False, "error": "invalid_current_stats"}
        if not isinstance(previous_stats, dict):
            return {"evaluated": False, "error": "previous_window_missing"}
        model = saved_model_dict["model"]
        expected_features = saved_model_dict["features"]
        feature_data = {
            "cpu_mean": _crash_numeric(current_stats.get("cpu_mean")),
            "cpu_max": _crash_numeric(current_stats.get("cpu_max")),
            "cpu_std": _crash_numeric(current_stats.get("cpu_std")),
            "ram_mean": _crash_numeric(current_stats.get("ram_mean")),
            "ram_max": _crash_numeric(current_stats.get("ram_max")),
            "ram_std": _crash_numeric(current_stats.get("ram_std")),
            "swap_mean": _crash_numeric(current_stats.get("swap_mean")),
            "swap_max": _crash_numeric(current_stats.get("swap_max")),
            "cpu_temp_mean": _crash_numeric(current_stats.get("cpu_temp_mean")),
            "cpu_temp_max": _crash_numeric(current_stats.get("cpu_temp_max")),
            "io_wait_mean": _crash_numeric(current_stats.get("io_wait_mean")),
            "io_wait_max": _crash_numeric(current_stats.get("io_wait_max")),
            "cpu_delta": _crash_delta(current_stats, previous_stats, "cpu_mean"),
            "ram_delta": _crash_delta(current_stats, previous_stats, "ram_mean"),
            "swap_delta": _crash_delta(current_stats, previous_stats, "swap_mean"),
            "temp_delta": _crash_delta(current_stats, previous_stats, "cpu_temp_mean"),
            "io_wait_delta": _crash_delta(current_stats, previous_stats, "io_wait_mean"),
            "cpu_temp_available": int(current_stats.get("cpu_temp_available", 0)),
            "io_wait_available": int(current_stats.get("io_wait_available", 0)),
            "swap_configured": int(current_stats.get("swap_configured", 0)),
        }
        missing_contract_features = [
            feature for feature in expected_features if feature not in feature_data
        ]
        if missing_contract_features:
            return {
                "evaluated": False,
                "error": "model_feature_contract_mismatch:" + ",".join(missing_contract_features),
            }
        df = pd.DataFrame([feature_data])[expected_features]
        prediction = int(model.predict(df)[0])
        crash_probability = None
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(df)[0]
            classes = list(model.classes_)
            if 1 in classes:
                crash_probability = float(probabilities[classes.index(1)])
        alert_threshold = float(saved_model_dict.get("alert_probability_threshold", 0.8))
        return {
            "evaluated": True,
            "crash_risk": bool(prediction == 1),
            "prediction": prediction,
            "crash_probability": (
                round(crash_probability, 4)
                if crash_probability is not None and np.isfinite(crash_probability)
                else None
            ),
            "alert_probability_threshold": alert_threshold,
            "features": {
                name: value if np.isfinite(value) else None for name, value in feature_data.items()
            },
            "model_version": saved_model_dict.get("version", 1),
        }
    except Exception as exc:
        logger.info(f"Pardus Crash Prediction Hatası: {exc}")
        return {"evaluated": False, "error": str(exc)}


def analyze_markov_sequence(saved_model, sequence):
    try:
        if not isinstance(saved_model, dict):
            return {"evaluated": False, "error": "invalid_model"}
        normal_matrix = saved_model.get("normal_matrix")
        loop_matrix = saved_model.get("loop_matrix")
        if not isinstance(normal_matrix, dict) or not isinstance(loop_matrix, dict):
            return {"evaluated": False, "error": "invalid_markov_matrices"}
        if not isinstance(sequence, list):
            return {"evaluated": False, "error": "invalid_sequence"}
        cleaned_sequence = [
            str(state).upper() for state in sequence if str(state).upper() in SERVICE_MARKOV_STATES
        ]
        if len(cleaned_sequence) < 3:
            return {
                "evaluated": False,
                "error": "sequence_too_short",
                "sequence_length": len(cleaned_sequence),
            }
        epsilon = float(saved_model.get("epsilon", 0.001))
        prior_normal = float(saved_model.get("prior_normal", 0.5))
        prior_loop = float(saved_model.get("prior_loop", 0.5))
        prior_normal = max(prior_normal, epsilon)
        prior_loop = max(prior_loop, epsilon)
        log_prob_normal = math.log(prior_normal)
        log_prob_loop = math.log(prior_loop)
        transition_count = 0
        for index in range(len(cleaned_sequence) - 1):
            state_from = cleaned_sequence[index]
            state_to = cleaned_sequence[index + 1]
            prob_normal = float(normal_matrix.get(state_from, {}).get(state_to, epsilon))
            prob_loop = float(loop_matrix.get(state_from, {}).get(state_to, epsilon))
            prob_normal = max(prob_normal, epsilon)
            prob_loop = max(prob_loop, epsilon)
            log_prob_normal += math.log(prob_normal)
            log_prob_loop += math.log(prob_loop)
            transition_count += 1
        log_difference = log_prob_loop - log_prob_normal
        clipped_difference = max(-60.0, min(60.0, log_difference))
        loop_probability = 1.0 / (1.0 + math.exp(-clipped_difference))
        threshold = float(saved_model.get("alert_probability_threshold", 0.85))
        model_loop = loop_probability >= threshold
        return {
            "evaluated": True,
            "is_loop": bool(model_loop),
            "model_loop": bool(model_loop),
            "loop_probability": round(loop_probability, 4),
            "confidence": round(loop_probability * 100, 2),
            "normal_score": round(log_prob_normal, 4),
            "loop_score": round(log_prob_loop, 4),
            "transition_count": transition_count,
            "sequence_length": len(cleaned_sequence),
            "alert_probability_threshold": threshold,
            "model_version": saved_model.get("version", 1),
        }
    except Exception as exc:
        return {"evaluated": False, "error": str(exc)}


def build_ssh_features(connection_data):
    hour = float(connection_data.get("hour", 12))
    weekday = int(connection_data.get("weekday", 0))
    hour_angle = 2.0 * np.pi * hour / 24.0
    weekday_angle = 2.0 * np.pi * weekday / 7.0
    try:
        attempt_count_5m = max(1, int(connection_data.get("attempt_count_5m", 1)))
    except (TypeError, ValueError):
        attempt_count_5m = 1
    try:
        failed_count_5m = max(0, int(connection_data.get("failed_count_5m", 0)))
    except (TypeError, ValueError):
        failed_count_5m = 0
    try:
        failure_ratio_5m = float(connection_data.get("failure_ratio_5m", 0))
    except (TypeError, ValueError):
        failure_ratio_5m = 0.0
    failure_ratio_5m = max(0.0, min(failure_ratio_5m, 1.0))
    try:
        unique_source_ips_10m = max(1, int(connection_data.get("unique_source_ips_10m", 1)))
    except (TypeError, ValueError):
        unique_source_ips_10m = 1
    return {
        "hour_sin": float(np.sin(hour_angle)),
        "hour_cos": float(np.cos(hour_angle)),
        "weekday_sin": float(np.sin(weekday_angle)),
        "weekday_cos": float(np.cos(weekday_angle)),
        "is_internal": int(connection_data.get("is_internal", 0)),
        "is_success": int(connection_data.get("is_success", 0)),
        "is_invalid_user": int(connection_data.get("is_invalid_user", 0)),
        "log_attempt_count_5m": float(np.log1p(attempt_count_5m)),
        "log_failed_count_5m": float(np.log1p(failed_count_5m)),
        "failure_ratio_5m": failure_ratio_5m,
        "log_unique_source_ips_10m": float(np.log1p(unique_source_ips_10m)),
        "is_new_subnet": int(connection_data.get("is_new_subnet", 0)),
    }


def train_personal_ssh_model(training_rows, contamination=0.03, min_samples=50):
    feature_rows = []
    for row in training_rows:
        if not isinstance(row, dict):
            continue
        if row.get("test_data") is True:
            continue
        if row.get("baseline_eligible", True) is False:
            continue
        try:
            feature_rows.append(build_ssh_features(row))
        except Exception:
            continue
    if len(feature_rows) < min_samples:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[PERSONAL_SSH_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < min_samples:
        return None
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    model = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=42, n_jobs=-1
    )
    model.fit(X_scaled)
    training_scores = model.decision_function(X_scaled)
    return {
        "type": "personal_ssh_isolation_forest",
        "model": model,
        "scaler": scaler,
        "features": PERSONAL_SSH_FEATURES,
        "training_sample_count": int(len(X)),
        "contamination": float(contamination),
        "score_q01": round(float(np.quantile(training_scores, 0.01)), 6),
        "score_q05": round(float(np.quantile(training_scores, 0.05)), 6),
        "score_median": round(float(np.median(training_scores)), 6),
    }


def detect_personal_ssh_anomaly(saved_model, connection_data):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        feature_row = build_ssh_features(connection_data)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        prediction = int(model.predict(X_scaled)[0])
        decision_score = float(model.decision_function(X_scaled)[0])
        is_anomaly = prediction == -1
        return {
            "is_anomaly": bool(is_anomaly),
            "ml_anomaly": bool(is_anomaly),
            "prediction_value": prediction,
            "anomaly_score": round(decision_score, 6),
            "score_q01": saved_model.get("score_q01"),
            "score_q05": saved_model.get("score_q05"),
            "score_median": saved_model.get("score_median"),
        }
    except Exception as e:
        logger.info(f"Personal SSH IsolationForest Hatası: {e}")
        return {"error": str(e), "is_anomaly": False, "ml_anomaly": False}


def build_dlp_features(transfer_data):
    direction = transfer_data.get("direction", "outbound")
    is_outbound = 1 if direction == "outbound" else 0
    transfer_mb = max(0.0, float(transfer_data.get("transfer_mb", 0)))
    total_5m = max(0.0, float(transfer_data.get("total_transfer_mb_5m", transfer_mb)))
    transfer_count_5m = max(1, int(transfer_data.get("transfer_count_5m", 1)))
    hour = float(transfer_data.get("hour", 12))
    hour_angle = 2 * np.pi * hour / 24.0
    return {
        "log_transfer_mb": float(np.log1p(transfer_mb)),
        "hour_sin": float(np.sin(hour_angle)),
        "hour_cos": float(np.cos(hour_angle)),
        "is_outbound": is_outbound,
        "is_external": int(transfer_data.get("is_external", 0)),
        "transfer_count_5m": transfer_count_5m,
        "log_total_transfer_mb_5m": float(np.log1p(total_5m)),
    }


def train_personal_dlp_model(training_rows, contamination=0.03):
    feature_rows = []
    for row in training_rows:
        try:
            feature_rows.append(build_dlp_features(row))
        except Exception:
            continue
    if len(feature_rows) < 20:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[DLP_PERSONAL_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < 20:
        return None
    preliminary_scaler = StandardScaler()
    X_scaled = preliminary_scaler.fit_transform(X)
    prelim_neighbors = min(20, len(X_scaled) - 1)
    preliminary_lof = LocalOutlierFactor(n_neighbors=prelim_neighbors, contamination=contamination)
    preliminary_prediction = preliminary_lof.fit_predict(X_scaled)
    inlier_mask = preliminary_prediction == 1
    X_clean = X.loc[inlier_mask].copy()
    if len(X_clean) < 20:
        X_clean = X.copy()
    scaler = StandardScaler()
    X_clean_scaled = scaler.fit_transform(X_clean)
    n_neighbors = min(20, len(X_clean_scaled) - 1)
    model = LocalOutlierFactor(n_neighbors=n_neighbors, contamination=contamination, novelty=True)
    model.fit(X_clean_scaled)
    return {
        "type": "personal_dlp_lof",
        "model": model,
        "scaler": scaler,
        "features": DLP_PERSONAL_FEATURES,
        "training_sample_count": int(len(X_clean)),
        "n_neighbors": int(n_neighbors),
    }


def detect_personal_dlp_anomaly(saved_model, transfer_data):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        feature_row = build_dlp_features(transfer_data)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        prediction = int(model.predict(X_scaled)[0])
        decision_score = float(model.decision_function(X_scaled)[0])
        is_ml_anomaly = prediction == -1
        return {
            "is_anomaly": bool(is_ml_anomaly),
            "ml_anomaly": bool(is_ml_anomaly),
            "prediction_value": prediction,
            "lof_score": round(decision_score, 6),
        }
    except Exception as e:
        logger.info(f"Personal DLP LOF Hatası: {e}")
        return {"error": str(e), "is_anomaly": False, "ml_anomaly": False}


def _c2_safe_float(value, default=0.0):
    try:
        value = float(value)
        if not math.isfinite(value):
            return default
        return value
    except (TypeError, ValueError):
        return default


def _c2_safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def build_c2_features(connection_data):
    dst_port = max(0, min(_c2_safe_int(connection_data.get("dst_port", 0)), 65535))
    protocol = str(connection_data.get("protocol", "")).lower()
    observations = max(0, _c2_safe_int(connection_data.get("connection_observations_60s", 0)))
    persistence = max(
        0.0, min(_c2_safe_float(connection_data.get("persistence_ratio_60s", 0)), 1.0)
    )
    unique_local_ports = max(0, _c2_safe_int(connection_data.get("unique_local_ports_60s", 0)))
    unique_pids = max(0, _c2_safe_int(connection_data.get("unique_pids_60s", 0)))
    window_seconds = max(1.0, _c2_safe_float(connection_data.get("window_seconds", 60), 60.0))
    mean_gap = max(0.0, _c2_safe_float(connection_data.get("mean_gap_seconds", 0)))
    gap_std = max(0.0, _c2_safe_float(connection_data.get("gap_std_seconds", 0)))
    destination_count_10m = max(1, _c2_safe_int(connection_data.get("destination_count_10m", 1)))
    unique_dst_ips_10m = max(1, _c2_safe_int(connection_data.get("unique_dst_ips_10m", 1)))
    unique_dst_ports_10m = max(1, _c2_safe_int(connection_data.get("unique_dst_ports_10m", 1)))
    return {
        "dst_port_scaled": dst_port / 65535.0,
        "is_external": int(connection_data.get("is_external", 0)),
        "protocol_tcp": int(protocol == "tcp"),
        "protocol_udp": int(protocol == "udp"),
        "log_connection_observations_60s": float(np.log1p(observations)),
        "persistence_ratio_60s": persistence,
        "log_unique_local_ports_60s": float(np.log1p(unique_local_ports)),
        "log_unique_pids_60s": float(np.log1p(unique_pids)),
        "mean_gap_ratio": min(mean_gap / window_seconds, 1.0),
        "gap_std_ratio": min(gap_std / window_seconds, 1.0),
        "log_destination_count_10m": float(np.log1p(destination_count_10m)),
        "log_unique_dst_ips_10m": float(np.log1p(unique_dst_ips_10m)),
        "log_unique_dst_ports_10m": float(np.log1p(unique_dst_ports_10m)),
        "is_new_destination": int(connection_data.get("is_new_destination", 0)),
        "is_new_subnet": int(connection_data.get("is_new_subnet", 0)),
    }


def train_personal_c2_model(training_rows, min_samples=500):
    feature_rows = []
    for row in training_rows:
        if not isinstance(row, dict):
            continue
        if row.get("test_data") is True:
            continue
        if row.get("baseline_eligible", True) is False:
            continue
        try:
            feature_rows.append(build_c2_features(row))
        except Exception:
            continue
    if len(feature_rows) < min_samples:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[PERSONAL_C2_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < min_samples:
        return None
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    feature_count = X_scaled.shape[1]
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(8, 4, 8),
        activation="relu",
        solver="adam",
        max_iter=1000,
        random_state=42,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=20,
    )
    autoencoder.fit(X_scaled, X_scaled)
    reconstructed = autoencoder.predict(X_scaled)
    sample_mse = np.mean(np.power(X_scaled - reconstructed, 2), axis=1)
    threshold = float(np.quantile(sample_mse, 0.99))
    return {
        "type": "personal_c2_autoencoder",
        "model": autoencoder,
        "scaler": scaler,
        "features": PERSONAL_C2_FEATURES,
        "threshold": round(threshold, 8),
        "training_sample_count": int(len(X)),
        "training_mse_median": round(float(np.median(sample_mse)), 8),
        "training_mse_q95": round(float(np.quantile(sample_mse, 0.95)), 8),
        "training_mse_q99": round(float(np.quantile(sample_mse, 0.99)), 8),
        "feature_count": int(feature_count),
    }


def detect_personal_c2_anomaly(saved_model, connection_data):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        threshold = float(saved_model["threshold"])
        feature_row = build_c2_features(connection_data)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        reconstruction = model.predict(X_scaled)
        mse = float(np.mean(np.power(X_scaled - reconstruction, 2)))
        is_anomaly = mse > threshold
        return {
            "is_anomaly": bool(is_anomaly),
            "ml_anomaly": bool(is_anomaly),
            "mse_score": round(mse, 8),
            "threshold": round(threshold, 8),
            "mse_ratio": round(mse / threshold if threshold > 0 else 0.0, 4),
        }
    except Exception as e:
        logger.info(f"Personal C2 Autoencoder Hatası: {e}")
        return {"error": str(e), "is_anomaly": False, "ml_anomaly": False}


def analyze_hardware_utilization(saved_model, stats):
    try:
        if not isinstance(saved_model, dict):
            return {"evaluated": False, "error": "invalid_model_bundle"}
        required_keys = [
            "model",
            "scaler",
            "features",
            "idle_cluster_id",
            "overload_cluster_id",
        ]
        missing_model_keys = [key for key in required_keys if key not in saved_model]
        if missing_model_keys:
            return {
                "evaluated": False,
                "error": "incompatible_hardware_model:" + ",".join(missing_model_keys),
            }
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        expected_features = saved_model["features"]
        idle_cluster = int(saved_model["idle_cluster_id"])
        overload_cluster = int(saved_model["overload_cluster_id"])
        missing_features = [feature for feature in expected_features if stats.get(feature) is None]
        if missing_features:
            return {
                "evaluated": False,
                "error": "missing_hardware_features:" + ",".join(missing_features),
            }
        feature_data = {}
        for feature in expected_features:
            try:
                value = float(stats[feature])
            except (TypeError, ValueError):
                return {
                    "evaluated": False,
                    "error": "invalid_hardware_feature:" + feature,
                }
            if not np.isfinite(value):
                return {
                    "evaluated": False,
                    "error": "invalid_hardware_feature:" + feature,
                }
            feature_data[feature] = value
        df = pd.DataFrame([feature_data])[expected_features]
        scaled = scaler.transform(df)
        cluster_prediction = int(model.predict(scaled)[0])
        status = "normal"
        if cluster_prediction == idle_cluster:
            status = "idle"
        elif cluster_prediction == overload_cluster:
            status = "overload"
        cluster_distance = None
        if hasattr(model, "transform"):
            distances = model.transform(scaled)[0]
            cluster_distance = float(distances[cluster_prediction])
        return {
            "evaluated": True,
            "status": status,
            "cluster_id": cluster_prediction,
            "cluster_distance": (
                round(cluster_distance, 4) if cluster_distance is not None else None
            ),
            "model_version": saved_model.get("version", 2),
        }
    except Exception as exc:
        logger.info(f"Hardware ML Analiz Hatası: {exc}")
        return {"evaluated": False, "error": str(exc)}


def _ransomware_safe_float(value, default=0.0):
    try:
        value = float(value)
        if not math.isfinite(value):
            return default
        return value
    except (TypeError, ValueError):
        return default


def _ransomware_safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def has_ransomware_behavioral_evidence(
    stats, min_changed_files=3, min_entropy=6.5, min_high_entropy_ratio=0.2
):
    if not isinstance(stats, dict):
        return False
    if stats.get("entropy_available") is not True:
        return False
    changed_files = max(0, _ransomware_safe_int(stats.get("changed_files_count", 0)))
    sampled_files = max(0, _ransomware_safe_int(stats.get("sampled_files_count", 0)))
    entropy_mean = max(0.0, _ransomware_safe_float(stats.get("entropy_mean", 0)))
    high_entropy_ratio = max(
        0.0, min(_ransomware_safe_float(stats.get("high_entropy_ratio", 0)), 1.0)
    )
    return bool(
        changed_files >= max(1, int(min_changed_files))
        and sampled_files > 0
        and (
            entropy_mean >= float(min_entropy)
            or high_entropy_ratio >= float(min_high_entropy_ratio)
        )
    )


def build_ransomware_features(stats):
    hour = _ransomware_safe_float(stats.get("hour", 12), 12)
    weekday = _ransomware_safe_int(stats.get("weekday", 0), 0)
    hour_angle = 2.0 * np.pi * hour / 24.0
    weekday_angle = 2.0 * np.pi * weekday / 7.0
    write_speed = max(0.0, _ransomware_safe_float(stats.get("write_speed_mb_s", 0)))
    read_speed = max(0.0, _ransomware_safe_float(stats.get("read_speed_mb_s", 0)))
    write_ops = max(0.0, _ransomware_safe_float(stats.get("write_ops_s", 0)))
    read_ops = max(0.0, _ransomware_safe_float(stats.get("read_ops_s", 0)))
    avg_write_kb = max(0.0, _ransomware_safe_float(stats.get("avg_write_kb_per_op", 0)))
    avg_read_kb = max(0.0, _ransomware_safe_float(stats.get("avg_read_kb_per_op", 0)))
    file_events = max(0, _ransomware_safe_int(stats.get("file_events_count", 0)))
    changed_files = max(0, _ransomware_safe_int(stats.get("changed_files_count", 0)))
    sampled_files = max(0, _ransomware_safe_int(stats.get("sampled_files_count", 0)))
    entropy_mean = max(0.0, min(_ransomware_safe_float(stats.get("entropy_mean", 0)), 8.0))
    entropy_max = max(0.0, min(_ransomware_safe_float(stats.get("entropy_max", 0)), 8.0))
    high_entropy_ratio = max(
        0.0, min(_ransomware_safe_float(stats.get("high_entropy_ratio", 0)), 1.0)
    )
    return {
        "hour_sin": float(np.sin(hour_angle)),
        "hour_cos": float(np.cos(hour_angle)),
        "weekday_sin": float(np.sin(weekday_angle)),
        "weekday_cos": float(np.cos(weekday_angle)),
        "log_write_speed_mb_s": float(np.log1p(write_speed)),
        "log_read_speed_mb_s": float(np.log1p(read_speed)),
        "log_write_ops_s": float(np.log1p(write_ops)),
        "log_read_ops_s": float(np.log1p(read_ops)),
        "log_avg_write_kb_per_op": float(np.log1p(avg_write_kb)),
        "log_avg_read_kb_per_op": float(np.log1p(avg_read_kb)),
        "log_file_events_count": float(np.log1p(file_events)),
        "log_changed_files_count": float(np.log1p(changed_files)),
        "log_sampled_files_count": float(np.log1p(sampled_files)),
        "entropy_mean_scaled": entropy_mean / 8.0,
        "entropy_max_scaled": entropy_max / 8.0,
        "high_entropy_ratio": high_entropy_ratio,
    }


def train_personal_ransomware_model(training_rows, contamination=0.02, min_samples=1000):
    feature_rows = []
    for row in training_rows:
        if not isinstance(row, dict):
            continue
        if row.get("test_data") is True:
            continue
        if row.get("entropy_available") is not True:
            continue
        try:
            feature_rows.append(build_ransomware_features(row))
        except Exception:
            continue
    if len(feature_rows) < min_samples:
        return None
    df = pd.DataFrame(feature_rows)
    X = df[PERSONAL_RANSOMWARE_FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
    if len(X) < min_samples:
        return None
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    model = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=42, n_jobs=-1
    )
    model.fit(X_scaled)
    training_scores = model.decision_function(X_scaled)
    return {
        "type": "personal_ransomware_isolation_forest",
        "model": model,
        "scaler": scaler,
        "features": PERSONAL_RANSOMWARE_FEATURES,
        "training_sample_count": int(len(X)),
        "contamination": float(contamination),
        "score_q01": round(float(np.quantile(training_scores, 0.01)), 6),
        "score_q05": round(float(np.quantile(training_scores, 0.05)), 6),
        "score_median": round(float(np.median(training_scores)), 6),
    }


def detect_personal_ransomware_anomaly(saved_model, stats):
    try:
        model = saved_model["model"]
        scaler = saved_model["scaler"]
        features = saved_model["features"]
        feature_row = build_ransomware_features(stats)
        df = pd.DataFrame([feature_row])[features]
        X_scaled = scaler.transform(df)
        prediction = int(model.predict(X_scaled)[0])
        anomaly_score = float(model.decision_function(X_scaled)[0])
        score_q01 = saved_model.get("score_q01")
        if score_q01 is None:
            anomaly_threshold = 0.0
            is_anomaly = prediction == -1
        else:
            anomaly_threshold = float(score_q01)
            is_anomaly = anomaly_score < anomaly_threshold
        return {
            "is_anomaly": bool(is_anomaly),
            "ml_anomaly": bool(is_anomaly),
            "prediction_value": prediction,
            "anomaly_score": round(anomaly_score, 6),
            "anomaly_threshold": round(anomaly_threshold, 6),
            "score_q01": saved_model.get("score_q01"),
            "score_q05": saved_model.get("score_q05"),
            "score_median": saved_model.get("score_median"),
        }
    except Exception as exc:
        logger.info(f"Personal Ransomware IsolationForest Hatası: {exc}")
        return {"error": str(exc), "is_anomaly": False, "ml_anomaly": False}


OOM_MODEL_FEATURES = [
    "cpu_usage",
    "ram_usage",
    "uptime_hours",
    "nice_value",
    "is_system_user",
]


def select_oom_target(saved_model, oom_data):
    try:
        model = saved_model["model"]
        expected_features = saved_model.get("features", OOM_MODEL_FEATURES)
        processes = oom_data.get("processes", [])
        if not isinstance(processes, list):
            return {"target_found": False, "reason": "invalid_process_list"}
        candidates = []
        for proc in processes:
            if not isinstance(proc, dict):
                continue
            try:
                pid = int(proc.get("pid", 0))
            except (TypeError, ValueError):
                continue
            if pid <= 1:
                continue
            try:
                is_system_user = int(proc.get("is_system_user", 1))
            except (TypeError, ValueError):
                is_system_user = 1
            if is_system_user == 1:
                continue
            feature_data = {}
            valid = True
            for feature in expected_features:
                if feature not in proc:
                    valid = False
                    break
                feature_data[feature] = proc[feature]
            if not valid:
                continue
            df = pd.DataFrame([feature_data])
            prediction = int(model.predict(df)[0])
            if prediction != 1:
                continue
            expendable_probability = None
            if hasattr(model, "predict_proba"):
                probabilities = model.predict_proba(df)[0]
                classes = list(model.classes_)
                if 1 in classes:
                    class_index = classes.index(1)
                    expendable_probability = float(probabilities[class_index])
            candidate = dict(proc)
            candidate["expendable_probability"] = (
                round(expendable_probability, 4) if expendable_probability is not None else None
            )
            candidates.append(candidate)
        if not candidates:
            return {"target_found": False, "reason": "no_safe_candidate"}
        best_target = max(candidates, key=lambda item: float(item.get("rss_mb", 0) or 0))
        return {
            "target_found": True,
            "target_process": best_target,
            "candidate_count": len(candidates),
            "decision": "recommendation_only",
        }
    except Exception as exc:
        logger.info(f"OOM ML Analiz Hatası: {exc}")
        return {"target_found": False, "error": str(exc)}


SWAPPINESS_MODEL_FEATURES = [
    "ram_usage",
    "swap_usage",
    "cpu_usage",
    "disk_io",
    "swap_out_mb_s",
    "swap_is_zram",
]


def optimize_swappiness(saved_model, stats):
    try:
        model = saved_model["model"]
        expected_features = saved_model.get("features", SWAPPINESS_MODEL_FEATURES)
        feature_data = {}
        for feature in expected_features:
            if feature not in stats:
                return {
                    "optimization_needed": False,
                    "error": f"missing_feature:{feature}",
                }
            feature_data[feature] = stats[feature]
        df = pd.DataFrame([feature_data])
        raw_prediction = float(model.predict(df)[0])
        min_value = int(saved_model.get("min_value", 0))
        max_value = int(saved_model.get("max_value", 100))
        raw_prediction = max(min_value, min(raw_prediction, max_value))
        recommended_value = int(round(raw_prediction / 5.0) * 5)
        recommended_value = max(min_value, min(recommended_value, max_value))
        prediction_std = None
        if hasattr(model, "estimators_"):
            tree_input = df.to_numpy()
            tree_predictions = [
                float(estimator.predict(tree_input)[0]) for estimator in model.estimators_
            ]
            prediction_std = float(np.std(tree_predictions))
        current_swappiness = int(stats.get("current_swappiness", 60))
        difference = abs(recommended_value - current_swappiness)
        sufficient_difference = difference >= 10
        uncertainty_acceptable = prediction_std is None or prediction_std <= 15.0
        optimization_needed = sufficient_difference and uncertainty_acceptable
        if not sufficient_difference:
            reason = "difference_too_small"
        elif not uncertainty_acceptable:
            reason = "model_uncertainty_high"
        else:
            reason = "optimization_recommended"
        return {
            "optimization_needed": bool(optimization_needed),
            "recommended_value": recommended_value,
            "current_value": current_swappiness,
            "difference": difference,
            "prediction_std": (round(prediction_std, 3) if prediction_std is not None else None),
            "reason": reason,
            "model_version": saved_model.get("version", 1),
        }
    except Exception as exc:
        logger.info(f"Swappiness Regresyon Hatası: {exc}")
        return {"optimization_needed": False, "error": str(exc)}


def detect_rootkit(model, stats):
    try:
        if not isinstance(stats, dict):
            return {"evaluated": False, "is_rootkit": False, "error": "invalid_stats"}
        if stats.get("metadata_available") is not True:
            return {
                "evaluated": False,
                "is_rootkit": False,
                "reason": "module_metadata_unavailable",
            }
        feature_data = {}
        for feature in ROOTKIT_FEATURES:
            if feature not in stats:
                return {
                    "evaluated": False,
                    "is_rootkit": False,
                    "error": f"missing_feature:{feature}",
                }
            feature_data[feature] = stats[feature]
        df = pd.DataFrame([feature_data])
        prediction = int(model.predict(df)[0])
        rootkit_probability = None
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(df)[0]
            classes = list(model.classes_)
            if 1 in classes:
                rootkit_probability = float(probabilities[classes.index(1)])
        suspicious_evidence_count = sum(
            [
                int(stats.get("is_apt_running", 0) == 0),
                int(stats.get("is_signed", 1) == 0),
                int(stats.get("is_in_tree", 1) == 0),
                int(stats.get("is_package_managed", 1) == 0),
                int(stats.get("is_tainted", 0) == 1),
            ]
        )
        return {
            "evaluated": True,
            "is_rootkit": bool(prediction == 1),
            "prediction_value": prediction,
            "rootkit_probability": (
                round(rootkit_probability, 4) if rootkit_probability is not None else None
            ),
            "suspicious_evidence_count": suspicious_evidence_count,
        }
    except Exception as exc:
        logger.info(f"Rootkit ML Analiz Hatası: {exc}")
        return {"evaluated": False, "is_rootkit": False, "error": str(exc)}


NETWORK_TRAFFIC_FEATURES = [
    "upload_kbps",
    "download_kbps",
    "out_packet_rate_sec",
    "in_packet_rate_sec",
    "avg_out_packet_size",
    "avg_in_packet_size",
    "upload_download_ratio",
    "small_out_packet_ratio",
    "flow_duration_sec",
    "protocol_udp",
]
NETWORK_TRAFFIC_LABELS = {
    0: "web",
    1: "download_update",
    2: "video_streaming",
    3: "suspicious_tunnel",
}


def classify_network_traffic(model, stats):
    try:
        if not isinstance(stats, dict):
            return {"evaluated": False, "error": "invalid_stats"}
        feature_data = {}
        for feature in NETWORK_TRAFFIC_FEATURES:
            if feature not in stats:
                return {"evaluated": False, "error": f"missing_feature:{feature}"}
            feature_data[feature] = stats[feature]
        df = pd.DataFrame([feature_data])
        prediction = int(model.predict(df)[0])
        confidence = None
        probabilities_dict = {}
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(df)[0]
            classes = list(model.classes_)
            for index, class_value in enumerate(classes):
                probabilities_dict[int(class_value)] = round(float(probabilities[index]), 4)
            if prediction in classes:
                confidence = float(probabilities[classes.index(prediction)])
        return {
            "evaluated": True,
            "traffic_type": prediction,
            "traffic_label": NETWORK_TRAFFIC_LABELS.get(prediction, "unknown"),
            "confidence": round(confidence, 4) if confidence is not None else None,
            "class_probabilities": probabilities_dict,
        }
    except Exception as exc:
        logger.info(f"Network Traffic Classification Hatası: {exc}")
        return {"evaluated": False, "error": str(exc)}
