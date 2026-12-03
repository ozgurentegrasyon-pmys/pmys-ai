import logging
import os
from pathlib import Path
import joblib

logger = logging.getLogger(__name__)
ACTIVE_MODELS = {
    "disk_model": ("disk_failure_xgboost.json", "xgboost"),
    "crash_model": ("pardus_crash_metadata.pkl", "xgboost_bundle"),
    "markov_model": ("markov_service_model.pkl", "joblib"),
    "hardware_model": ("hardware_utilization_model.pkl", "joblib"),
    "oom_classifier_model": ("oom_classifier_model.pkl", "joblib"),
    "swappiness_model": ("swappiness_regression_model.pkl", "joblib"),
    "rootkit_model": ("kernel_rootkit_model.pkl", "joblib"),
    "network_model": ("network_traffic_model.pkl", "joblib"),
}


def _load(path, loader):
    if loader == "xgboost":
        from xgboost import XGBClassifier

        model = XGBClassifier()
        model.load_model(path)
        return model
    if loader == "xgboost_bundle":
        from xgboost import XGBClassifier

        bundle = joblib.load(path)
        model = XGBClassifier()
        model.load_model(path.with_name("pardus_crash_xgboost.json"))
        bundle["model"] = model
        return bundle
    return joblib.load(path)


def load_active_models(target):
    model_dir = Path(os.environ.get("AI_MODEL_DIR", "/app/models"))
    for attribute, (filename, loader) in ACTIVE_MODELS.items():
        path = model_dir / filename
        if not path.exists():
            logger.warning("ML modeli bulunamadı", extra={"model": attribute, "path": str(path)})
            setattr(target, attribute, None)
            continue
        try:
            setattr(target, attribute, _load(path, loader))
            logger.info("ML modeli yüklendi", extra={"model": attribute})
        except Exception:
            setattr(target, attribute, None)
            logger.exception("ML modeli yüklenemedi", extra={"model": attribute, "path": str(path)})
