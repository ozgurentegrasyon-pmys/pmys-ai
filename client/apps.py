from django.apps import AppConfig
import logging
import os

import numpy as np
import time
from datetime import timedelta
from django.utils.timezone import localtime, now
from client.ml_utils import predict_disk_failure

logger = logging.getLogger(__name__)


class ClientConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "client"
    disk_model = None
    crash_model = None
    thread_started = False
    markov_model = None
    hardware_model = None
    oom_classifier_model = None
    swappiness_model = None
    rootkit_model = None
    network_model = None

    def check_disk_failure(self, client, smart_data):
        from client.models import ClientLog

        prediction = (
            predict_disk_failure(self.disk_model, smart_data) if self.disk_model else {}
        )
        if prediction.get("evaluated") and prediction.get("failure_risk"):
            if not ClientLog.objects.filter(
                client=client,
                action="SECURITY_ALERT",
                details__alert_type="disk_failure",
                timestamp__gte=now() - timedelta(minutes=5),
            ).exists():
                ClientLog.objects.create(
                    client=client,
                    action="SECURITY_ALERT",
                    details={
                        "reason": "Yüksek Disk Arıza Riski (XGBoost)",
                        "alert_type": "disk_failure",
                        "action_taken": False,
                        "smart_summary": smart_data,
                    },
                )
                logger.info(f" DISK FAILURE DETECTED: {client.hostname}")

    def database_cleanup_task(self):
        from client.models import ClientLog
        from client.services.package_simulation import expire_stale_package_simulations

        time.sleep(10)
        while True:
            try:
                cutoff = now() - timedelta(hours=24)
                deleted_count, _ = ClientLog.objects.filter(
                    action="system_stats_raw", timestamp__lt=cutoff
                ).delete()
                if deleted_count > 0:
                    logger.info(
                        f" Veritabanı Temizliği: {deleted_count} eski ham metrik silindi."
                    )
                expired_jobs = expire_stale_package_simulations()
                if expired_jobs > 0:
                    logger.info(
                        "Paket simülasyonu zaman aşımı: %s pending iş sonlandırıldı.",
                        expired_jobs,
                    )
            except Exception as e:
                logger.info(f" Temizlik hatası: {e}")
            time.sleep(3600)

    def handle_app_usage_data(self, uuid, data):
        from client.models import Client, ClientLog

        client = Client.objects.filter(uuid=uuid).first()
        if client:
            app_data = data.get("details")
            if not isinstance(app_data, list):
                legacy_app_data = data.get("app_data")
                app_data = legacy_app_data if isinstance(legacy_app_data, list) else []
            ClientLog.objects.create(
                client=client, action="app_usage_data", details=app_data
            )
            from client.ml_utils import analyze_app_cleaner

            result = analyze_app_cleaner(app_data)
            ClientLog.objects.create(
                client=client, action="APP_CLEANER_REPORT", details=result
            )
            logger.info(
                f" {client.hostname} için App Cleaner raporu üretildi ve kaydedildi."
            )

    def handle_security_audit(self, uuid, data):
        from client.models import Client, ClientSecurityAudit

        client = Client.objects.filter(uuid=uuid).first()
        if client:
            configs = data.get("configs", {})
            patches = data.get("patches", {})
            ClientSecurityAudit.objects.update_or_create(
                client=client,
                defaults={
                    "sshd_config": configs.get("sshd_config", ""),
                    "password_policy": configs.get("password_policy", ""),
                    "pending_patches": patches.get("bekleyen_yamalar", []),
                    "total_missing_patches": patches.get("toplam_eksik", 0),
                    "last_audit_time": now(),
                },
            )

    def handle_zombie_report(self, uuid, data):
        from client.models import Client, ClientZombieReport

        client = Client.objects.filter(uuid=uuid).first()
        if client:
            ClientZombieReport.objects.create(
                client=client,
                total_processes=data.get("total", 0),
                zombie_count=data.get("zombie_count", 0),
                critical_count=data.get("critical", 0),
                warning_count=data.get("warning", 0),
                top_risky_processes=data.get("top_risky", []),
            )

    def check_connections(self):
        from client.models import Client
        from client.services.heartbeat import get_offline_timeout_seconds

        time.sleep(5)
        while True:
            try:
                offline_seconds = get_offline_timeout_seconds()
                cutoff = now() - timedelta(seconds=offline_seconds)
                inactive_clients = Client.objects.filter(
                    last_seen__lt=cutoff, status="Online"
                )
                for client in inactive_clients:
                    client.status = "Offline"
                    client.is_active = False
                    client.save(update_fields=["status", "is_active"])
                    logger.info(
                        "İstemci offline işaretlendi",
                        extra={
                            "client_uuid": client.uuid,
                            "offline_after_seconds": offline_seconds,
                        },
                    )
            except Exception as e:
                logger.info(f" Bağlantı kontrol hatası: {e}")
            time.sleep(30)

    def publish_user_policies(self, user, client=None):
        from policy.delivery import queue_user_policies

        queue_user_policies(user, client=client)

    def process_telemetry(self, data):
        from client.models import Client, ClientLog

        uuid = data.get("uuid")
        action = data.get("action", "login")
        stats = data.get("stats")
        client = Client.objects.filter(uuid=uuid).first()
        if action in ["system_stats", "heartbeat"]:
            from client.services.heartbeat import process_heartbeat

            client, _ = process_heartbeat(data)
        elif action == "system_anomaly_check":
            from client.ml_utils import detect_personal_system_anomaly
            from client.adaptive_ml import get_client_system_anomaly_model

            stats = data.get("details", {})
            if client and stats:
                personal_state = get_client_system_anomaly_model(client)
                model_source = personal_state.get("source", "learning")
                evaluated = False
                is_anomaly = False
                result = {}
                if personal_state.get("ready"):
                    result = detect_personal_system_anomaly(
                        personal_state["model"], stats, localtime(now())
                    )
                    evaluated = True
                    is_anomaly = bool(result.get("is_anomaly", False))
                else:
                    logger.info(
                        f" SYSTEM ANOMALY LEARNING: {client.hostname} | reason={personal_state.get('reason')} | samples={personal_state.get('sample_count', 0)} | days={personal_state.get('history_days', 0)}"
                    )
                metric_details = dict(stats)
                if evaluated:
                    metric_details["training_eligible"] = not is_anomaly
                else:
                    metric_details["training_eligible"] = True
                metric_details["model_source"] = model_source
                metric_details["ml_evaluated"] = evaluated
                metric_details["ml_anomaly"] = is_anomaly if evaluated else None
                metric_details["baseline_samples"] = personal_state.get(
                    "sample_count", 0
                )
                metric_details["baseline_days"] = personal_state.get("history_days", 0)
                metric_details["learning_reason"] = (
                    None
                    if personal_state.get("ready")
                    else personal_state.get("reason")
                )
                if evaluated and "anomaly_score" in result:
                    metric_details["anomaly_score"] = result["anomaly_score"]
                ClientLog.objects.create(
                    client=client, action="system_metric_window", details=metric_details
                )
                if evaluated and is_anomaly:
                    if not ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="resource_anomaly",
                        timestamp__gte=now() - timedelta(minutes=3),
                    ).exists():
                        cpu_mean = stats.get("cpu_mean", 0)
                        cpu_max = stats.get("cpu_max", 0)
                        ram_mean = stats.get("ram_mean", 0)
                        net_mean = stats.get("network_mean", 0)
                        detay = f"İstemcinin normal kullanım profilinden sapma tespit edildi. CPU Ort: %{cpu_mean}, CPU Max: %{cpu_max}, RAM Ort: %{ram_mean}, Ağ Ort: {net_mean} MB/s"
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "resource_anomaly",
                                "reason": detay,
                                "action_taken": False,
                                "cpu": cpu_mean,
                                "ram": ram_mean,
                                "net": net_mean,
                                "cpu_max": cpu_max,
                                "risk_score": 8,
                                "model_source": model_source,
                                "anomaly_score": result.get("anomaly_score"),
                                "threshold": result.get("threshold"),
                                "baseline_samples": personal_state.get(
                                    "sample_count", 0
                                ),
                                "baseline_days": personal_state.get("history_days", 0),
                            },
                        )
                        logger.info(
                            f" KAYNAK ANOMALİSİ: {client.hostname} -> {detay} [Model={model_source}]"
                        )
        elif action == "crash_prediction_check":
            from client.ml_utils import predict_system_crash

            stats = data.get("details", {})
            if client and isinstance(stats, dict):
                current_time = now()
                previous_log = (
                    ClientLog.objects.filter(
                        client=client, action="crash_metric_window"
                    )
                    .order_by("-timestamp")
                    .first()
                )
                previous_stats = previous_log.details if previous_log else None
                ml_result = {
                    "evaluated": False,
                    "error": "warmup_previous_window_missing",
                }
                if self.crash_model and previous_stats:
                    ml_result = predict_system_crash(
                        self.crash_model, stats, previous_stats
                    )
                stored_stats = dict(stats)
                stored_stats["ml_evaluated"] = bool(ml_result.get("evaluated", False))
                stored_stats["crash_probability"] = ml_result.get("crash_probability")
                stored_stats["model_version"] = ml_result.get("model_version")
                ClientLog.objects.create(
                    client=client, action="crash_metric_window", details=stored_stats
                )
                if not ml_result.get("evaluated"):
                    logger.info(
                        f" CRASH PREDICTION: {client.hostname} | warmup/error={ml_result.get('error')}"
                    )
                else:
                    probability = float(ml_result.get("crash_probability") or 0)
                    threshold = float(ml_result.get("alert_probability_threshold", 0.8))
                    crash_risk = bool(ml_result.get("crash_risk"))
                    risk_reasons = []
                    cpu_max = float(stats.get("cpu_max", 0) or 0)
                    ram_max = float(stats.get("ram_max", 0) or 0)
                    swap_max = float(stats.get("swap_max", 0) or 0)
                    temp_max = stats.get("cpu_temp_max")
                    io_wait_max = stats.get("io_wait_max")
                    feature_values = ml_result.get("features", {})
                    if cpu_max >= 95:
                        risk_reasons.append(f"CPU tepe kullanımı %{round(cpu_max, 1)}")
                    if ram_max >= 95:
                        risk_reasons.append(f"RAM tepe kullanımı %{round(ram_max, 1)}")
                    if stats.get("swap_configured") == 1 and swap_max >= 85:
                        risk_reasons.append(f"Swap kullanımı %{round(swap_max, 1)}")
                    if temp_max is not None:
                        try:
                            if float(temp_max) >= 85:
                                risk_reasons.append(
                                    f"CPU sıcaklığı {round(float(temp_max), 1)}°C"
                                )
                        except (TypeError, ValueError):
                            pass
                    if io_wait_max is not None:
                        try:
                            if float(io_wait_max) >= 40:
                                risk_reasons.append(
                                    f"I/O wait %{round(float(io_wait_max), 1)}"
                                )
                        except (TypeError, ValueError):
                            pass
                    ram_delta = feature_values.get("ram_delta")
                    swap_delta = feature_values.get("swap_delta")
                    temp_delta = feature_values.get("temp_delta")
                    try:
                        if (
                            ram_delta is not None
                            and (not np.isnan(ram_delta))
                            and (ram_delta >= 10)
                        ):
                            risk_reasons.append(
                                f"RAM kısa sürede +%{round(ram_delta, 1)} arttı"
                            )
                    except Exception:
                        pass
                    try:
                        if (
                            swap_delta is not None
                            and (not np.isnan(swap_delta))
                            and (swap_delta >= 10)
                        ):
                            risk_reasons.append(
                                f"Swap kısa sürede +%{round(swap_delta, 1)} arttı"
                            )
                    except Exception:
                        pass
                    try:
                        if (
                            temp_delta is not None
                            and (not np.isnan(temp_delta))
                            and (temp_delta >= 8)
                        ):
                            risk_reasons.append(
                                f"CPU sıcaklığı kısa sürede +{round(temp_delta, 1)}°C arttı"
                            )
                    except Exception:
                        pass
                    supporting_signal = bool(risk_reasons)
                    should_alert = (
                        crash_risk and probability >= threshold and supporting_signal
                    )
                    if should_alert:
                        duplicate_exists = ClientLog.objects.filter(
                            client=client,
                            action="SECURITY_ALERT",
                            details__alert_type="crash_prediction",
                            timestamp__gte=current_time - timedelta(minutes=15),
                        ).exists()
                        if not duplicate_exists:
                            reason_text = " + ".join(risk_reasons)
                            tam_mesaj = f"Kısa dönem sistem çökme riski tespit edildi. Model olasılığı: %{round(probability * 100, 1)}. Destekleyen sinyaller: {reason_text}. Sistem yöneticisi tarafından kaynak kullanımı ve kernel loglarının incelenmesi önerilir."
                            ClientLog.objects.create(
                                client=client,
                                action="SECURITY_ALERT",
                                details={
                                    "alert_type": "crash_prediction",
                                    "reason": tam_mesaj,
                                    "crash_probability": probability,
                                    "model_version": ml_result.get("model_version"),
                                    "cpu_mean": stats.get("cpu_mean"),
                                    "cpu_max": stats.get("cpu_max"),
                                    "ram_mean": stats.get("ram_mean"),
                                    "ram_max": stats.get("ram_max"),
                                    "swap_mean": stats.get("swap_mean"),
                                    "swap_max": stats.get("swap_max"),
                                    "cpu_temp_mean": stats.get("cpu_temp_mean"),
                                    "cpu_temp_max": stats.get("cpu_temp_max"),
                                    "io_wait_mean": stats.get("io_wait_mean"),
                                    "io_wait_max": stats.get("io_wait_max"),
                                    "cpu_delta": feature_values.get("cpu_delta"),
                                    "ram_delta": ram_delta,
                                    "swap_delta": swap_delta,
                                    "temp_delta": temp_delta,
                                    "action_taken": False,
                                    "risk_score": 8,
                                },
                            )
                            logger.info(
                                f" CRASH RISK: {client.hostname} | probability={probability} | {reason_text}"
                            )
        elif action == "user_activity":
            from client.ml_utils import detect_personal_user_behavior_anomaly
            from client.adaptive_behavior import (
                get_user_behavior_model,
                normalize_behavior_username,
            )

            activity = data.get("details", {})
            if client and isinstance(activity, dict):
                username = normalize_behavior_username(activity.get("username"))
                sensor_available = bool(activity.get("sensor_available", True))
                activity_score = activity.get("activity_score")
                valid_activity = False
                if sensor_available and activity_score is not None:
                    try:
                        activity_score = float(activity_score)
                        valid_activity = 0.0 <= activity_score <= 100.0
                    except (TypeError, ValueError):
                        valid_activity = False
                current_local_time = localtime(now())
                hour = current_local_time.hour + current_local_time.minute / 60.0
                weekday = current_local_time.weekday()
                enriched_activity = dict(activity)
                enriched_activity["username"] = username
                enriched_activity["sensor_available"] = sensor_available
                enriched_activity["activity_score"] = (
                    activity_score if valid_activity else None
                )
                enriched_activity["hour"] = round(hour, 4)
                enriched_activity["weekday"] = weekday
                behavior_state = get_user_behavior_model(client, username)
                model_source = behavior_state.get("source", "learning")
                evaluated = False
                is_anomaly = False
                result = {}
                if valid_activity and behavior_state.get("ready"):
                    result = detect_personal_user_behavior_anomaly(
                        behavior_state["model"], enriched_activity
                    )
                    evaluated = "error" not in result
                    if evaluated:
                        is_anomaly = bool(result.get("ml_anomaly", False))
                elif not valid_activity:
                    logger.info(
                        f" USER ACTIVITY SENSOR: {client.hostname} | user={username} | geçerli aktivite verisi yok."
                    )
                elif not behavior_state.get("ready"):
                    logger.info(
                        f" USER BEHAVIOR LEARNING: {client.hostname} | user={username} | reason={behavior_state.get('reason')} | samples={behavior_state.get('sample_count', 0)} | days={behavior_state.get('history_days', 0)}"
                    )
                enriched_activity["model_source"] = model_source
                enriched_activity["ml_evaluated"] = evaluated
                enriched_activity["ml_anomaly"] = is_anomaly if evaluated else None
                enriched_activity["baseline_samples"] = behavior_state.get(
                    "sample_count", 0
                )
                enriched_activity["baseline_days"] = behavior_state.get(
                    "history_days", 0
                )
                enriched_activity["learning_reason"] = (
                    None
                    if behavior_state.get("ready")
                    else behavior_state.get("reason")
                )
                if evaluated:
                    enriched_activity["cluster"] = result.get("cluster")
                    enriched_activity["distance"] = result.get("distance")
                    enriched_activity["threshold"] = result.get("threshold")
                ClientLog.objects.create(
                    client=client, action="user_activity", details=enriched_activity
                )
                if evaluated and is_anomaly:
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="user_behavior_anomaly",
                        details__username=username,
                        timestamp__gte=now() - timedelta(minutes=30),
                    ).exists()
                    if not duplicate_exists:
                        display_hour = current_local_time.strftime("%H:%M")
                        detay = f"Kullanıcının öğrenilmiş aktivite/mesai profilinden sapma tespit edildi. Kullanıcı: {username}, Saat: {display_hour}, Aktivite: %{round(activity_score, 2)}, K-Means uzaklığı: {result.get('distance')} (kişisel eşik: {result.get('threshold')})."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "user_behavior_anomaly",
                                "reason": detay,
                                "action_taken": False,
                                "username": username,
                                "activity_score": round(activity_score, 2),
                                "hour": round(hour, 4),
                                "weekday": weekday,
                                "cluster": result.get("cluster"),
                                "distance": result.get("distance"),
                                "threshold": result.get("threshold"),
                                "model_source": model_source,
                                "baseline_samples": behavior_state.get(
                                    "sample_count", 0
                                ),
                                "baseline_days": behavior_state.get("history_days", 0),
                                "risk_score": 7,
                            },
                        )
                        logger.info(
                            f" USER BEHAVIOR ANOMALY: {client.hostname} | user={username} | distance={result.get('distance')} | threshold={result.get('threshold')}"
                        )
        elif action == "network_traffic_classify":
            from client.ml_utils import classify_network_traffic

            stats = data.get("details", {})
            if self.network_model and isinstance(stats, dict):
                result = classify_network_traffic(self.network_model, stats)
                if result.get("evaluated"):
                    traffic_type = result.get("traffic_type")
                    confidence = float(result.get("confidence") or 0)
                    upload = float(stats.get("upload_kbps", 0) or 0)
                    download = float(stats.get("download_kbps", 0) or 0)
                    out_rate = float(stats.get("out_packet_rate_sec", 0) or 0)
                    avg_out_size = float(stats.get("avg_out_packet_size", 0) or 0)
                    upload_ratio = float(stats.get("upload_download_ratio", 0) or 0)
                    small_out_ratio = float(stats.get("small_out_packet_ratio", 0) or 0)
                    small_packet_tunnel_signal = (
                        out_rate >= 20
                        and small_out_ratio >= 0.75
                        and (upload_ratio >= 2.0)
                    )
                    bulk_exfil_signal = (
                        upload >= 256 and upload_ratio >= 5.0 and (out_rate >= 20)
                    )
                    strong_suspicious_signal = (
                        small_packet_tunnel_signal or bulk_exfil_signal
                    )
                    should_alert = (
                        traffic_type == 3
                        and confidence >= 0.75
                        and strong_suspicious_signal
                    )
                    if should_alert:
                        process_name = stats.get("process_name")
                        process_available = bool(
                            stats.get("process_attribution_available", False)
                        )
                        pid = stats.get("pid")
                        remote_ip = stats.get("remote_ip")
                        if process_available:
                            process_text = (
                                f"'{process_name}' (PID: {pid}) ile ilişkili "
                            )
                        else:
                            process_text = "Prosese güvenilir şekilde atıf yapılamayan "
                        duplicate_exists = ClientLog.objects.filter(
                            client=client,
                            action="SECURITY_ALERT",
                            details__alert_type="suspicious_network_tunnel",
                            details__remote_ip=remote_ip,
                            timestamp__gte=now() - timedelta(minutes=15),
                        ).exists()
                        if not duplicate_exists:
                            signals = []
                            if small_packet_tunnel_signal:
                                signals.append(
                                    "yüksek oranda küçük outbound paket ve yön asimetrisi"
                                )
                            if bulk_exfil_signal:
                                signals.append(
                                    "yüksek outbound veri hacmi ve upload/download asimetrisi"
                                )
                            detay = f"Şüpheli ağ tüneli / veri sızdırma profili tespit edildi. {process_text}trafik, genel Random Forest modeli tarafından şüpheli tünel sınıfına %{round(confidence * 100, 1)} güvenle atandı. Destekleyen sinyaller: {', '.join(signals)}."
                            ClientLog.objects.create(
                                client=client,
                                action="SECURITY_ALERT",
                                details={
                                    "alert_type": "suspicious_network_tunnel",
                                    "reason": detay,
                                    "traffic_type": traffic_type,
                                    "traffic_label": result.get("traffic_label"),
                                    "confidence": confidence,
                                    "interface": stats.get("interface"),
                                    "protocol": stats.get("protocol"),
                                    "pid": pid,
                                    "process_name": process_name,
                                    "process_attribution_available": process_available,
                                    "remote_ip": remote_ip,
                                    "remote_port": stats.get("remote_port"),
                                    "upload_kbps": upload,
                                    "download_kbps": download,
                                    "out_packet_rate_sec": out_rate,
                                    "avg_out_packet_size": avg_out_size,
                                    "upload_download_ratio": upload_ratio,
                                    "small_out_packet_ratio": small_out_ratio,
                                    "small_packet_tunnel_signal": small_packet_tunnel_signal,
                                    "bulk_exfil_signal": bulk_exfil_signal,
                                    "risk_score": 9,
                                    "action_taken": False,
                                },
                            )
                            logger.info(
                                f" ŞÜPHELİ NETWORK FLOW: {client.hostname} | process={process_name} | remote={remote_ip} | confidence={confidence}"
                            )
        elif action == "disk_forecast_check":
            from client.adaptive_disk import get_disk_forecast

            stats = data.get("details", {})
            if client and isinstance(stats, dict):
                current_time = now()
                result = get_disk_forecast(
                    client, stats, current_timestamp=current_time
                )
                enriched_stats = dict(stats)
                enriched_stats["forecast_ready"] = bool(result.get("ready", False))
                enriched_stats["forecast_source"] = result.get("source")
                enriched_stats["forecast_reason"] = result.get("reason")
                enriched_stats["history_days"] = result.get("history_days", 0)
                enriched_stats["hourly_points"] = result.get("hourly_points", 0)
                enriched_stats["growth_gb_per_day"] = result.get("growth_gb_per_day")
                enriched_stats["trend_r2"] = result.get("r2_score")
                enriched_stats["days_left"] = result.get("days_left")
                ClientLog.objects.create(
                    client=client, action="disk_usage_snapshot", details=enriched_stats
                )
                if not result.get("ready"):
                    logger.info(
                        f" DISK FORECAST LEARNING: {client.hostname} | reason={result.get('reason')} | days={result.get('history_days', 0)} | points={result.get('hourly_points', 0)}"
                    )
                else:
                    days_left = result.get("days_left")
                    if days_left is not None and days_left <= 7:
                        duplicate_exists = ClientLog.objects.filter(
                            client=client,
                            action="SYSTEM_WARNING",
                            details__alert_type="disk_capacity_prediction",
                            details__partition=stats.get("partition", "/"),
                            timestamp__gte=current_time - timedelta(hours=12),
                        ).exists()
                        if not duplicate_exists:
                            partition = stats.get("partition", "/")
                            current_usage = stats.get("current_usage")
                            growth = result.get("growth_gb_per_day")
                            r2 = result.get("r2_score")
                            detay = f"Disk kapasite uyarısı! '{partition}' bölümü şu anda %{current_usage} dolu. Son {result.get('history_days')} günlük gerçek kullanım trendine göre disk kullanımı yaklaşık {growth} GB/gün artıyor ve mevcut trend devam ederse diskin yaklaşık {days_left} gün içinde dolması bekleniyor."
                            ClientLog.objects.create(
                                client=client,
                                action="SYSTEM_WARNING",
                                details={
                                    "alert_type": "disk_capacity_prediction",
                                    "reason": detay,
                                    "partition": partition,
                                    "current_usage": current_usage,
                                    "days_remaining": days_left,
                                    "growth_gb_per_day": growth,
                                    "trend_r2": r2,
                                    "history_days": result.get("history_days"),
                                    "hourly_points": result.get("hourly_points"),
                                    "forecast_source": result.get("source"),
                                    "action_taken": False,
                                    "risk_score": 5,
                                },
                            )
                            logger.info(
                                f" DİSK ÖNGÖRÜSÜ: {client.hostname} | {partition} | {days_left} gün | growth={growth} GB/day"
                            )
        elif action == "disk_failure_predict":
            from client.disk_health_features import get_disk_failure_feature_state

            smart_data = data.get("details", {})
            if client and isinstance(smart_data, dict):
                current_time = now()
                sensor_available = bool(smart_data.get("sensor_available", False))
                hard_smart_failure = (
                    sensor_available and smart_data.get("smart_status_passed") is False
                )
                feature_state = {"ready": False, "reason": "sensor_unavailable"}
                ml_result = {"evaluated": False}
                if sensor_available:
                    feature_state = get_disk_failure_feature_state(
                        client, smart_data, current_time=current_time
                    )
                    if feature_state.get("ready") and self.disk_model:
                        ml_result = predict_disk_failure(
                            self.disk_model, feature_state["features"]
                        )
                snapshot = dict(smart_data)
                snapshot["feature_ready"] = bool(feature_state.get("ready", False))
                snapshot["history_days"] = feature_state.get("history_days", 0)
                snapshot["history_samples"] = feature_state.get("sample_count", 0)
                snapshot["ml_evaluated"] = bool(ml_result.get("evaluated", False))
                snapshot["failure_probability"] = ml_result.get("failure_probability")
                ClientLog.objects.create(
                    client=client, action="disk_smart_snapshot_raw", details=snapshot
                )
                ml_failure = ml_result.get("evaluated") and ml_result.get(
                    "failure_risk"
                )
                should_alert = hard_smart_failure or ml_failure
                if should_alert:
                    device = smart_data.get("device", "unknown")
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="disk_failure",
                        details__device=device,
                        timestamp__gte=current_time - timedelta(hours=12),
                    ).exists()
                    if not duplicate_exists:
                        probability = ml_result.get("failure_probability")
                        if hard_smart_failure:
                            source = "smartctl_health_failed"
                            risk_score = 9
                            detay = f"Disk SMART self-assessment başarısız oldu. '{device}' fiziksel diski yüksek donanım arıza riski gösteriyor. Verilerin yedeklenmesi ve diskin yönetici tarafından kontrol edilmesi önerilir."
                        else:
                            source = "xgboost_30_day_prediction"
                            risk_score = 7
                            detay = f"Disk arıza tahmin modeli '{device}' diski için önümüzdeki 30 günlük dönemde yüksek arıza riski sınıflandırması üretti. Model olasılığı: %{round((probability or 0) * 100, 1)}. SMART trendlerinin ve fiziksel disk durumunun yönetici tarafından kontrol edilmesi önerilir."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "disk_failure",
                                "reason": detay,
                                "device": device,
                                "prediction_source": source,
                                "failure_probability": probability,
                                "smart_status_passed": smart_data.get(
                                    "smart_status_passed"
                                ),
                                "smart_5": smart_data.get("smart_5"),
                                "smart_197": smart_data.get("smart_197"),
                                "smart_198": smart_data.get("smart_198"),
                                "smart_194": smart_data.get("smart_194"),
                                "history_days": feature_state.get("history_days", 0),
                                "history_samples": feature_state.get("sample_count", 0),
                                "risk_score": risk_score,
                                "action_taken": False,
                            },
                        )
                        logger.info(
                            f" DISK FAILURE RISK: {client.hostname} | {device} | source={source} | probability={probability}"
                        )
                elif not sensor_available:
                    logger.info(
                        f" DISK SMART SENSOR: {client.hostname} | {smart_data.get('device')} | {smart_data.get('sensor_reason')}"
                    )
                elif not feature_state.get("ready"):
                    logger.info(
                        f" DISK SMART LEARNING: {client.hostname} | {smart_data.get('device')} | reason={feature_state.get('reason')} | days={feature_state.get('history_days', 0)} | samples={feature_state.get('sample_count', 0)}"
                    )
        elif action == "swappiness_check":
            from client.ml_utils import optimize_swappiness

            stats = data.get("details", {})
            if self.swappiness_model and isinstance(stats, dict):
                result = optimize_swappiness(self.swappiness_model, stats)
                if result.get("optimization_needed"):
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SYSTEM_WARNING",
                        details__alert_type="kernel_tuning",
                        timestamp__gte=now() - timedelta(hours=1),
                    ).exists()
                    if not duplicate_exists:
                        yeni_deger = result["recommended_value"]
                        eski_deger = result["current_value"]
                        detay = f"Kernel Swappiness optimizasyonu öneriliyor. Mevcut değer: {eski_deger}, önerilen değer: {yeni_deger}. RAM: %{stats.get('ram_usage')}, Swap: %{stats.get('swap_usage')}, Disk I/O: {stats.get('disk_io')} MB/s, Swap-out: {stats.get('swap_out_mb_s')} MB/s."
                        ClientLog.objects.create(
                            client=client,
                            action="SYSTEM_WARNING",
                            details={
                                "alert_type": "kernel_tuning",
                                "reason": detay,
                                "current_swappiness": eski_deger,
                                "recommended_swappiness": yeni_deger,
                                "difference": result.get("difference"),
                                "prediction_std": result.get("prediction_std"),
                                "model_version": result.get("model_version"),
                                "ram_usage": stats.get("ram_usage"),
                                "swap_usage": stats.get("swap_usage"),
                                "cpu_usage": stats.get("cpu_usage"),
                                "disk_io": stats.get("disk_io"),
                                "swap_out_mb_s": stats.get("swap_out_mb_s"),
                                "swap_is_zram": stats.get("swap_is_zram"),
                                "action_taken": False,
                                "risk_score": 3,
                            },
                        )
                        logger.info(
                            f" KERNEL TUNING ÖNERİSİ: {client.hostname} | {eski_deger} -> {yeni_deger} | uncertainty={result.get('prediction_std')}"
                        )
        elif action == "ransomware_check":
            from client.ml_utils import (
                detect_personal_ransomware_anomaly,
                has_ransomware_behavioral_evidence,
            )
            from client.adaptive_ransomware import get_client_ransomware_model

            stats = data.get("details", {})
            if client and isinstance(stats, dict):
                current_time = now()
                current_local_time = localtime(current_time)
                hour = current_local_time.hour + current_local_time.minute / 60.0
                weekday = current_local_time.weekday()
                enriched_stats = dict(stats)
                enriched_stats["hour"] = round(hour, 4)
                enriched_stats["weekday"] = weekday
                entropy_available = enriched_stats.get("entropy_available") is True
                min_changed_files = max(
                    10, int(os.environ.get("RANSOMWARE_HEURISTIC_MIN_FILES", "100"))
                )
                min_high_entropy_ratio = max(
                    0.0,
                    min(
                        float(
                            os.environ.get(
                                "RANSOMWARE_HEURISTIC_HIGH_ENTROPY_RATIO", "0.80"
                            )
                        ),
                        1.0,
                    ),
                )
                min_entropy = max(
                    0.0,
                    min(
                        float(
                            os.environ.get("RANSOMWARE_HEURISTIC_MIN_ENTROPY", "7.2")
                        ),
                        8.0,
                    ),
                )
                try:
                    changed_files = int(
                        enriched_stats.get("changed_files_count", 0) or 0
                    )
                except (TypeError, ValueError):
                    changed_files = 0
                try:
                    entropy_mean = float(enriched_stats.get("entropy_mean", 0) or 0)
                except (TypeError, ValueError):
                    entropy_mean = 0.0
                try:
                    high_entropy_ratio = float(
                        enriched_stats.get("high_entropy_ratio", 0) or 0
                    )
                except (TypeError, ValueError):
                    high_entropy_ratio = 0.0
                strong_heuristic = (
                    entropy_available
                    and changed_files >= min_changed_files
                    and (high_entropy_ratio >= min_high_entropy_ratio)
                    and (entropy_mean >= min_entropy)
                )
                ml_behavioral_evidence = has_ransomware_behavioral_evidence(
                    enriched_stats
                )
                ransomware_state = get_client_ransomware_model(client)
                model_source = ransomware_state.get("source", "learning")
                evaluated = False
                is_ml_anomaly = False
                ml_result = {}
                if entropy_available and ransomware_state.get("ready"):
                    ml_result = detect_personal_ransomware_anomaly(
                        ransomware_state["model"], enriched_stats
                    )
                    evaluated = "error" not in ml_result
                    if evaluated:
                        is_ml_anomaly = bool(ml_result.get("ml_anomaly", False))
                elif not entropy_available:
                    logger.info(
                        f" RANSOMWARE SENSOR: {client.hostname} | entropy/file-event sensörü kullanılamıyor."
                    )
                else:
                    logger.info(
                        f" RANSOMWARE LEARNING: {client.hostname} | reason={ransomware_state.get('reason')} | samples={ransomware_state.get('sample_count', 0)} | days={ransomware_state.get('history_days', 0)}"
                    )
                enriched_stats["model_source"] = model_source
                enriched_stats["ml_evaluated"] = evaluated
                enriched_stats["ml_anomaly"] = is_ml_anomaly if evaluated else None
                enriched_stats["baseline_samples"] = ransomware_state.get(
                    "sample_count", 0
                )
                enriched_stats["baseline_days"] = ransomware_state.get(
                    "history_days", 0
                )
                enriched_stats["learning_reason"] = (
                    None
                    if ransomware_state.get("ready")
                    else ransomware_state.get("reason")
                )
                enriched_stats["strong_entropy_heuristic"] = bool(strong_heuristic)
                enriched_stats["ml_behavioral_evidence"] = bool(ml_behavioral_evidence)
                enriched_stats["training_eligible"] = not (
                    strong_heuristic
                    or (evaluated and is_ml_anomaly and ml_behavioral_evidence)
                )
                enriched_stats["test_data"] = bool(stats.get("test_data", False))
                if evaluated:
                    enriched_stats["anomaly_score"] = ml_result.get("anomaly_score")
                ClientLog.objects.create(
                    client=client,
                    action="ransomware_window_raw",
                    details=enriched_stats,
                )
                should_alert = strong_heuristic or (
                    evaluated and is_ml_anomaly and ml_behavioral_evidence
                )
                if should_alert:
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="ransomware_behavior_anomaly",
                        timestamp__gte=current_time - timedelta(minutes=10),
                    ).exists()
                    if not duplicate_exists:
                        signals = []
                        if strong_heuristic:
                            signals.append(
                                "yüksek hacimli ve yüksek entropili dosya değişiklikleri"
                            )
                        if evaluated and is_ml_anomaly and ml_behavioral_evidence:
                            signals.append(
                                "kişisel disk/dosya davranış profilinden sapma"
                            )
                        try:
                            write_speed = round(
                                float(enriched_stats.get("write_speed_mb_s", 0)), 2
                            )
                        except (TypeError, ValueError):
                            write_speed = 0.0
                        detay = f"Ransomware davranışı açısından incelenmesi gereken disk/dosya aktivitesi tespit edildi. Sinyaller: {', '.join(signals)}. Yazma hızı: {write_speed} MB/s, değişen dosya: {changed_files}, ortalama entropi: {round(entropy_mean, 3)}, yüksek entropi oranı: %{round(high_entropy_ratio * 100, 1)}."
                        risk_score = (
                            10
                            if strong_heuristic and evaluated and is_ml_anomaly
                            else 9
                            if strong_heuristic
                            else 8
                        )
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "ransomware_behavior_anomaly",
                                "reason": detay,
                                "strong_heuristic": bool(strong_heuristic),
                                "ml_evaluated": evaluated,
                                "ml_anomaly": is_ml_anomaly if evaluated else None,
                                "write_speed_mb_s": enriched_stats.get(
                                    "write_speed_mb_s"
                                ),
                                "read_speed_mb_s": enriched_stats.get(
                                    "read_speed_mb_s"
                                ),
                                "write_ops_s": enriched_stats.get("write_ops_s"),
                                "changed_files_count": changed_files,
                                "file_events_count": enriched_stats.get(
                                    "file_events_count"
                                ),
                                "sampled_files_count": enriched_stats.get(
                                    "sampled_files_count"
                                ),
                                "entropy_mean": entropy_mean,
                                "entropy_max": enriched_stats.get("entropy_max"),
                                "high_entropy_ratio": high_entropy_ratio,
                                "anomaly_score": (
                                    ml_result.get("anomaly_score")
                                    if evaluated
                                    else None
                                ),
                                "model_source": model_source,
                                "baseline_samples": ransomware_state.get(
                                    "sample_count", 0
                                ),
                                "baseline_days": ransomware_state.get(
                                    "history_days", 0
                                ),
                                "action_taken": False,
                                "risk_score": risk_score,
                            },
                        )
                        logger.info(
                            f" RANSOMWARE BEHAVIOR ANOMALY: {client.hostname} | heuristic={strong_heuristic} | ml={(is_ml_anomaly if evaluated else None)}"
                        )
        elif action == "rootkit_check":
            from client.ml_utils import detect_rootkit

            stats = data.get("details", {})
            if self.rootkit_model and isinstance(stats, dict):
                result = detect_rootkit(self.rootkit_model, stats)
                module_name = str(stats.get("module_name", "unknown"))
                module_event = dict(stats)
                module_event["ml_evaluated"] = bool(result.get("evaluated", False))
                module_event["ml_rootkit"] = (
                    bool(result.get("is_rootkit")) if result.get("evaluated") else None
                )
                module_event["rootkit_probability"] = result.get("rootkit_probability")
                module_event["suspicious_evidence_count"] = result.get(
                    "suspicious_evidence_count"
                )
                ClientLog.objects.create(
                    client=client, action="kernel_module_event", details=module_event
                )
                if not result.get("evaluated"):
                    logger.info(
                        f" ROOTKIT SENSOR: {client.hostname} | module={module_name} | reason={result.get('reason') or result.get('error')}"
                    )
                elif result.get("is_rootkit"):
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="kernel_rootkit_suspicion",
                        details__module_name=module_name,
                        timestamp__gte=now() - timedelta(hours=12),
                    ).exists()
                    if not duplicate_exists:
                        probability = result.get("rootkit_probability")
                        evidence_count = result.get("suspicious_evidence_count", 0)
                        detay = f"Yeni yüklenen kernel modülü Rootkit/gizli modül davranışı açısından şüpheli sınıflandırıldı. Modül: '{module_name}', imzalı: {bool(stats.get('is_signed'))}, kernel-tree: {bool(stats.get('is_in_tree'))}, paket tarafından yönetiliyor: {bool(stats.get('is_package_managed'))}, kernel taint: {bool(stats.get('is_tainted'))}. Yönetici tarafından doğrulanması önerilir."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "kernel_rootkit_suspicion",
                                "reason": detay,
                                "module_name": module_name,
                                "module_size_kb": stats.get("module_size_kb"),
                                "is_signed": stats.get("is_signed"),
                                "is_in_tree": stats.get("is_in_tree"),
                                "is_package_managed": stats.get("is_package_managed"),
                                "is_tainted": stats.get("is_tainted"),
                                "is_apt_running": stats.get("is_apt_running"),
                                "rootkit_probability": probability,
                                "suspicious_evidence_count": evidence_count,
                                "action_taken": False,
                                "risk_score": 10,
                            },
                        )
                        logger.info(
                            f" ROOTKIT ŞÜPHESİ: {client.hostname} | module={module_name} | probability={probability} | evidence={evidence_count}/5"
                        )
        elif action == "oom_intervention_request":
            from client.ml_utils import select_oom_target

            if self.oom_classifier_model and data.get("details"):
                result = select_oom_target(self.oom_classifier_model, data["details"])
                if result.get("target_found"):
                    hedef = result["target_process"]
                    detay = f"Kritik RAM Doluluğu (%{data['details']['ram_percent']})! '{hedef['name']}' (PID: {hedef['pid']}) OOM müdahale adayı olarak önerildi. Tahmini RAM payı: %{hedef['ram_usage']}. Herhangi bir process durdurma veya öldürme işlemi uygulanmadı."
                    ClientLog.objects.create(
                        client=client,
                        action="SYSTEM_WARNING",
                        details={
                            "alert_type": "smart_oom_intervention",
                            "reason": detay,
                            "saved_ram": hedef["ram_usage"],
                            "target_pid": hedef["pid"],
                            "target_process": hedef["name"],
                            "action_taken": False,
                        },
                    )
                    logger.info(f" OOM ADVISORY: {client.hostname} -> {detay}")
        elif action == "hardware_utilization_check":
            from client.hardware_utilization_features import (
                build_hardware_utilization_features,
            )
            from client.ml_utils import analyze_hardware_utilization

            raw_stats = data.get("details", {})
            if client and isinstance(raw_stats, dict):
                current_time = now()
                feature_state = build_hardware_utilization_features(client, raw_stats)
                ClientLog.objects.create(
                    client=client,
                    action="hardware_utilization_sample",
                    details=raw_stats,
                )
                if not feature_state.get("ready"):
                    logger.info(
                        f" HARDWARE UTILIZATION: {client.hostname} | warmup={feature_state.get('reason')} | days={feature_state.get('history_days')}"
                    )
                elif not self.hardware_model:
                    logger.info(" HARDWARE UTILIZATION: Model yüklenmemiş.")
                else:
                    ml_result = analyze_hardware_utilization(
                        self.hardware_model, feature_state
                    )
                    if not ml_result.get("evaluated"):
                        logger.info(
                            f" HARDWARE UTILIZATION ML: {ml_result.get('error')}"
                        )
                    else:
                        model_status = ml_result.get("status")
                        avg_cpu = float(feature_state["avg_cpu"])
                        avg_ram = float(feature_state["avg_ram"])
                        active_hours = float(feature_state["active_hours"])
                        cpu_p95 = float(feature_state["cpu_p95"])
                        ram_p95 = float(feature_state["ram_p95"])
                        history_days = float(feature_state["history_days"])
                        idle_guardrail = (
                            model_status == "idle"
                            and avg_cpu < 10
                            and (avg_ram < 60)
                            and (active_hours > 12)
                            and (cpu_p95 < 30)
                        )
                        if idle_guardrail:
                            duplicate_exists = ClientLog.objects.filter(
                                client=client,
                                action="SYSTEM_WARNING",
                                details__alert_type="energy_waste",
                                timestamp__gte=current_time - timedelta(hours=24),
                            ).exists()
                            if not duplicate_exists:
                                detail = f"Uzun süre açık kalan ancak düşük kaynak kullanımı gösteren bir istemci profili tespit edildi. Yaklaşık {round(history_days, 1)} günlük telemetride günlük ortalama online süre {active_hours:.1f} saat, CPU ortalaması %{avg_cpu:.1f} ve CPU P95 %{cpu_p95:.1f}. Enerji tasarrufu için uyku/kapatma politikasının yönetici tarafından değerlendirilmesi önerilir."
                                ClientLog.objects.create(
                                    client=client,
                                    action="SYSTEM_WARNING",
                                    details={
                                        "alert_type": "energy_waste",
                                        "reason": detail,
                                        "recommendation": "review_sleep_policy",
                                        "avg_cpu": avg_cpu,
                                        "avg_ram": avg_ram,
                                        "cpu_p95": cpu_p95,
                                        "ram_p95": ram_p95,
                                        "active_hours": active_hours,
                                        "history_days": history_days,
                                        "cluster_id": ml_result.get("cluster_id"),
                                        "cluster_distance": ml_result.get(
                                            "cluster_distance"
                                        ),
                                        "model_version": ml_result.get("model_version"),
                                        "action_taken": False,
                                    },
                                )
                                logger.info(
                                    f" GREEN IT UYARISI: {client.hostname} | CPU={avg_cpu} | active_hours={active_hours}"
                                )
                        overload_guardrail = model_status == "overload" and (
                            avg_cpu > 70
                            and cpu_p95 > 85
                            or (avg_ram > 85 and ram_p95 > 92)
                        )
                        if overload_guardrail:
                            duplicate_exists = ClientLog.objects.filter(
                                client=client,
                                action="SYSTEM_WARNING",
                                details__alert_type="hardware_bottleneck",
                                timestamp__gte=current_time - timedelta(hours=12),
                            ).exists()
                            if not duplicate_exists:
                                detail = f"İstemcide uzun dönemli yüksek kaynak kullanım profili tespit edildi. Yaklaşık {round(history_days, 1)} günlük telemetride CPU ortalaması %{avg_cpu:.1f}, CPU P95 %{cpu_p95:.1f}, RAM ortalaması %{avg_ram:.1f} ve RAM P95 %{ram_p95:.1f}. İş yükü, çalışan servisler ve donanım kapasitesinin yönetici tarafından incelenmesi önerilir."
                                ClientLog.objects.create(
                                    client=client,
                                    action="SYSTEM_WARNING",
                                    details={
                                        "alert_type": "hardware_bottleneck",
                                        "reason": detail,
                                        "recommendation": "review_capacity",
                                        "avg_cpu": avg_cpu,
                                        "avg_ram": avg_ram,
                                        "cpu_p95": cpu_p95,
                                        "ram_p95": ram_p95,
                                        "active_hours": active_hours,
                                        "history_days": history_days,
                                        "cluster_id": ml_result.get("cluster_id"),
                                        "cluster_distance": ml_result.get(
                                            "cluster_distance"
                                        ),
                                        "model_version": ml_result.get("model_version"),
                                        "action_taken": False,
                                    },
                                )
                                logger.info(
                                    f" YÜKSEK DONANIM KULLANIMI: {client.hostname} | CPU={avg_cpu} | RAM={avg_ram}"
                                )
        elif action == "ssh_anomaly_check":
            from client.ml_utils import detect_personal_ssh_anomaly
            from client.adaptive_ssh import get_client_ssh_model

            attempts = data.get("details", [])
            if not isinstance(attempts, list):
                attempts = []
            SSH_BRUTE_FORCE_FAILED_5M = max(
                3, int(os.environ.get("SSH_BRUTE_FORCE_FAILED_5M", "10"))
            )
            SSH_BRUTE_FORCE_FAILURE_RATIO = max(
                0.0,
                min(
                    float(os.environ.get("SSH_BRUTE_FORCE_FAILURE_RATIO", "0.80")), 1.0
                ),
            )
            for conn in attempts:
                if not isinstance(conn, dict):
                    continue
                ip_address = str(conn.get("ip", "")).strip()
                if not ip_address:
                    continue
                username = str(conn.get("user", "unknown")).strip() or "unknown"
                subnet = conn.get("subnet")
                current_time = now()
                recent_ip_logs = list(
                    ClientLog.objects.filter(
                        client=client,
                        action="ssh_auth_raw",
                        timestamp__gte=current_time - timedelta(minutes=5),
                        details__ip=ip_address,
                    ).values_list("details", flat=True)
                )
                previous_attempt_count = 0
                previous_failed_count = 0
                for recent_details in recent_ip_logs:
                    if not isinstance(recent_details, dict):
                        continue
                    previous_attempt_count += 1
                    try:
                        previous_success = int(recent_details.get("is_success", 0))
                    except (ValueError, TypeError):
                        previous_success = 0
                    if previous_success == 0:
                        previous_failed_count += 1
                try:
                    current_success = int(conn.get("is_success", 0))
                except (TypeError, ValueError):
                    current_success = 0
                attempt_count_5m = previous_attempt_count + 1
                failed_count_5m = previous_failed_count + (
                    1 if current_success == 0 else 0
                )
                failure_ratio_5m = (
                    failed_count_5m / attempt_count_5m if attempt_count_5m > 0 else 0.0
                )
                recent_10m_details = ClientLog.objects.filter(
                    client=client,
                    action="ssh_auth_raw",
                    timestamp__gte=current_time - timedelta(minutes=10),
                ).values_list("details", flat=True)
                unique_source_ips = set()
                for recent_details in recent_10m_details:
                    if not isinstance(recent_details, dict):
                        continue
                    recent_ip = recent_details.get("ip")
                    if recent_ip:
                        unique_source_ips.add(str(recent_ip))
                unique_source_ips.add(ip_address)
                unique_source_ips_10m = len(unique_source_ips)
                is_new_subnet = 0
                if subnet:
                    subnet_seen = ClientLog.objects.filter(
                        client=client,
                        action="ssh_auth_raw",
                        timestamp__gte=current_time - timedelta(days=14),
                        details__subnet=subnet,
                    ).exists()
                    is_new_subnet = int(not subnet_seen)
                enriched_conn = dict(conn)
                enriched_conn["ip"] = ip_address
                enriched_conn["user"] = username
                enriched_conn["attempt_count_5m"] = attempt_count_5m
                enriched_conn["failed_count_5m"] = failed_count_5m
                enriched_conn["failure_ratio_5m"] = round(failure_ratio_5m, 4)
                enriched_conn["unique_source_ips_10m"] = unique_source_ips_10m
                enriched_conn["is_new_subnet"] = is_new_subnet
                is_brute_force = (
                    failed_count_5m >= SSH_BRUTE_FORCE_FAILED_5M
                    and failure_ratio_5m >= SSH_BRUTE_FORCE_FAILURE_RATIO
                )
                ssh_state = get_client_ssh_model(client)
                model_source = ssh_state.get("source", "learning")
                evaluated = False
                is_ml_anomaly = False
                ml_result = {}
                if ssh_state.get("ready"):
                    ml_result = detect_personal_ssh_anomaly(
                        ssh_state["model"], enriched_conn
                    )
                    evaluated = "error" not in ml_result
                    if evaluated:
                        is_ml_anomaly = bool(ml_result.get("ml_anomaly", False))
                else:
                    logger.info(
                        f" SSH LEARNING: {client.hostname} | reason={ssh_state.get('reason')} | samples={ssh_state.get('sample_count', 0)} | days={ssh_state.get('history_days', 0)}"
                    )
                enriched_conn["model_source"] = model_source
                enriched_conn["ml_evaluated"] = evaluated
                enriched_conn["ml_anomaly"] = is_ml_anomaly if evaluated else None
                enriched_conn["baseline_samples"] = ssh_state.get("sample_count", 0)
                enriched_conn["baseline_days"] = ssh_state.get("history_days", 0)
                enriched_conn["learning_reason"] = (
                    None if ssh_state.get("ready") else ssh_state.get("reason")
                )
                enriched_conn["brute_force_policy"] = bool(is_brute_force)
                enriched_conn["baseline_eligible"] = not is_brute_force
                if evaluated and "anomaly_score" in ml_result:
                    enriched_conn["anomaly_score"] = ml_result["anomaly_score"]
                ClientLog.objects.create(
                    client=client, action="ssh_auth_raw", details=enriched_conn
                )
                if is_brute_force:
                    duplicate_brute_force = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="ssh_brute_force",
                        details__ip_address=ip_address,
                        timestamp__gte=current_time - timedelta(minutes=10),
                    ).exists()
                    if not duplicate_brute_force:
                        detay_mesaji = f"Olası SSH brute-force girişimi! Kaynak IP: {ip_address}, son 5 dakikada {attempt_count_5m} deneme, {failed_count_5m} başarısız (başarısızlık oranı %{round(failure_ratio_5m * 100, 1)})."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "ssh_brute_force",
                                "reason": detay_mesaji,
                                "ip_address": ip_address,
                                "user": username,
                                "subnet": subnet,
                                "attempt_count_5m": attempt_count_5m,
                                "failed_count_5m": failed_count_5m,
                                "failure_ratio_5m": round(failure_ratio_5m, 4),
                                "ml_evaluated": evaluated,
                                "ml_anomaly": is_ml_anomaly if evaluated else None,
                                "model_source": model_source,
                                "action_taken": False,
                                "risk_score": 10,
                            },
                        )
                        logger.info(
                            f" SSH BRUTE FORCE: {client.hostname} | IP={ip_address} | failed={failed_count_5m}/{attempt_count_5m}"
                        )
                elif evaluated and is_ml_anomaly:
                    duplicate_ml_alert = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="ssh_behavior_anomaly",
                        details__ip_address=ip_address,
                        timestamp__gte=current_time - timedelta(minutes=15),
                    ).exists()
                    if not duplicate_ml_alert:
                        network_type = (
                            "İç Ağ" if enriched_conn.get("is_internal") else "Dış Ağ"
                        )
                        success_text = (
                            "Başarılı" if current_success == 1 else "Başarısız"
                        )
                        detay_mesaji = f"SSH bağlantısı istemcinin öğrenilmiş uzak erişim davranışından saptı. Kullanıcı: {username}, IP: {ip_address}, Ağ: {network_type}, Sonuç: {success_text}, Anomali skoru: {ml_result.get('anomaly_score')}."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "ssh_behavior_anomaly",
                                "reason": detay_mesaji,
                                "ip_address": ip_address,
                                "user": username,
                                "subnet": subnet,
                                "is_internal": enriched_conn.get("is_internal"),
                                "is_success": current_success,
                                "is_invalid_user": enriched_conn.get(
                                    "is_invalid_user", 0
                                ),
                                "auth_method": enriched_conn.get("auth_method"),
                                "attempt_count_5m": attempt_count_5m,
                                "failed_count_5m": failed_count_5m,
                                "failure_ratio_5m": round(failure_ratio_5m, 4),
                                "unique_source_ips_10m": unique_source_ips_10m,
                                "is_new_subnet": is_new_subnet,
                                "anomaly_score": ml_result.get("anomaly_score"),
                                "model_source": model_source,
                                "baseline_samples": ssh_state.get("sample_count", 0),
                                "baseline_days": ssh_state.get("history_days", 0),
                                "action_taken": False,
                                "risk_score": 8,
                            },
                        )
                        logger.info(
                            f" SSH BEHAVIOR ANOMALY: {client.hostname} | user={username} | IP={ip_address} | score={ml_result.get('anomaly_score')}"
                        )
        elif action == "dlp_anomaly_check":
            from client.ml_utils import detect_personal_dlp_anomaly
            from client.adaptive_dlp import get_user_dlp_model

            transfers = data.get("details", [])
            for transfer in transfers:
                if not isinstance(transfer, dict):
                    continue
                username = transfer.get("username") or "unknown"
                try:
                    transfer_mb = float(transfer.get("transfer_mb", 0))
                except (ValueError, TypeError):
                    continue
                if transfer_mb <= 0:
                    continue
                recent_logs = ClientLog.objects.filter(
                    client=client,
                    action="dlp_transfer_raw",
                    timestamp__gte=now() - timedelta(minutes=5),
                    details__username=username,
                ).values_list("details", flat=True)
                previous_total_mb = 0.0
                previous_count = 0
                for recent_details in recent_logs:
                    if not isinstance(recent_details, dict):
                        continue
                    try:
                        previous_total_mb += float(recent_details.get("transfer_mb", 0))
                        previous_count += 1
                    except (ValueError, TypeError):
                        continue
                transfer_count_5m = previous_count + 1
                total_transfer_mb_5m = previous_total_mb + transfer_mb
                enriched_transfer = dict(transfer)
                enriched_transfer["username"] = username
                enriched_transfer["transfer_mb"] = transfer_mb
                enriched_transfer["transfer_count_5m"] = transfer_count_5m
                enriched_transfer["total_transfer_mb_5m"] = round(
                    total_transfer_mb_5m, 3
                )
                personal_state = get_user_dlp_model(client, username)
                model_source = personal_state.get("source", "learning")
                evaluated = False
                is_anomaly = False
                result = {}
                if personal_state.get("ready"):
                    result = detect_personal_dlp_anomaly(
                        personal_state["model"], enriched_transfer
                    )
                    evaluated = True
                    is_anomaly = bool(result.get("ml_anomaly", False))
                else:
                    logger.info(
                        f" DLP LEARNING: {client.hostname} | user={username} | reason={personal_state.get('reason')} | samples={personal_state.get('sample_count', 0)} | days={personal_state.get('history_days', 0)}"
                    )
                stored_details = dict(enriched_transfer)
                stored_details["model_source"] = model_source
                stored_details["ml_evaluated"] = evaluated
                stored_details["ml_anomaly"] = is_anomaly if evaluated else None
                stored_details["baseline_samples"] = personal_state.get(
                    "sample_count", 0
                )
                stored_details["baseline_days"] = personal_state.get("history_days", 0)
                stored_details["learning_reason"] = (
                    None
                    if personal_state.get("ready")
                    else personal_state.get("reason")
                )
                stored_details["baseline_eligible"] = True
                if evaluated and "lof_score" in result:
                    stored_details["lof_score"] = result["lof_score"]
                ClientLog.objects.create(
                    client=client, action="dlp_transfer_raw", details=stored_details
                )
                if evaluated and is_anomaly:
                    dst_ip = enriched_transfer.get("dst_ip", "unknown")
                    dst_port = enriched_transfer.get("dst_port", 0)
                    is_external = int(enriched_transfer.get("is_external", 0))
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="dlp_anomaly",
                        details__dst_ip=dst_ip,
                        details__username=username,
                        timestamp__gte=now() - timedelta(minutes=2),
                    ).exists()
                    if not duplicate_exists:
                        network_type = "dış ağ" if is_external else "iç ağ"
                        detay = f"İstemcinin öğrenilmiş veri aktarım profilinden sapma tespit edildi! Kullanıcı: {username}, Hedef: {dst_ip}:{dst_port}, Ağ: {network_type}, Son pencere: {round(transfer_mb, 2)} MB, Son 5 dakika toplamı: {round(total_transfer_mb_5m, 2)} MB."
                        ClientLog.objects.create(
                            client=client,
                            action="SECURITY_ALERT",
                            details={
                                "alert_type": "dlp_anomaly",
                                "reason": detay,
                                "username": username,
                                "dst_ip": dst_ip,
                                "dst_port": dst_port,
                                "is_external": is_external,
                                "direction": enriched_transfer.get("direction"),
                                "transfer_mb": round(transfer_mb, 3),
                                "total_transfer_mb_5m": round(total_transfer_mb_5m, 3),
                                "transfer_count_5m": transfer_count_5m,
                                "model_source": model_source,
                                "lof_score": result.get("lof_score"),
                                "baseline_samples": personal_state.get(
                                    "sample_count", 0
                                ),
                                "baseline_days": personal_state.get("history_days", 0),
                                "action_taken": False,
                                "risk_score": 8,
                            },
                        )
                        logger.info(
                            f" DLP ANOMALİSİ: {client.hostname} -> {detay} [Model={model_source}]"
                        )
        elif action == "c2_anomaly_check":
            from client.ml_utils import detect_personal_c2_anomaly
            from client.adaptive_c2 import get_client_c2_model

            connections = data.get("details", [])
            if not isinstance(connections, list):
                connections = []
            if client and connections:
                current_time = now()
                c2_state = get_client_c2_model(client)
                model_source = c2_state.get("source", "learning")
                if not c2_state.get("ready"):
                    logger.info(
                        f" C2 LEARNING: {client.hostname} | reason={c2_state.get('reason')} | samples={c2_state.get('sample_count', 0)} | days={c2_state.get('history_days', 0)}"
                    )
                recent_10m_details = list(
                    ClientLog.objects.filter(
                        client=client,
                        action="c2_window_raw",
                        timestamp__gte=current_time - timedelta(minutes=10),
                    ).values_list("details", flat=True)
                )
                previous_destination_counts = {}
                previous_unique_ips = set()
                previous_unique_ports = set()
                for recent_details in recent_10m_details:
                    if not isinstance(recent_details, dict):
                        continue
                    recent_ip = str(recent_details.get("dst_ip", "")).strip()
                    try:
                        recent_port = int(recent_details.get("dst_port", 0))
                    except (TypeError, ValueError):
                        recent_port = 0
                    recent_protocol = str(recent_details.get("protocol", "")).lower()
                    if recent_ip:
                        previous_unique_ips.add(recent_ip)
                    if recent_port > 0:
                        previous_unique_ports.add(recent_port)
                    if recent_ip and recent_port > 0 and recent_protocol:
                        key = (recent_ip, recent_port, recent_protocol)
                        previous_destination_counts[key] = (
                            previous_destination_counts.get(key, 0) + 1
                        )
                current_batch_ips = set()
                current_batch_ports = set()
                for conn in connections:
                    if not isinstance(conn, dict):
                        continue
                    dst_ip = str(conn.get("dst_ip", "")).strip()
                    try:
                        dst_port = int(conn.get("dst_port", 0))
                    except (TypeError, ValueError):
                        dst_port = 0
                    if dst_ip:
                        current_batch_ips.add(dst_ip)
                    if dst_port > 0:
                        current_batch_ports.add(dst_port)
                unique_dst_ips_10m = len(previous_unique_ips | current_batch_ips)
                unique_dst_ports_10m = len(previous_unique_ports | current_batch_ports)
                destination_seen_cache = {}
                subnet_seen_cache = {}
                for conn in connections:
                    if not isinstance(conn, dict):
                        continue
                    dst_ip = str(conn.get("dst_ip", "")).strip()
                    if not dst_ip:
                        continue
                    try:
                        dst_port = int(conn.get("dst_port", 0))
                    except (TypeError, ValueError):
                        dst_port = 0
                    if not 0 < dst_port <= 65535:
                        continue
                    protocol = str(conn.get("protocol", "")).lower()
                    if protocol not in {"tcp", "udp"}:
                        continue
                    subnet = conn.get("subnet")
                    destination_key = (dst_ip, dst_port, protocol)
                    destination_count_10m = (
                        previous_destination_counts.get(destination_key, 0) + 1
                    )
                    if destination_key not in destination_seen_cache:
                        destination_seen = ClientLog.objects.filter(
                            client=client,
                            action="c2_window_raw",
                            timestamp__gte=current_time - timedelta(days=14),
                            details__dst_ip=dst_ip,
                            details__dst_port=dst_port,
                            details__protocol=protocol,
                        ).exists()
                        destination_seen_cache[destination_key] = destination_seen
                    else:
                        destination_seen = destination_seen_cache[destination_key]
                    is_new_destination = int(not destination_seen)
                    is_new_subnet = 0
                    if subnet:
                        subnet_key = str(subnet)
                        if subnet_key not in subnet_seen_cache:
                            subnet_seen = ClientLog.objects.filter(
                                client=client,
                                action="c2_window_raw",
                                timestamp__gte=current_time - timedelta(days=14),
                                details__subnet=subnet_key,
                            ).exists()
                            subnet_seen_cache[subnet_key] = subnet_seen
                        else:
                            subnet_seen = subnet_seen_cache[subnet_key]
                        is_new_subnet = int(not subnet_seen)
                    enriched_conn = dict(conn)
                    enriched_conn["dst_ip"] = dst_ip
                    enriched_conn["dst_port"] = dst_port
                    enriched_conn["protocol"] = protocol
                    enriched_conn["destination_count_10m"] = destination_count_10m
                    enriched_conn["unique_dst_ips_10m"] = max(1, unique_dst_ips_10m)
                    enriched_conn["unique_dst_ports_10m"] = max(1, unique_dst_ports_10m)
                    enriched_conn["is_new_destination"] = is_new_destination
                    enriched_conn["is_new_subnet"] = is_new_subnet
                    evaluated = False
                    is_ml_anomaly = False
                    ml_result = {}
                    if c2_state.get("ready"):
                        ml_result = detect_personal_c2_anomaly(
                            c2_state["model"], enriched_conn
                        )
                        evaluated = "error" not in ml_result
                        if evaluated:
                            is_ml_anomaly = bool(ml_result.get("ml_anomaly", False))
                    enriched_conn["model_source"] = model_source
                    enriched_conn["ml_evaluated"] = evaluated
                    enriched_conn["ml_anomaly"] = is_ml_anomaly if evaluated else None
                    enriched_conn["baseline_samples"] = c2_state.get("sample_count", 0)
                    enriched_conn["baseline_days"] = c2_state.get("history_days", 0)
                    enriched_conn["learning_reason"] = (
                        None if c2_state.get("ready") else c2_state.get("reason")
                    )
                    enriched_conn["baseline_eligible"] = bool(
                        conn.get("baseline_eligible", True)
                    )
                    enriched_conn["test_data"] = bool(conn.get("test_data", False))
                    if evaluated:
                        enriched_conn["mse_score"] = ml_result.get("mse_score")
                        enriched_conn["threshold"] = ml_result.get("threshold")
                        enriched_conn["mse_ratio"] = ml_result.get("mse_ratio")
                    ClientLog.objects.create(
                        client=client, action="c2_window_raw", details=enriched_conn
                    )
                    try:
                        is_external = int(enriched_conn.get("is_external", 0)) == 1
                    except (TypeError, ValueError):
                        is_external = False
                    should_alert = evaluated and is_ml_anomaly and is_external
                    if not should_alert:
                        continue
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="c2_behavior_anomaly",
                        details__dst_ip=dst_ip,
                        details__dst_port=dst_port,
                        timestamp__gte=current_time - timedelta(minutes=15),
                    ).exists()
                    if duplicate_exists:
                        continue
                    detay = f"Dış ağ bağlantısı istemcinin öğrenilmiş ağ davranış profilinden saptı; Botnet/C2 açısından incelenmesi önerilir. Hedef: {dst_ip}:{dst_port}/{protocol}, 10 dk tekrar sayısı: {destination_count_10m}, MSE: {ml_result.get('mse_score')}, kişisel eşik: {ml_result.get('threshold')}."
                    ClientLog.objects.create(
                        client=client,
                        action="SECURITY_ALERT",
                        details={
                            "alert_type": "c2_behavior_anomaly",
                            "reason": detay,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                            "protocol": protocol,
                            "subnet": subnet,
                            "destination_count_10m": destination_count_10m,
                            "unique_dst_ips_10m": unique_dst_ips_10m,
                            "unique_dst_ports_10m": unique_dst_ports_10m,
                            "is_new_destination": bool(is_new_destination),
                            "is_new_subnet": bool(is_new_subnet),
                            "persistence_ratio_60s": enriched_conn.get(
                                "persistence_ratio_60s"
                            ),
                            "mean_gap_seconds": enriched_conn.get("mean_gap_seconds"),
                            "gap_std_seconds": enriched_conn.get("gap_std_seconds"),
                            "mse_score": ml_result.get("mse_score"),
                            "threshold": ml_result.get("threshold"),
                            "mse_ratio": ml_result.get("mse_ratio"),
                            "model_source": model_source,
                            "baseline_samples": c2_state.get("sample_count", 0),
                            "baseline_days": c2_state.get("history_days", 0),
                            "action_taken": False,
                            "risk_score": 9,
                        },
                    )
                    logger.info(
                        f" C2 BEHAVIOR ANOMALY: {client.hostname} | {dst_ip}:{dst_port}/{protocol} | MSE={ml_result.get('mse_score')} | threshold={ml_result.get('threshold')}"
                    )
        elif action == "service_loop_check":
            from client.ml_utils import analyze_markov_sequence

            observations = data.get("details", [])
            if client and isinstance(observations, list):
                current_time = now()
                for srv in observations:
                    if not isinstance(srv, dict):
                        continue
                    service_name = str(srv.get("service_name", "")).strip()
                    sequence = srv.get("sequence", [])
                    if not service_name:
                        continue
                    ml_result = {"evaluated": False, "error": "model_unavailable"}
                    if self.markov_model:
                        ml_result = analyze_markov_sequence(self.markov_model, sequence)
                    observation_log = dict(srv)
                    observation_log["ml_evaluated"] = bool(
                        ml_result.get("evaluated", False)
                    )
                    observation_log["model_loop"] = bool(
                        ml_result.get("model_loop", False)
                    )
                    observation_log["loop_probability"] = ml_result.get(
                        "loop_probability"
                    )
                    ClientLog.objects.create(
                        client=client,
                        action="service_loop_observation",
                        details=observation_log,
                    )
                    if not ml_result.get("evaluated"):
                        continue
                    restart_events = int(srv.get("restart_events", 0) or 0)
                    failed_events = int(srv.get("failed_events", 0) or 0)
                    restart_delta = int(srv.get("restart_delta", 0) or 0)
                    loop_probability = float(ml_result.get("loop_probability", 0) or 0)
                    model_loop = bool(ml_result.get("model_loop", False))
                    supporting_signal = (
                        restart_events >= 3 and failed_events >= 2 or restart_delta >= 3
                    )
                    strong_restart_loop = restart_events >= 5 and failed_events >= 3
                    should_alert = (
                        model_loop and supporting_signal or strong_restart_loop
                    )
                    if not should_alert:
                        continue
                    duplicate_exists = ClientLog.objects.filter(
                        client=client,
                        action="SECURITY_ALERT",
                        details__alert_type="service_loop",
                        details__service_name=service_name,
                        timestamp__gte=current_time - timedelta(minutes=15),
                    ).exists()
                    if duplicate_exists:
                        continue
                    sequence_text = " → ".join((str(item) for item in sequence))
                    reason = f"{service_name} servisinde tekrarlayan başarısızlık/restart döngüsü profili tespit edildi. Son {srv.get('window_minutes', 10)} dakikada {failed_events} hata ve {restart_events} restart olayı görüldü. Markov loop olasılığı: %{round(loop_probability * 100, 1)}. Servis konfigürasyonu ve journal kayıtlarının yönetici tarafından incelenmesi önerilir."
                    ClientLog.objects.create(
                        client=client,
                        action="SECURITY_ALERT",
                        details={
                            "alert_type": "service_loop",
                            "reason": reason,
                            "service_name": service_name,
                            "sequence": sequence_text,
                            "loop_probability": loop_probability,
                            "restart_events": restart_events,
                            "failed_events": failed_events,
                            "restart_delta": restart_delta,
                            "active_state": srv.get("active_state"),
                            "sub_state": srv.get("sub_state"),
                            "n_restarts": srv.get("n_restarts"),
                            "result": srv.get("result"),
                            "exec_main_status": srv.get("exec_main_status"),
                            "model_version": ml_result.get("model_version"),
                            "risk_score": 8,
                            "action_taken": False,
                        },
                    )
                    logger.info(
                        f" SERVICE LOOP RISK: {client.hostname} | {service_name} | probability={loop_probability}"
                    )
        elif action == "app_usage_data":
            self.handle_app_usage_data(uuid, data)
        elif action == "security_audit":
            self.handle_security_audit(uuid, data)
        elif action == "process_telemetry":
            from client.models import ClientZombieReport
            from client.ml_utils import detect_personal_process_anomaly
            from client.adaptive_process import get_client_process_model_states

            details = data.get("details", {})
            if not isinstance(details, dict):
                details = {}
            processes = details.get("processes", [])
            if not isinstance(processes, list):
                processes = []
            if client and processes:
                process_names = []
                for process in processes:
                    if not isinstance(process, dict):
                        continue
                    process_name = str(process.get("name", "")).strip()
                    if process_name:
                        process_names.append(process_name)
                model_states = get_client_process_model_states(client, process_names)
                analyzed_processes = []
                zombie_count = 0
                ml_anomaly_count = 0
                ready_model_count = 0
                learning_process_count = 0
                for process in processes:
                    if not isinstance(process, dict):
                        continue
                    process_name = str(process.get("name", "")).strip()
                    if not process_name:
                        continue
                    process_result = dict(process)
                    is_zombie = bool(
                        process.get("is_zombie", False)
                        or str(process.get("status", "")).lower() == "zombie"
                    )
                    if is_zombie:
                        zombie_count += 1
                    state = model_states.get(
                        process_name,
                        {
                            "ready": False,
                            "source": "learning",
                            "reason": "no_process_state",
                        },
                    )
                    model_source = state.get("source", "learning")
                    evaluated = False
                    is_ml_anomaly = False
                    ml_result = {}
                    if state.get("ready"):
                        ready_model_count += 1
                        ml_result = detect_personal_process_anomaly(
                            state["model"], process
                        )
                        evaluated = "error" not in ml_result
                        if evaluated:
                            is_ml_anomaly = bool(ml_result.get("ml_anomaly", False))
                            if is_ml_anomaly:
                                ml_anomaly_count += 1
                    else:
                        learning_process_count += 1
                    process_result["model_source"] = model_source
                    process_result["ml_evaluated"] = evaluated
                    process_result["ml_anomaly"] = is_ml_anomaly if evaluated else None
                    process_result["learning_reason"] = (
                        None if state.get("ready") else state.get("reason")
                    )
                    process_result["baseline_days"] = state.get("history_days", 0)
                    process_result["baseline_snapshots"] = state.get(
                        "snapshot_count", 0
                    )
                    process_result["baseline_observations"] = state.get(
                        "observation_count", 0
                    )
                    process_result["process_samples"] = state.get(
                        "process_sample_count", 0
                    )
                    if evaluated and "anomaly_score" in ml_result:
                        process_result["anomaly_score"] = ml_result["anomaly_score"]
                    risk_score = 0
                    risk_reason = []
                    if is_zombie:
                        risk_score = 100
                        risk_reason.append(
                            "İşletim sistemi prosesi zombie durumunda raporladı."
                        )
                    elif evaluated and is_ml_anomaly:
                        anomaly_score = ml_result.get("anomaly_score")
                        try:
                            anomaly_score = float(anomaly_score)
                            severity = min(25.0, abs(min(anomaly_score, 0.0)) * 100.0)
                        except (TypeError, ValueError):
                            severity = 0.0
                        risk_score = int(min(95, 70 + severity))
                        risk_reason.append(
                            "Proses kendi geçmiş davranış profilinden saptı."
                        )
                    elif evaluated:
                        risk_score = 0
                    else:
                        risk_score = 0
                    process_result["risk_score"] = risk_score
                    process_result["kill_score"] = risk_score
                    process_result["risk_reason"] = (
                        " ".join(risk_reason) if risk_reason else None
                    )
                    analyzed_processes.append(process_result)
                raw_snapshot = {
                    "processes": processes,
                    "process_count": len(processes),
                    "sample_interval_sec": details.get("sample_interval_sec", 60),
                    "agent_timestamp": details.get("timestamp"),
                    "test_data": details.get("test_data", False),
                }
                ClientLog.objects.create(
                    client=client, action="process_snapshot_raw", details=raw_snapshot
                )
                risky_processes = [
                    process
                    for process in analyzed_processes
                    if process.get("risk_score", 0) >= 40
                ]
                risky_processes.sort(
                    key=lambda item: item.get("risk_score", 0), reverse=True
                )
                top_risky = risky_processes[:20]
                critical_count = sum(
                    (
                        1
                        for process in analyzed_processes
                        if process.get("risk_score", 0) >= 70
                    )
                )
                warning_count = sum(
                    (
                        1
                        for process in analyzed_processes
                        if 40 <= process.get("risk_score", 0) < 70
                    )
                )
                ClientZombieReport.objects.create(
                    client=client,
                    total_processes=len(processes),
                    zombie_count=zombie_count,
                    critical_count=critical_count,
                    warning_count=warning_count,
                    top_risky_processes=top_risky,
                )
                ClientLog.objects.create(
                    client=client,
                    action="process_analysis_summary",
                    details={
                        "total_processes": len(processes),
                        "zombie_count": zombie_count,
                        "ml_anomaly_count": ml_anomaly_count,
                        "ready_model_count": ready_model_count,
                        "learning_process_count": learning_process_count,
                        "critical_count": critical_count,
                        "warning_count": warning_count,
                        "top_risky_count": len(top_risky),
                    },
                )
                if zombie_count > 0 or ml_anomaly_count > 0:
                    logger.info(
                        f" PROCESS ANALYSIS: {client.hostname} | process={len(processes)} | zombie={zombie_count} | ml_anomaly={ml_anomaly_count} | critical={critical_count}"
                    )
                else:
                    logger.info(
                        f" PROCESS LEARNING/ANALYSIS: {client.hostname} | process={len(processes)} | ready_models={ready_model_count} | learning={learning_process_count}"
                    )
        elif action == "zombie_report":
            self.handle_zombie_report(uuid, data)
        elif action == "package_simulation_result":
            from client.services.package_simulation import complete_package_simulation

            complete_package_simulation(client, data)
        elif action == "policy_result":
            from policy.delivery import complete_policy_delivery

            complete_policy_delivery(client, data.get("details", {}))
