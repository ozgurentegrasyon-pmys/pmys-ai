import logging
import os
import re
from datetime import timedelta
from uuid import UUID

from django.utils.timezone import now

logger = logging.getLogger(__name__)
PACKAGE_NAME_RE = re.compile("^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$")
VALID_ACTIONS = {"install", "remove"}
CRITICAL_PACKAGES = {
    "apt": "Paket yönetimi",
    "bash": "Sistem kabuğu",
    "coreutils": "Temel sistem araçları",
    "dbus": "Sistem mesajlaşma altyapısı",
    "dpkg": "Paket veritabanı",
    "grub-common": "Önyükleme altyapısı",
    "libc6": "Temel C çalışma kütüphanesi",
    "linux-image-amd64": "Linux çekirdeği",
    "network-manager": "Ağ yönetimi",
    "openssh-server": "Uzak SSH erişimi",
    "pmys-agent": "PMYS istemci yönetimi",
    "python3": "Python çalışma ortamı",
    "sudo": "Yönetici yetkilendirmesi",
    "systemd": "Sistem ve servis yönetimi",
}
DEPENDENCY_RE = re.compile(
    r"^\s*\|?\s*(?i:(?:Pre[- ]?)?Depends|(?:Ön[- ]?)?Bağımlılıklar)\s*:\s*"
    r"(?P<virtual><)?(?P<package>[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?)"
    r"(?(virtual)>)(?:\s+\([^()]+\))?\s*$"
)
PACKAGE_LINE_RE = re.compile("^<?([a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?)>?$", re.IGNORECASE)


def _job_timeout_seconds():
    try:
        return max(30, int(os.environ.get("PMYS_PACKAGE_JOB_TIMEOUT_SECONDS", "180")))
    except (TypeError, ValueError):
        return 180


def expire_stale_package_simulations(report=None):
    from client.models import PackageSimulationReport

    current_time = now()
    cutoff = current_time - timedelta(seconds=_job_timeout_seconds())
    queryset = PackageSimulationReport.objects.filter(status="pending", created_at__lte=cutoff)
    if report is not None:
        queryset = queryset.filter(pk=report.pk)
    return queryset.update(
        status="failed",
        error_message="Paket simülasyonu zaman aşımına uğradı.",
        completed_at=current_time,
    )


def validate_request(package_name, action):
    if not isinstance(package_name, str) or not isinstance(action, str):
        raise ValueError("Paket adını ve yapılacak işlemi kontrol edin.")
    package_name = package_name.strip().lower()
    action = action.strip().lower()
    if len(package_name) > 200 or not PACKAGE_NAME_RE.fullmatch(package_name):
        raise ValueError("Geçersiz Debian paket adı.")
    if action not in VALID_ACTIONS:
        raise ValueError("Kurulum veya kaldırma işlemini seçin.")
    return (package_name, action)


def _base_package_name(package_name):
    return str(package_name or "").split(":", 1)[0].lower()


def _parse_apt_cache_output(raw_data):
    dependencies = set()
    reverse_dependencies = set()
    section = None
    for raw_line in str(raw_data or "").splitlines():
        line = raw_line.strip()
        if line == "--- DEPENDS ---":
            section = "depends"
            continue
        if line == "--- RDEPENDS ---":
            section = "rdepends"
            continue
        if not line or line == "Reverse Depends:":
            continue
        if section == "depends":
            match = DEPENDENCY_RE.match(raw_line)
            if match:
                dependencies.add(_base_package_name(match.group("package")))
        elif section == "rdepends" and raw_line[:1].isspace():
            match = PACKAGE_LINE_RE.fullmatch(line.removeprefix("|").strip())
            if match:
                reverse_dependencies.add(_base_package_name(match.group(1)))
    return (sorted(dependencies), sorted(reverse_dependencies))


def build_local_package_analysis(package_name, raw_apt_data, action="remove"):
    package_name, action = validate_request(package_name, action)
    base_name = _base_package_name(package_name)
    dependencies, reverse_dependencies = _parse_apt_cache_output(raw_apt_data)
    affected_components = []
    for candidate in [base_name, *reverse_dependencies]:
        component = CRITICAL_PACKAGES.get(candidate)
        if component and component not in affected_components:
            affected_components.append(component)
    if action == "install":
        risk_score = 1
        if len(dependencies) >= 20:
            risk_score = 3
        if base_name in CRITICAL_PACKAGES:
            risk_score = max(risk_score, 4)
    else:
        risk_score = 2
        reverse_count = len(reverse_dependencies)
        if reverse_count >= 50:
            risk_score = 8
        elif reverse_count >= 20:
            risk_score = 7
        elif reverse_count >= 10:
            risk_score = 6
        elif reverse_count >= 5:
            risk_score = 5
        elif reverse_count:
            risk_score = 3
        if affected_components:
            risk_score = max(risk_score, 8)
        if base_name in CRITICAL_PACKAGES:
            risk_score = max(risk_score, 9)
    summary = (
        f"{package_name} için {len(dependencies)} doğrudan bağımlılık bulundu. "
        f"Bu pakete bağlı {len(reverse_dependencies)} paket var."
    )
    if affected_components:
        summary += " Kritik sistem bileşenleri etkilenebilir."
    if risk_score >= 7:
        recommendation = "İşlemi durdurun. Etkilenecek paketleri ve APT işlem özetini inceleyin."
    elif risk_score >= 4:
        recommendation = "Önce etkilenecek paketleri kontrol edin ve geri alma planı hazırlayın."
    else:
        recommendation = "İşlemi onaylamadan önce paket yöneticisinin işlem özetini kontrol edin."
    return {
        "risk_score": risk_score,
        "impact_summary": summary,
        "affected_critical_services": affected_components,
        "recommendation": recommendation,
        "is_dangerous": risk_score >= 7,
        "analysis_source": "local_dependency_rules",
        "dependency_count": len(dependencies),
        "reverse_dependency_count": len(reverse_dependencies),
    }


def _finish_pending(report, **fields):
    from client.models import PackageSimulationReport

    expire_stale_package_simulations(report)
    PackageSimulationReport.objects.filter(pk=report.pk, status="pending").update(
        **fields, completed_at=now()
    )
    report.refresh_from_db()
    return report


def complete_package_simulation(client, data):
    from client.models import PackageSimulationReport

    try:
        job_id = UUID(str(data.get("job_id", "")))
    except ValueError:
        logger.warning("Paket yanıtında geçerli bir iş kimliği yok.")
        return None
    report = PackageSimulationReport.objects.filter(job_id=job_id, client=client).first()
    if report is None:
        logger.warning("İstemciye ait bir paket sorgusu bulunamadı.")
        return None
    if report.status != "pending":
        return report
    raw_output = data.get("output")
    output = raw_output[:100000] if isinstance(raw_output, str) else ""
    if data.get("success") is not True:
        reason = data.get("error")
        if reason not in (
            "Paket sorgusu iptal edildi.",
            "Paket sorgusu ile ajanın yanıtı eşleşmiyor.",
        ):
            reason = "Ajan paket bilgilerini alamadı. Paket adını ve istemcinin paket listesini kontrol edin."
        return _finish_pending(report, raw_data=output, status="failed", error_message=reason)
    if (
        not output.strip()
        or data.get("package_name") not in (None, report.package_name)
        or data.get("simulation_action") not in (None, report.action_type)
    ):
        return _finish_pending(
            report,
            status="failed",
            error_message="Ajanın yanıtı eksik veya seçilen pakete ait değil.",
        )
    elapsed = (now() - report.created_at).total_seconds()
    remaining = _job_timeout_seconds() - elapsed
    if remaining <= 0:
        expire_stale_package_simulations(report)
        report.refresh_from_db()
        return report
    local = build_local_package_analysis(report.package_name, output, report.action_type)
    analysis = _assess_impact(report.package_name, output, report.action_type, local, remaining)
    return _finish_pending(
        report,
        status="completed",
        raw_data=output,
        analysis_data=analysis,
        analysis_report=f"{analysis['impact_summary']}\n\nÖneri: {analysis['recommendation']}",
        risk_score=analysis["risk_score"],
        error_message="",
    )


def _assess_impact(package_name, output, action, local, remaining):
    from client.ai_service import AIService

    if action == "remove" and _base_package_name(package_name) in CRITICAL_PACKAGES:
        return local
    try:
        service = AIService()
        budget = remaining - service.connect_timeout - 5
        if budget < 1:
            raise TimeoutError("Model yanıtı için yeterli süre kalmadı.")
        service.max_read_timeout = min(service.max_read_timeout, budget, 120)
        analysis = service.analyze_package_impact(package_name, output, action)
        if not isinstance(analysis, dict):
            raise ValueError("Paket değerlendirmesi alınamadı.")
        score = analysis.get("risk_score")
        services = analysis.get("affected_critical_services", [])
        if (
            type(score) is not int
            or not 0 <= score <= 10
            or not isinstance(services, list)
            or not all(isinstance(name, str) and name.strip() for name in services)
            or not all(
                isinstance(analysis.get(key), str) and analysis[key].strip()
                for key in ("impact_summary", "recommendation")
            )
        ):
            raise ValueError("Paket değerlendirmesi eksik veya geçersiz.")
        if local["is_dangerous"] and score < local["risk_score"]:
            return local
        return {
            **local,
            "analysis_source": "external_ai",
            "risk_score": score,
            "is_dangerous": score >= 7,
            "impact_summary": analysis["impact_summary"].strip(),
            "recommendation": analysis["recommendation"].strip(),
            "affected_critical_services": list(
                dict.fromkeys(
                    [*local["affected_critical_services"], *(name.strip() for name in services)]
                )
            ),
        }
    except Exception as exc:
        logger.warning(
            "Paket değerlendirmesinde yerel kurallar kullanıldı (%s).", type(exc).__name__
        )
        return local
