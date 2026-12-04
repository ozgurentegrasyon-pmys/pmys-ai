import asyncio
import requests
import logging
import json
import math
import re
import os
import threading
import time
from .services.model_profile import read_model_profile
from urllib.parse import urlsplit
from .chat_stream import ChatOutput, chat_events, failure_message, read_chat, response_lines
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)


class AIServiceUnavailable(RuntimeError):
    pass


class AIService:
    _session_state = threading.local()
    _health_lock = threading.Lock()
    _health_cache = {}

    def __init__(self, model_name=None):
        self.model = model_name or os.environ.get("AI_MODEL", "sysadmin-ai")
        self.host = os.environ.get("AI_HOST", "http://ollama:11434").strip().rstrip("/")
        self.rag = None
        self.connect_timeout = self._env_float("AI_CONNECT_TIMEOUT", 3.0)
        self.health_timeout = self._env_float("AI_HEALTH_TIMEOUT", 3.0)
        self.max_read_timeout = min(
            360.0, self._env_float("AI_MAX_READ_TIMEOUT", 360.0)
        )
        self.timeout_multiplier = self._env_float("AI_TIMEOUT_MULTIPLIER", 1.0)
        self.num_ctx = self._env_int("AI_NUM_CTX", 4096)
        self.num_predict = self._env_int("AI_NUM_PREDICT", 512)
        self.keep_alive = os.environ.get("AI_KEEP_ALIVE", "-1" if self.local_host else "30m")
        profile = read_model_profile() or {}
        self.model = model_name or profile.get("model", self.model)
        parameters = profile.get("parameters", {})
        self.num_ctx = parameters.get("num_ctx", self.num_ctx)
        self.num_predict = parameters.get("num_predict", self.num_predict)
        self.keep_alive = parameters.get("keep_alive", self.keep_alive)
        if self.keep_alive == "-1":
            self.keep_alive = -1
        self.sampling = {
            key: parameters.get(key, default)
            for key, default in (
                ("temperature", 0.2),
                ("top_p", 0.9),
                ("top_k", 40),
                ("repeat_penalty", 1.1),
            )
        }
        self.profile_active = bool(profile)

    @staticmethod
    def _env_int(name, default):
        try:
            return int(os.environ.get(name, default))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _env_float(name, default):
        try:
            value = float(os.environ.get(name, default))
            return value if math.isfinite(value) and value > 0 else default
        except (TypeError, ValueError):
            return default

    @property
    def local_host(self):
        return urlsplit(self.host).hostname in {"ollama", "localhost", "127.0.0.1", "::1"}

    @property
    def is_configured(self):
        return bool(self.host)

    def ensure_configured(self):
        if not self.is_configured:
            raise AIServiceUnavailable(
                "AI servisi yapılandırılmamış. AI_HOST ortam değişkenini tanımlayın."
            )

    def ensure_available(self):
        self.ensure_configured()
        current_time = time.monotonic()
        with self._health_lock:
            cached = self._health_cache.get(self.host)
        if cached and cached["expires_at"] > current_time:
            if cached["available"]:
                return
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.")
        try:
            response = self._get_session().get(
                f"{self.host}/api/tags",
                timeout=(self.connect_timeout, self.health_timeout),
            )
            available = response.status_code == 200
        except requests.exceptions.RequestException:
            available = False
        with self._health_lock:
            self._health_cache[self.host] = {
                "available": available,
                "expires_at": current_time + (15.0 if available else 5.0),
            }
        if not available:
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.")

    @classmethod
    def _get_session(cls):
        session = getattr(cls._session_state, "session", None)
        if session is None:
            retry = Retry(
                total=0,
                connect=0,
                read=0,
                status=0,
                backoff_factor=0.5,
                allowed_methods=frozenset({"POST"}),
                status_forcelist=(502, 503),
                respect_retry_after_header=True,
                raise_on_status=False,
            )
            adapter = HTTPAdapter(
                max_retries=retry, pool_connections=10, pool_maxsize=10
            )
            session = requests.Session()
            session.mount("https://", adapter)
            session.mount("http://", adapter)
            cls._session_state.session = session
        return session

    def _get_rag(self):
        self.ensure_configured()
        if self.rag is None:
            try:
                from .rag_service import get_rag_service

                self.rag = get_rag_service()
            except Exception as e:
                logger.info(f" Rag Service Başlatılamadı: {e}")
        return self.rag

    def _clean_response(self, content):
        if not content or not isinstance(content, str):
            return content
        if "</think>" in content:
            content = content.split("</think>")[-1]
        content = re.sub("```(?:json)?", "", content).strip()
        try:
            json.loads(content)
            return content
        except json.JSONDecodeError:
            match = re.search("(\\{.*\\}|\\[.*\\])", content, re.DOTALL)
            if match:
                return match.group(0)
            return content

    def _send_request_to_colab(
        self, prompt, json_mode=False, timeout=120, num_predict=None, system_message=None, live=False
    ):
        self.ensure_configured()
        url = f"{self.host}/api/chat"
        output_tokens = num_predict or self.num_predict
        if self.profile_active:
            output_tokens = min(output_tokens, self.num_predict)
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "think": False,
            "keep_alive": self.keep_alive,
            "options": {
                "num_ctx": self.num_ctx,
                "num_predict": output_tokens,
                **self.sampling,
            },
        }
        if system_message:
            payload["messages"].insert(0, {"role": "system", "content": system_message})
        if json_mode:
            payload["format"] = "json"
        headers = {
            "ngrok-skip-browser-warning": "true",
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        }
        if system_message:
            budget = min(float(timeout) * self.timeout_multiplier, self.max_read_timeout)
            cpu_profile = self.timeout_multiplier > 1
            total = budget if cpu_profile else min(budget, 180.0)
            limits = dict(
                connect=self.connect_timeout, first=total if cpu_profile else min(total, 90.0),
                idle=total if cpu_profile else min(total, 30.0), total=total,
            )
            if live:
                return chat_events(url, payload, headers, **limits)
            return asyncio.run(read_chat(url, payload, headers, **limits))
        try:
            logger.info(
                f" AI İSTEĞİ: {self.host} (Model: {self.model}, JSON Modu: {json_mode})"
            )
            started_at = time.monotonic()
            read_timeout = min(
                float(timeout) * self.timeout_multiplier, self.max_read_timeout
            )
            response = self._get_session().post(
                url,
                json=payload,
                headers=headers,
                timeout=(self.connect_timeout, read_timeout),
            )
            if response.status_code == 200:
                response_data = response.json()
                content = response_data.get("message", {}).get("content", "")
                elapsed = time.monotonic() - started_at
                load_seconds = response_data.get("load_duration", 0) / 1000000000
                eval_count = response_data.get("eval_count", 0)
                eval_seconds = response_data.get("eval_duration", 0) / 1000000000
                token_rate = eval_count / eval_seconds if eval_seconds else 0
                logger.info(
                    f" AI YANITI ALINDI (Süre: {elapsed:.1f}s, Model yükleme: {load_seconds:.1f}s, Hız: {token_rate:.1f} token/s, Uzunluk: {len(content)})"
                )
                return content
            raise AIServiceUnavailable(
                f"AI servisi HTTP {response.status_code} yaniti verdi."
            )
        except AIServiceUnavailable:
            raise
        except requests.exceptions.RequestException as exc:
            if self._is_read_timeout(exc):
                logger.warning("AI modeli süre sınırında yanıt vermedi: %s", exc)
                raise AIServiceUnavailable(
                    "Model süre sınırı içinde yanıt veremedi. Daha kısa bir istekle yeniden deneyin."
                ) from exc
            logger.warning("AI servisine baglanilamadi: %s", exc)
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.") from exc
        except (ValueError, TypeError, KeyError) as exc:
            logger.warning("AI servisi gecersiz yanit verdi: %s", exc)
            raise AIServiceUnavailable("AI servisi geçersiz bir yanıt verdi.") from exc

    @staticmethod
    def _is_read_timeout(error):
        from urllib3.exceptions import ReadTimeoutError

        pending = [error]
        seen = set()
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, (requests.exceptions.ReadTimeout, ReadTimeoutError)):
                return True
            for nested in (
                getattr(current, "reason", None),
                current.__cause__,
                current.__context__,
                *current.args,
            ):
                if isinstance(nested, BaseException):
                    pending.append(nested)
        return False

    def prioritize_patches(self, system_info, cve_list):
        if not cve_list or len(str(cve_list)) < 5:
            return {
                "genel_risk_durumu": "Normal",
                "acil_yamalar": [],
                "bekleyebilir_yamalar": [
                    {"paket_adi": "Bilgi", "neden_bekleyebilir": "Bekleyen yama yok."}
                ],
            }
        prompt = f'\n        Sen bir Linux Güvenlik Uzmanısın. Aşağıdaki paket listesini analiz et.\n        \n        Sistem: {system_info}\n        Paketler: {cve_list}\n\n        GÖREV: \n        1. Kritik sistem bileşenlerini (kernel, bash, ssh, ssl, sudo, systemd vb.) ACİL olarak işaretle.\n        2. Diğerlerini (tarayıcı, ofis araçları, kütüphaneler) BEKLEYEBİLİR olarak işaretle.\n        3. Çok fazla paket varsa en önemli 15-20 tanesine odaklan.\n\n        SADECE JSON FORMATINDA YANIT VER:\n        {{\n            "acil_yamalar": [ {{"paket_adi": "...", "neden_acil": "..."}} ],\n            "bekleyebilir_yamalar": [ {{"paket_adi": "...", "neden_bekleyebilir": "..."}} ],\n            "genel_risk_durumu": "Kritik / Uyari / Normal"\n        }}\n        '
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=240)
        cleaned = self._clean_response(raw_response)
        try:
            data = json.loads(cleaned)
            return {
                "acil_yamalar": data.get("acil_yamalar", []),
                "bekleyebilir_yamalar": data.get("bekleyebilir_yamalar", []),
                "genel_risk_durumu": data.get("genel_risk_durumu", "Bilinmiyor"),
            }
        except Exception:
            return {
                "genel_risk_durumu": "Analiz Hatası",
                "acil_yamalar": [
                    {"paket_adi": "Hata", "neden_acil": "AI yanıtı işlenemedi"}
                ],
                "bekleyebilir_yamalar": [],
            }

    def analyze_logs(self, log_content):
        log_str = str(log_content)
        if len(log_str) > 2000:
            log_str = (
                "...[Önceki loglar yapay zekayı yormamak için kesildi]...\n"
                + log_str[-2000:]
            )
        prompt = f'\n        LOGLARI ANALİZ ET:\n        {log_str}\n        \n        AŞAĞIDAKİ JSON FORMATININ DIŞINA ASLA ÇIKMA, YALNIZCA JSON VER:\n        {{\n            "ozet": "Özet...",\n            "hatalar": ["Hata 1"],\n            "kok_neden": "Kök neden...",\n            "ciddiyet": "Yüksek/Orta"\n        }}\n        '
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=300)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "ozet": "Hata oluştu",
                "kok_neden": f"Çıktı Hatası: {cleaned[:200]}",
                "hatalar": [],
                "ciddiyet": "Bilinmiyor",
            }

    def chat_with_admin(self, user_message, system_stats=None, *, live=False):
        import re

        context = {}
        for field in ("cpu_usage", "ram_usage", "disk_usage", "swap_usage", "uptime_hours", "network_io_mb"):
            value = (system_stats or {}).get(field)
            if type(value) in (float, int) and math.isfinite(value):
                context[field] = value
        for field in ("Hostname", "Durum"):
            value = (system_stats or {}).get(field)
            if isinstance(value, str):
                context[field] = value[:255]
        labels = {"cpu_usage": "CPU", "ram_usage": "RAM", "disk_usage": "disk", "swap_usage": "takas"}
        readings = [f"{name} %{context[key]:g}" for key, name in labels.items() if key in context]
        if "uptime_hours" in context:
            readings.append(f"çalışma süresi {context['uptime_hours']:g} saat")
        if "network_io_mb" in context:
            readings.append(f"ağ trafiği {context['network_io_mb']:g} MB/sn")

        def unavailable(message):
            if readings:
                message += " Son bildirilen cihaz ölçümleri (model yorumu değildir): " + ", ".join(readings) + "."
            return AIServiceUnavailable(message)

        try:
            self.ensure_available()
        except AIServiceUnavailable as exc:
            raise unavailable(str(exc)) from exc
        is_ui_question = False
        ui_keywords = [
            "sitede",
            "arayüz",
            "panel",
            "pmys",
            "menü",
            "buton",
            "sekme",
            "log analizi",
        ]
        if any((word in user_message.lower() for word in ui_keywords)):
            is_ui_question = True
        if is_ui_question:
            rag = self._get_rag()
            guide = rag.get_context(user_message.lower(), k=3) if rag else ""
            instructions = "PMYS rehberine göre özelliğin yerini kısaca anlat. Terminal komutu verme."
            context_text = f"PMYS rehberi: {guide}\n"
        else:
            instructions = "Pardus sorularına kısa Türkçe cümlelerle yanıt ver. İlk cümlene doğrudan konunun adıyla başla. Tek bir kullanım ölçümü donanım arızasını kanıtlamaz. Örnek değerleri cihazın son ölçümünden ayır. Kullanıcı isterse komut ver."
            context_text = ""
        if context:
            identity = [json.dumps(context[key], ensure_ascii=False) for key in ("Hostname", "Durum") if key in context]
            context_text += "Son cihaz bildirimi: " + ", ".join(identity + readings) + ".\n"

        cpu_profile = self.timeout_multiplier > 1
        raw_response = self._send_request_to_colab(
            context_text + user_message, json_mode=False, system_message=instructions,
            timeout=120 if cpu_profile else 90, num_predict=96 if cpu_profile else 192,
            live=live,
        )
        if live:
            return response_lines(raw_response, unavailable)
        reason = raw_response.reason if isinstance(raw_response, ChatOutput) else "complete"
        text = raw_response.text if isinstance(raw_response, ChatOutput) else (raw_response or "")
        text = re.sub(r"<think>.*?(?:</think>|$)", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
        if not any(char.isalnum() for char in text):
            raise unavailable(failure_message(reason))
        if reason != "complete":
            labels = {
                "length": "modelin yanıt uzunluğu sınırına ulaşıldı",
                "deadline": "toplam bekleme süresi doldu",
                "idle": "model yeni metin göndermeyi durdurdu",
                "early_end": "model bağlantısı erken kapandı",
                "upstream_error": "model bağlantısı kesildi",
            }
            label = labels.get(reason, "model yanıtı tamamlanmadı")
            return {"response": f"Kısmi model yanıtı ({label}): {text}", "partial": True, "reason": reason}
        return {"response": text}

    def optimize_policy(self, config_content, config_type="Linux Config"):
        prompt = f'\n        Sen uzman bir Pardus ve Siber Güvenlik (Blue Team) uzmanısın.\n        Aşağıdaki {config_type} (Konfigürasyon) dosyasını incele. \n        Güvenlik açıklarını, gereksiz açık portları veya zayıf ayarları tespit et ve daha güvenli hale getirmek için optimize et.\n        \n        DOSYA İÇERİĞİ:\n        {config_content}\n\n        AŞAĞIDAKİ JSON FORMATININ DIŞINA ASLA ÇIKMA, YALNIZCA JSON VER:\n        {{\n            "guvenlik_skoru": "1-10 arası bir puan",\n            "zayifliklar": ["Zayıflık 1", "Zayıflık 2"],\n            "oneriler": ["Şu satırı şu şekilde değiştir: ..."],\n            "optimize_edilmis_kod": "Eğer mümkünse düzeltilmiş konfigürasyon metni"\n        }}\n        '
        raw_response = self._send_request_to_colab(
            prompt, json_mode=True, timeout=120, num_predict=1024
        )
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "guvenlik_skoru": "0",
                "zayifliklar": ["Analiz hatası"],
                "oneriler": [f"Hata: {cleaned[:200]}"],
            }

    def analyze_package_impact(self, package_name, raw_apt_data, action="remove"):
        prompt = f"""\n        Sen bir Linux Sistem Yöneticisi ve Paket Uzmanısın. \n        Aşağıdaki paketin '{action}' (işlem) yapılması durumunda sistemin nasıl etkileneceğini analiz et.\n\n        [PAKET]: {package_name}\n        [HAM BAĞIMLILIK VERİSİ]:\n        {raw_apt_data[:2000]} \n\n        GÖREV:\n        1. Bu paket silinirse (veya kurulursa), sistemdeki hangi kritik bileşenler (GUI, Ağ, Boot, PMYS vb.) zarar görebilir?\n        2. 0-10 arası bir risk puanı ver (0: Tamamen Güvenli, 10: Sistem Çökebilir).\n        3. Riskleri ve yan etkileri maddeler halinde açıkla.\n\n        SADECE JSON FORMATINDA YANIT VER:\n        {{\n            "risk_score": 0,\n            "impact_summary": "Kısa özet...",\n            "affected_critical_services": ["Servis 1", "Servis 2"],\n            "recommendation": "Yöneticiye tavsiye (Örn: 'Bu paketi silmeyin')",\n            "is_dangerous": true/false\n        }}\n        """
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=60)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "risk_score": 5,
                "impact_summary": "Analiz raporu oluşturulamadı, ham veriyi inceleyin.",
                "is_dangerous": False,
            }

    def suggest_maintenance_window(self, hourly_trends, hostname="Bilinmeyen"):
        trend_summary = "\n".join(
            [f"{item['hour']}: %{item['load']}" for item in hourly_trends]
        )
        prompt = f"""\n        Sen bir Sistem Operasyonları Uzmanısın (SRE). \n        Aşağıdaki makine için son 1 haftalık saatlik ortalama CPU yük trendleri gelmiştir:\n\n        [CİHAZ]: {hostname}\n        [YÜK TRENDLERİ]:\n        {trend_summary}\n\n        GÖREV:\n        1. Bu trendlere göre sistemin en 'boşta' (idle) olduğu 2-3 saatlik zaman dilimini tespit et.\n        2. Bu dilimin neden en güvenli olduğunu açıkla (Örn: 'Gece 03:00'te yük %2'ye düşüyor').\n        3. Toplu yamalar için kesin bir başlangıç saati öner.\n\n        SADECE JSON FORMATINDA YANIT VER:\n        {{\n            "suggested_start_time": "00:00",\n            "duration_hours": 2,\n            "reasoning": "Teknik açıklama...",\n            "risk_level": "Düşük/Orta/Yüksek",\n            "best_window": "02:00 - 04:00"\n        }}\n        """
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=120)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "suggested_start_time": "03:00",
                "reasoning": "Analiz yapılamadı, varsayılan gece saati öneriliyor.",
                "best_window": "03:00 - 05:00",
            }

    def translate_query_to_orm(self, user_query):
        prompt = f"""\n        Sen bir Django Uzmanısın. Kullanıcının 'Client' (İstemci) tablosu üzerindeki arama isteğini Django ORM 'filter()' parametrelerine dönüştür.\n\n        [VERİTABANI ŞEMASI - Client Modeli]\n        - hostname: string\n        - ip_address: string\n        - status: "Online" veya "Offline"\n        - last_seen: datetime\n        - system_info: JSONField (İçindekiler: cpu_usage, ram_usage, disk_usage, uptime_hours, process_count)\n\n        [ÖRNEK DÖNÜŞÜMLER]\n        - "CPU kullanımı %80'den fazla olanlar" -> {{"system_info__cpu_usage__gt": 80}}\n        - "Çevrimdışı olan cihazlar" -> {{"status": "Offline"}}\n        - "Son 3 gündür görülmeyenler" -> {{"last_seen_days_ago": 3}}\n        - "RAM kullanımı %90 üstü ve ismi 'pardus' ile başlayanlar" -> {{"system_info__ram_usage__gt": 90, "hostname__icontains": "pardus"}}\n\n        Kullanıcı İsteği: "{user_query}"\n\n        GÖREV:\n        1. Kullanıcının niyetini anla.\n        2. Django ORM 'filter' kwargs formatında bir JSON objesi üret.\n        3. 'last_seen' için gün cinsinden bir "last_seen_days_ago" anahtarı kullan (backend bunu işleyecek).\n\n        [KRİTİK TALİMAT]\n        - Kullanıcı aksini belirtmedikçe (örn: 'hepsi', 'çevrimdışı olanlar', 'tüm kayıtlar' demedikçe) filtrelere MUTLAKA {{"status": "Online"}} ekle. \n        - 'explanation' alanında ASLA 'lte', 'gt', 'parametre', 'ORM', 'filtre' gibi teknik terimler kullanma. \n        - Sadece kullanıcının neyi gördüğünü doğal bir dille yaz. \n        - Örn: "CPU kullanımı %50'den az olan aktif istemciler listeleniyor."\n\n        SADECE JSON FORMATINDA YANIT VER:\n        {{\n            "filters": {{...}},\n            "explanation": "Doğal dilde açıklama...",\n            "target_model": "Client"\n        }}\n        """
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=120)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "filters": {},
                "explanation": "Sorgu anlaşılamadı.",
                "target_model": "Client",
            }

    def generate_ml_report(self, ml_stats, time_period="Bu Ay"):
        prompt = f"""\n        Sen sistem yöneticilerine rapor sunan bir Veri Analistisin.\n        Makine Öğrenmesi (ML) algoritmamızdan {time_period} için aşağıdaki sayısal veriler ve anomali istatistikleri geldi:\n        \n        ML Verileri:\n        {ml_stats}\n        \n        Sayısal verileri yöneticilerin anlayabileceği, yönetici özetine (Executive Summary) sahip doğal, akıcı bir metne dönüştür. Hangi günlerde ısınma veya anormallik olduğunu vurgula.\n\n        AŞAĞIDAKİ JSON FORMATININ DIŞINA ASLA ÇIKMA, YALNIZCA JSON VER:\n        {{\n            "rapor_basligi": "Aylık Sistem Durum ve Anomali Raporu",\n            "yonetici_ozeti": "Genel olarak sistemler %10 daha fazla ısındı...",\n            "detayli_analiz": "Makine 1'de şu tarihte CryptoMiner şüphesi...",\n            "alinmasi_gereken_aksiyonlar": ["Makine 1'i formatla", "Politikaları sıkılaştır"]\n        }}\n        """
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=300)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception:
            return {
                "yonetici_ozeti": "Rapor oluşturulamadı",
                "detayli_analiz": f"Format Hatası: {cleaned[:200]}",
                "alinmasi_gereken_aksiyonlar": [],
            }

    def generate_self_report(self, system_metrics, security_data, zombie_data):
        import json

        prompt = f'\nSen uzman bir sistem analistisin. \nAşağıdaki sistem verilerini analiz et.\n\n[SİSTEM VERİLERİ]\n- Metrikler: {json.dumps(system_metrics)}\n- Güvenlik: {json.dumps(security_data)}\n- Zombi Prosesler: {json.dumps(zombie_data)}\n\nGÖREV:\n1. "overall_health_score" değerini gelen SİSTEM VERİLERİNE bakarak 1 ile 100 arasında GERÇEKÇİ OLARAK HESAPLA. (Örneğin sistem kusursuzsa 95-100 ver, çok kötüyse 20 ver).\n2. "visual_report_markdown" alanına sistemin RAM ve CPU oranlarını değerlendiren, hataları belirten 3 cümlelik YENİ ve ÖZGÜN bir analiz yaz. Sakın bu cümleyi kopyalama.\n3. SADECE VE SADECE aşağıdaki JSON şablonunu kullan ve içindeki BOŞLUKLARI kendi analizinle doldur.\n\n[İSTENEN ÇIKTI (SADECE JSON YAZ)]\n{{\n    "report_title": "Sistem Sağlık Raporu",\n    "visual_report_markdown": "",\n    "decisions": [\n        {{"issue": "", "decision": "", "priority": ""}}\n    ],\n    "overall_health_score": 100,\n    "summary": ""\n}}\n'
        raw_response = self._send_request_to_colab(prompt, json_mode=True, timeout=300)
        cleaned = self._clean_response(raw_response)
        try:
            return json.loads(cleaned)
        except Exception as e:
            return {
                "report_title": "Rapor Oluşturulamadı",
                "visual_report_markdown": f"### Hata JSON parse edilemedi.Modelin Yanıtı: {cleaned[:300]}Python Hatası: {str(e)}",
                "decisions": [],
                "overall_health_score": 0,
                "summary": "Hata oluştu.",
            }
