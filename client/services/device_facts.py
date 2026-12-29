import math
import re
import unicodedata


DEVICE = r"(?:bilgisayar(?:ın)?|cihaz(?:ın)?|istemci(?:nin)?|makine(?:nin)?|sistem(?:in)?)"
SELECTION = r"(?:(?:seçili|seçilen|seçtiğim|bu|aktif) )?"
NAME = re.compile(
    rf"(?:{SELECTION}{DEVICE} (?:adı(?:nı)?|ismi(?:ni)?|hostname)|hostname|ana makine adı)"
    r"(?: ne| nedir| hangisi| göster| yaz| söyle| verir misin| söyler misin)?"
)
MEASUREMENT = re.compile(
    rf"(?:{SELECTION}{DEVICE} )?(?:son |güncel |anlık )?"
    r"(cpu|işlemci|ram|bellek|disk|takas|swap)(?: kullanım(?:ı|ını)?| doluluk oranı)"
    r"(?: nedir| ne kadar| kaç| yüzde kaç| göster| yaz| söyle)?"
)
CONNECTION = re.compile(
    rf"(?:{SELECTION}{DEVICE} )?"
    r"(?:bağlantı durumu(?: ne| nedir)?|çevrim ?içi mi|çevrim ?dışı mı|bağlı mı|aktif mi)"
)
DEFINITION = re.compile(
    rf"(?:(?:pardus )?{DEVICE} )?(çevrim ?içi|çevrim ?dışı)"
    r"(?: olması| olmak| durumu)? (?:ne demek|nedir|ne anlama gelir|ne demektir)"
)
FIELDS = {
    "cpu": ("cpu_usage", "İşlemci"),
    "işlemci": ("cpu_usage", "İşlemci"),
    "ram": ("ram_usage", "Bellek"),
    "bellek": ("ram_usage", "Bellek"),
    "disk": ("disk_usage", "Disk"),
    "takas": ("swap_usage", "Takas alanı"),
    "swap": ("swap_usage", "Takas alanı"),
}


def normalize_query(message):
    query = unicodedata.normalize("NFC", message).replace("İ", "i").replace("I", "ı").lower()
    query = " ".join(query.split()).strip(" .?!")
    query = query.removeprefix("lütfen ").removesuffix(" lütfen")
    return query


def asks_for_identity(message):
    question = normalize_query(message).partition(". ")[0]
    return bool(NAME.fullmatch(question) or CONNECTION.fullmatch(question))


def device_fact(message, stats):
    query = normalize_query(message)
    definition, _, extra = query.partition("? ")
    meaning = DEFINITION.fullmatch(definition)
    if meaning and extra in ("", "kısaca açıkla", "tek cümleyle açıkla", "kısaca anlat"):
        from .heartbeat import get_offline_timeout_seconds

        seconds = get_offline_timeout_seconds()
        if "dışı" in meaning[1]:
            return f"Çevrimdışı, ajanın etkin olmadığı veya son {seconds} saniyede bildirim göndermediği anlamına gelir."
        return f"Çevrimiçi, etkin ajanın son {seconds} saniyede PMYS’ye bildirim gönderdiği anlamına gelir."
    if CONNECTION.fullmatch(query):
        if not isinstance(stats.get("online"), bool):
            return stats.get("Durum") or "Sistem analizi ekranından bir istemci seçin."
        name = " ".join(str(stats.get("Hostname") or "İstemci").split())[:255]
        return f"{name} çevrimiçi." if stats["online"] else f"{name} çevrimdışı."
    question, _, instruction = query.partition(". ")
    match = MEASUREMENT.fullmatch(question)
    if not match and not NAME.fullmatch(question):
        return None
    if instruction:
        if match:
            target = r"(?:oranla|değerle|yüzdeyle)"
        else:
            target = rf"(?:{DEVICE} )?(?:adıyla|ismiyle|hostname ile)"
        if not re.fullmatch(
            rf"(?:sadece|yalnızca|yalnız) {target} (?:cevap ver|yanıt ver)", instruction
        ):
            return None
    hostname = stats.get("Hostname")
    if not isinstance(hostname, str) or not hostname.strip():
        return "Sistem analizi ekranından bir istemci seçin."
    if not match:
        return " ".join(hostname.split())[:255]
    if stats.get("online") is False:
        return "İstemci çevrimdışı. Güncel bir ölçüm bulunmuyor."
    key, label = FIELDS[match.group(1)]
    value = stats.get(key)
    if type(value) not in (float, int) or not 0 <= value <= 100 or not math.isfinite(value):
        return f"{label} kullanımı için geçerli bir ölçüm bulunamadı."
    percent = f"%{value:g}".replace(".", ",")
    return percent if instruction else f"{label} kullanımı son bildirimde {percent}."
