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
FIELDS = {
    "cpu": ("cpu_usage", "İşlemci"),
    "işlemci": ("cpu_usage", "İşlemci"),
    "ram": ("ram_usage", "Bellek"),
    "bellek": ("ram_usage", "Bellek"),
    "disk": ("disk_usage", "Disk"),
    "takas": ("swap_usage", "Takas alanı"),
    "swap": ("swap_usage", "Takas alanı"),
}


def device_fact(message, stats):
    query = unicodedata.normalize("NFC", message).replace("İ", "i").replace("I", "ı").lower()
    query = " ".join(query.split()).strip(" .?!")
    query = query.removeprefix("lütfen ").removesuffix(" lütfen")
    question, _, instruction = query.partition(". ")
    match = MEASUREMENT.fullmatch(question)
    if not match and not NAME.fullmatch(question):
        return None
    if instruction:
        if match:
            target = r"(?:oranla|değerle|yüzdeyle)"
        else:
            target = rf"(?:{DEVICE} )?(?:adıyla|ismiyle|hostname ile)"
        if not re.fullmatch(rf"(?:sadece|yalnızca|yalnız) {target} (?:cevap ver|yanıt ver)", instruction):
            return None
    hostname = stats.get("Hostname")
    if not isinstance(hostname, str) or not hostname.strip():
        return "Sistem analizi ekranından bir istemci seçin."
    if not match:
        return " ".join(hostname.split())[:255]
    key, label = FIELDS[match.group(1)]
    value = stats.get(key)
    if type(value) not in (float, int) or not 0 <= value <= 100 or not math.isfinite(value):
        return f"{label} kullanımı için geçerli bir ölçüm bulunamadı."
    percent = f"%{value:g}".replace(".", ",")
    return percent if instruction else f"{label} kullanımı son bildirimde {percent}."
