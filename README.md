# PMYS Yapay Zekâ

PMYS yönetim panelinin Django modülü, kayıtlı Pardus istemcilerinin kaynak kullanımını ve güvenlik göstergelerini işler. Yerel Ollama modeli üzerinden sistem raporu, yama değerlendirmesi ve politika önerisi üretir.

## Derleme ve deneme

Linux amd64 üzerinde:

```sh
docker build -t pmys-ai .
docker run --rm --network none -e DJANGO_SETTINGS_MODULE=config.test_settings --entrypoint python pmys-ai manage.py test
```

Panel modülün PostgreSQL veritabanını, `SECRET_KEY`, `PMYS_INTERNAL_TOKEN`, `PMYS_CONTROL_URL` ve `AI_HOST` ayarlarını sağlar. Üretim anahtarlarını dağıtım sırasında üretin. Uygulama Gunicorn ile 8000 numaralı portu dinler. Ajan olay işçisi `python manage.py run_ai_events` komutuyla başlatılır.

Dockerfile sabit özetli Python Bookworm imajını temel alır. Kaynak sürümün Linux amd64 bağımlılıklarını, GPU gerektirmeyen model çalışma ortamını ve eğitilmiş modelleri kullanır. Derlemede model dosyaları `models.sha256` ile doğrulanır. Modeller ve kod çalışma zamanı kullanıcısı için salt okunurdur. Python bağımlılıklarının lisansları dağıtım paketlerinde, libgomp lisans bildirimi imajdaki `/usr/share/doc/libgomp1/copyright` dosyasındadır.

Kaynak PMYS projesinin `cserma/pmys-ai` dağıtımından gelir. Proje kodu GNU GPL sürüm 3 ile sunulur. Tam metin `LICENSE` dosyasındadır.
