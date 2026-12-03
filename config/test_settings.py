import os

os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-secret-key-that-is-never-used-in-production")
os.environ.setdefault("DJANGO_DEBUG", "true")
from .settings import *

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
