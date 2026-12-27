"""Isolated tests only. No hosted environment or directory required."""
import os
from secrets import token_urlsafe

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

os.environ.update(
    DJANGO_SECRET_KEY=token_urlsafe(64),
    ACCOUNTS_ORIGIN="https://accounts.example.test",
    DATABASE_URL="postgresql://localhost/unused",
    OIDC_SIGNING_KEY=rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode(),
)
for slug in ("BLUEPRINT", "INVENTORY", "PACKAGES", "TODOS", "FINANCE"):
    os.environ[slug + "_ORIGIN"] = f"https://{slug.lower()}.example.test"
    os.environ[slug + "_CLIENT_SECRET"] = token_urlsafe(40)
os.environ["FINANCE_PERMISSIONS_KEY"] = token_urlsafe(40)
os.environ["INVENTORY_PERMISSIONS_KEY"] = token_urlsafe(40)

from .settings import *  # noqa: E402,F403

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
STORAGES["staticfiles"] = {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
ALLOWED_HOSTS = ["testserver", "accounts.example.test"]
