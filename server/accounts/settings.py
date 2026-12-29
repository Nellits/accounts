import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import dj_database_url
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = False


def origin(variable):
    value = os.environ[variable].rstrip("/")
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username or value != f"https://{url.netloc}":
        raise ImproperlyConfigured(f"{variable} must be an HTTPS origin")
    return value


ACCOUNTS_ORIGIN = origin("ACCOUNTS_ORIGIN")
OIDC_PATH = "/realms/nellits"
DEFAULT_SIGNUP_APPS = ("blueprint", "inventory", "packages", "todos")
CLIENTS = {
    slug: {
        "name": name,
        "origin": origin(slug.upper() + "_ORIGIN"),
        "secret": os.environ[slug.upper() + "_CLIENT_SECRET"],
    }
    for slug, name in {
        "blueprint": "Blueprint",
        "inventory": "Home Inventory",
        "packages": "Package Tracking",
        "todos": "Todos",
    }.items()
}
FINANCE_ENABLED = bool(os.getenv("FINANCE_ORIGIN") or os.getenv("FINANCE_CLIENT_SECRET"))
if FINANCE_ENABLED:
    CLIENTS["finance"] = {
        "name": "Finance",
        "origin": origin("FINANCE_ORIGIN"),
        "secret": os.environ["FINANCE_CLIENT_SECRET"],
    }

# Separate backchannel credentials from OIDC login secrets. No key disables that caller.
PERMISSIONS_KEYS = {
    slug: os.environ[slug.upper() + "_PERMISSIONS_KEY"]
    for slug in ("finance", "inventory")
    if slug in CLIENTS and os.getenv(slug.upper() + "_PERMISSIONS_KEY")
}
if (any(not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", key)
        for key in PERMISSIONS_KEYS.values())
        or len(set(PERMISSIONS_KEYS.values())) != len(PERMISSIONS_KEYS)
        or set(PERMISSIONS_KEYS.values()) & {SECRET_KEY, *(c["secret"] for c in CLIENTS.values())}):
    raise ImproperlyConfigured("Use independent, strong permissions keys per service")

if len(SECRET_KEY) < 50 or any(len(c["secret"]) < 32 for c in CLIENTS.values()):
    raise ImproperlyConfigured("Accounts needs strong session and client secrets")

ALLOWED_HOSTS = [urlsplit(ACCOUNTS_ORIGIN).hostname, "healthcheck.railway.app"]
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_REDIRECT_EXEMPT = [r"^health/ready$"]
SECURE_HSTS_SECONDS = 31536000
SECURE_REFERRER_POLICY = "same-origin"
CSRF_COOKIE_NAME = "__Host-nellits-csrf"
CSRF_COOKIE_SECURE = True
CSRF_FAILURE_VIEW = "accounts.views.csrf_failure"
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_NAME = "__Host-nellits-sso"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 30 * 86400
DATA_UPLOAD_MAX_MEMORY_SIZE = 65536
DATA_UPLOAD_MAX_NUMBER_FIELDS = 100
USE_TZ = True
TIME_ZONE = "UTC"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
ROOT_URLCONF = "accounts.urls"
WSGI_APPLICATION = "accounts.wsgi.application"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "oauth2_provider",
    "accounts",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "accounts.middleware.AccountsMiddleware",
]
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {
        "context_processors": [
            "django.template.context_processors.request",
            "django.contrib.auth.context_processors.auth",
            "django.contrib.messages.context_processors.messages",
            "accounts.views.form_context",
        ],
    },
}]
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

database = dj_database_url.parse(os.environ["DATABASE_URL"], conn_max_age=60, conn_health_checks=True)
if database["ENGINE"] != "django.db.backends.postgresql":
    raise ImproperlyConfigured("Accounts requires PostgreSQL")
# The existing accounts-db has legacy tables in public. Isolate all Django objects.
database.setdefault("OPTIONS", {})["options"] = "-c search_path=nellits_accounts"
DATABASES = {"default": database}

AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
PASSWORD_RESET_TIMEOUT = 3600
EMAIL_HOST = os.getenv("EMAIL_HOST", "")
EMAIL_PORT = int(os.getenv("EMAIL_PORT", "587"))
EMAIL_USE_TLS = True
EMAIL_HOST_USER = os.getenv("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.getenv("EMAIL_HOST_PASSWORD", "")
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = os.getenv("EMAIL_FROM", "")

OAUTH2_PROVIDER = {
    "OIDC_ENABLED": True,
    "OIDC_ISS_ENDPOINT": ACCOUNTS_ORIGIN + OIDC_PATH,
    "OIDC_RSA_PRIVATE_KEY": os.environ["OIDC_SIGNING_KEY"].replace("\\n", "\n"),
    "OIDC_RESPONSE_TYPES_SUPPORTED": ["code"],
    "OIDC_RP_INITIATED_LOGOUT_ENABLED": True,
    "OIDC_RP_INITIATED_LOGOUT_STRICT_REDIRECT_URIS": True,
    "ALLOWED_REDIRECT_URI_SCHEMES": ["https"],
    "PKCE_REQUIRED": True,
    "COMPLIANT_BCP_RFC9700_PKCE_METHOD": True,
    "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
    "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT": True,
    "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT": True,
    "COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS": True,
    "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True,
    "OAUTH2_VALIDATOR_CLASS": "accounts.oidc.AccountsValidator",
    "SCOPES": {"openid": "Sign in", "profile": "Name", "email": "Email address"},
    "DEFAULT_SCOPES": ["openid"],
    "AUTHORIZATION_CODE_EXPIRE_SECONDS": 60,
    "ACCESS_TOKEN_EXPIRE_SECONDS": 300,
    "ID_TOKEN_EXPIRE_SECONDS": 300,
    "REFRESH_TOKEN_EXPIRE_SECONDS": 3600,
    "REFRESH_TOKEN_REUSE_PROTECTION": True,
}

MCP_SERVICE_KEY = os.environ.get("MCP_SERVICE_KEY", "")
if MCP_SERVICE_KEY and (
    not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", MCP_SERVICE_KEY)
    or MCP_SERVICE_KEY in {SECRET_KEY, *PERMISSIONS_KEYS.values(), *(c["secret"] for c in CLIENTS.values())}
):
    raise ImproperlyConfigured("Use an independent, strong MCP service credential")
