#!/bin/sh
set -eu
python manage.py collectstatic --noinput --verbosity 0
python manage.py prepare_accounts
exec gunicorn accounts.wsgi:application --bind "0.0.0.0:${PORT:-8080}" --workers 1 --threads 3 --timeout 45
