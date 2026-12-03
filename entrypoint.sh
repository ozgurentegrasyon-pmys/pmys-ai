#!/bin/sh
set -eu
python manage.py initialize_ai
exec "$@"
