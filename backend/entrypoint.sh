#!/bin/sh
set -e

echo "Bl4ckHawk backend: waiting briefly for Postgres to accept connections..."
sleep 2

echo "Bl4ckHawk backend: running Alembic migrations..."
alembic upgrade head

echo "Bl4ckHawk backend: starting API server..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
