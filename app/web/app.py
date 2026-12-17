"""Minimal two-tier demo: a web tier that records visits in PostgreSQL.

The point of this app is not the feature - it is to be a realistic, hardened
workload for the security controls in this repository to protect:

- it runs as a non-root user on a read-only root filesystem (see the Dockerfile);
- it reads its database password from a mounted Secret, never from the image;
- it talks to the database only, which the NetworkPolicies enforce;
- it exposes liveness and readiness probes so rollouts are safe.
"""
import os
import time

import psycopg
from flask import Flask, jsonify

app = Flask(__name__)

DSN = (
    f"host={os.environ.get('DB_HOST', 'db')} "
    f"port={os.environ.get('DB_PORT', '5432')} "
    f"dbname={os.environ.get('DB_NAME', 'shop')} "
    f"user={os.environ.get('DB_USER', 'shop')} "
    f"password={os.environ.get('DB_PASSWORD', '')}"
)


def _connect(retries: int = 10, delay: float = 1.0) -> psycopg.Connection:
    """Connect to PostgreSQL, retrying while the database pod starts."""
    last: Exception | None = None
    for _ in range(retries):
        try:
            return psycopg.connect(DSN, connect_timeout=3)
        except Exception as exc:  # noqa: BLE001 - startup retry on any driver error
            last = exc
            time.sleep(delay)
    raise RuntimeError(f"database unavailable: {last}")


def _init() -> None:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "CREATE TABLE IF NOT EXISTS visits ("
            "id SERIAL PRIMARY KEY, seen_at TIMESTAMPTZ DEFAULT now())"
        )
        conn.commit()


@app.get("/")
def index():
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "CREATE TABLE IF NOT EXISTS visits ("
            "id SERIAL PRIMARY KEY, seen_at TIMESTAMPTZ DEFAULT now())"
        )
        cur.execute("INSERT INTO visits DEFAULT VALUES")
        cur.execute("SELECT count(*) FROM visits")
        total = cur.fetchone()[0]
        conn.commit()
    return jsonify(service="shop-web", visits=total)


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/readyz")
def readyz():
    try:
        with _connect(retries=1) as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
        return jsonify(status="ready")
    except Exception as exc:  # noqa: BLE001
        return jsonify(status="not-ready", error=str(exc)), 503


if __name__ == "__main__":
    _init()
    app.run(host="0.0.0.0", port=8080)  # noqa: S104 - bound inside the pod only
