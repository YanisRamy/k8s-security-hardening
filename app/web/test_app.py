"""Unit tests for the web tier.

The database is replaced by a small fake, so these run with no PostgreSQL and no
network - the admission policies and their kyverno tests cover the Kubernetes
side; this covers the app's own request handling.
"""
import sys
import types
import unittest
from unittest import mock


class _FakeCursor:
    def __init__(self, store):
        self._store = store

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, *args):
        self._last = sql
        if sql.strip().upper().startswith("INSERT"):
            self._store["n"] += 1

    def fetchone(self):
        if "count(*)" in self._last:
            return (self._store["n"],)
        return (1,)


class _FakeConn:
    def __init__(self, store):
        self._store = store

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def cursor(self):
        return _FakeCursor(self._store)

    def commit(self):
        pass


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Provide a stub 'psycopg' module so importing app.py needs no driver.
        cls.store = {"n": 0}
        fake = types.ModuleType("psycopg")
        fake.Connection = _FakeConn
        fake.connect = lambda *a, **k: _FakeConn(cls.store)
        sys.modules["psycopg"] = fake
        import app  # noqa: WPS433 - imported after the stub is in place

        cls.app = app
        cls.client = app.app.test_client()

    def test_healthz_ok(self):
        resp = self.client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ok")

    def test_readyz_ok(self):
        resp = self.client.get("/readyz")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ready")

    def test_index_counts_visits(self):
        first = self.client.get("/").get_json()["visits"]
        second = self.client.get("/").get_json()["visits"]
        self.assertEqual(second, first + 1)

    def test_readyz_reports_db_failure(self):
        with mock.patch.object(self.app, "_connect", side_effect=RuntimeError("down")):
            resp = self.client.get("/readyz")
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.get_json()["status"], "not-ready")


if __name__ == "__main__":
    unittest.main()
