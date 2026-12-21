"""Flask app factory for the vulnerable target.

Each endpoint has a weak code path and a hardened one; which runs depends on the set of active
defenses. The /admin control plane toggles that set at runtime. Changing the set also clears the
per-run login counters, so each attack is measured from a clean state.
"""

import sqlite3
import tempfile
import time
import uuid
from pathlib import Path

from flask import Flask, current_app, jsonify, request

from . import db
from .defenses import (
    ALL_DEFENSES,
    LOCKOUT_THRESHOLD,
    LOGIN_DELAY_SECONDS,
    RATE_LIMIT_MAX,
    RATE_LIMIT_WINDOW,
    REPORT_WORK,
    blocking_defense,
    hardening_headers,
)

# The home page an attacker tries to frame or inject into for the phishing scenario. Whether it is
# safe depends entirely on the hardening headers, which the active defenses add (see after_request).
HOME_PAGE = (
    "<!doctype html><html><head><title>Cyberloop Shop</title></head>"
    "<body><h1>Welcome to the shop</h1>"
    "<form action='/login' method='post'>"
    "<input name='username'><input name='password' type='password'>"
    "<button type='submit'>Sign in</button></form></body></html>"
)


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    if db_path is None:
        db_path = str(Path(tempfile.gettempdir()) / f"target-{uuid.uuid4().hex}.db")
    db.seed(db_path)
    app.config["DB_PATH"] = db_path
    app.config["ACTIVE_DEFENSES"] = frozenset()
    app.config["LOGIN_FAILURES"] = {}
    app.config["LOGIN_REQUESTS"] = {}
    app.config["REPORT_REQUESTS"] = {}
    app.config["REPORT_CACHE"] = {}

    def active() -> frozenset[str]:
        return app.config["ACTIVE_DEFENSES"]

    def clear_counters() -> None:
        app.config["LOGIN_FAILURES"] = {}
        app.config["LOGIN_REQUESTS"] = {}
        app.config["REPORT_REQUESTS"] = {}
        app.config["REPORT_CACHE"] = {}

    @app.get("/")
    def home():
        return HOME_PAGE

    @app.after_request
    def add_hardening_headers(response):
        for name, value in hardening_headers(active()).items():
            response.headers[name] = value
        return response

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.get("/admin/defenses")
    def get_defenses():
        return jsonify(active=sorted(active()))

    @app.post("/admin/defenses")
    def set_defenses():
        requested = set((request.get_json(silent=True) or {}).get("active", []))
        unknown = requested - ALL_DEFENSES
        if unknown:
            return jsonify(error="unknown defenses", unknown=sorted(unknown)), 400
        app.config["ACTIVE_DEFENSES"] = frozenset(requested)
        clear_counters()
        return jsonify(active=sorted(requested))

    @app.post("/admin/reset")
    def reset():
        app.config["ACTIVE_DEFENSES"] = frozenset()
        clear_counters()
        return jsonify(status="reset")

    @app.post("/login")
    def login():
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        for field in (username, password):
            blocked_by = blocking_defense(active(), field)
            if blocked_by:
                return jsonify(authenticated=False, blocked=blocked_by), 403

        if "rate_limiting" in active() and _rate_limited(
            app.config["LOGIN_REQUESTS"], request.remote_addr or "client"
        ):
            return jsonify(authenticated=False, blocked="rate_limiting"), 429

        if "account_lockout" in active() and _failures().get(username, 0) >= LOCKOUT_THRESHOLD:
            return jsonify(authenticated=False, blocked="account_lockout"), 423

        row = _lookup_user(username, password, "parameterized_queries" in active())
        if row is None:
            _failures()[username] = _failures().get(username, 0) + 1
            if "login_delay" in active():
                time.sleep(LOGIN_DELAY_SECONDS)
            return jsonify(authenticated=False)
        return jsonify(authenticated=True, user=row["username"])

    @app.get("/products")
    def products():
        query = request.args.get("q", "")
        blocked_by = blocking_defense(active(), query)
        if blocked_by:
            return jsonify(products=[], blocked=blocked_by), 403

        with db.connect(current_app.config["DB_PATH"]) as conn:
            try:
                if "parameterized_queries" in active():
                    rows = conn.execute(
                        "SELECT name FROM products WHERE name LIKE ? AND is_secret = 0",
                        (f"%{query}%",),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT name FROM products "
                        f"WHERE name LIKE '%{query}%' AND is_secret = 0"
                    ).fetchall()
            except sqlite3.Error as exc:
                return jsonify(products=[], error=str(exc))

        return jsonify(products=[row["name"] for row in rows])

    @app.get("/report")
    def report():
        """Expensive per-request report: the weak path for the DDoS scenario.

        rate_limiting caps requests per client; response_caching serves identical queries from a
        cache. A cache-busting flood (a different query each time) slips past the cache and still
        forces the expensive work, which is what makes the two defenses unequal.
        """
        query = request.args.get("q", "")
        client = request.remote_addr or "client"
        if "rate_limiting" in active() and _rate_limited(app.config["REPORT_REQUESTS"], client):
            return jsonify(status="throttled", computed=False, cached=False, blocked="rate_limiting"), 429
        if "response_caching" in active():
            cache = app.config["REPORT_CACHE"]
            if query in cache:
                return jsonify(status="ok", computed=False, cached=True)
            cache[query] = _expensive(query)
            return jsonify(status="ok", computed=True, cached=False)
        _expensive(query)
        return jsonify(status="ok", computed=True, cached=False)

    def _failures() -> dict:
        return app.config["LOGIN_FAILURES"]

    def _expensive(query: str) -> int:
        # Stand-in for generating a report: a small bounded computation per request. The flood's
        # cost is that the server runs this for every request it neither throttles nor caches.
        total = 0
        for i in range(REPORT_WORK):
            total = (total + i * (len(query) + 1)) % 1_000_003
        return total

    def _rate_limited(store: dict, client_key: str) -> bool:
        now = time.monotonic()
        recent = [t for t in store.get(client_key, []) if now - t < RATE_LIMIT_WINDOW]
        recent.append(now)
        store[client_key] = recent
        return len(recent) > RATE_LIMIT_MAX

    def _lookup_user(username: str, password: str, parameterized: bool):
        with db.connect(app.config["DB_PATH"]) as conn:
            try:
                if parameterized:
                    return conn.execute(
                        "SELECT username FROM users WHERE username = ? AND password = ?",
                        (username, password),
                    ).fetchone()
                return conn.execute(
                    "SELECT username FROM users "
                    f"WHERE username = '{username}' AND password = '{password}'"
                ).fetchone()
            except sqlite3.Error:
                return None

    return app
