#!/usr/bin/env python3
"""Loopback-only DSA Atlas backend (Python standard library + SQLite)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from http import HTTPStatus
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DSA_DB_PATH", ROOT / "data" / "dsa_atlas.sqlite3"))
HOST = "127.0.0.1"
PORT = int(os.environ.get("DSA_PORT", "8766"))
ADMIN_EMAIL = "nkowshikvarma@gmail.com"
PBKDF2_ROUNDS = 600_000
SESSION_SECONDS = 8 * 60 * 60
MAX_BODY = 1_000_000
RATE_LIMIT = 8
RATE_WINDOW = 300
attempts: dict[str, list[float]] = {}
attempts_lock = threading.Lock()


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    password_salt BLOB NOT NULL,
    password_hash BLOB NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS lesson_progress (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lesson_id TEXT NOT NULL,
    completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, lesson_id)
);
CREATE TABLE IF NOT EXISTS bookmarks (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    problem_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, problem_id)
);
CREATE TABLE IF NOT EXISTS custom_problems (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    topic TEXT NOT NULL,
    difficulty TEXT NOT NULL CHECK (difficulty IN ('Easy','Medium','Hard')),
    tags_json TEXT NOT NULL,
    description TEXT NOT NULL,
    starter TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def db_session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_session() as conn:
        conn.executescript(SCHEMA)
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))


def normalize_email(value: object) -> str:
    return str(value or "").strip().lower()[:254]


def safe_user(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return {"id": row["id"], "email": row["email"], "displayName": row["display_name"], "role": row["role"], "createdAt": row["created_at"]}


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return salt, digest


def check_password(password: str, salt: bytes, expected: bytes) -> bool:
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return hmac.compare_digest(actual, expected)


def rate_limited(key: str) -> bool:
    now = time.time()
    with attempts_lock:
        values = [v for v in attempts.get(key, []) if now - v < RATE_WINDOW]
        if len(values) >= RATE_LIMIT:
            attempts[key] = values
            return True
        values.append(now)
        attempts[key] = values
        return False


def problem_dict(row: sqlite3.Row) -> dict:
    try:
        tags = json.loads(row["tags_json"])
    except (ValueError, TypeError):
        tags = []
    return {"id": row["id"], "title": row["title"], "topic": row["topic"], "difficulty": row["difficulty"], "tags": tags, "description": row["description"], "starter": row["starter"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "DSAAtlas/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        # Do not log request bodies, emails, or passwords.
        print(f"{self.log_date_time_string()} {self.command} {self.path.split('?')[0]} {args[1] if len(args)>1 else ''}")

    def _headers(self, content_type: str = "application/json; charset=utf-8", extra: dict | None = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)

    def _json(self, status: int, data: dict, extra: dict | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._headers(extra=extra)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, path: str) -> None:
        file = (ROOT / path).resolve()
        if ROOT not in file.parents or not file.is_file():
            self._json(404, {"error": "not_found"})
            return
        data = file.read_bytes()
        self.send_response(200)
        self._headers("text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Invalid request size.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object.")
        return data

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlparse(origin)
        host = self.headers.get("Host", "")
        return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host.lower()

    def _session(self) -> tuple[sqlite3.Row | None, str | None]:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie.get("dsa_session").value if cookie.get("dsa_session") else ""
        except Exception:
            token = ""
        if not token:
            return None, None
        token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
        with db_session() as conn:
            row = conn.execute("SELECT users.*, sessions.token_hash FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?", (token_hash, int(time.time()))).fetchone()
        return row, token_hash

    def _require_user(self, admin: bool = False) -> sqlite3.Row | None:
        user, _ = self._session()
        if user is None:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "sign_in_required"})
            return None
        if admin and user["role"] != "admin":
            self._json(HTTPStatus.FORBIDDEN, {"error": "admin_required"})
            return None
        return user

    def _new_session(self, user_id: str) -> dict:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires = int(time.time()) + SESSION_SECONDS
        with db_session() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
            conn.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)", (digest, user_id, expires))
            user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        cookie = f"dsa_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"
        return {"user": safe_user(user), "cookie": cookie}

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/" or path == "/index.html":
            self._html("index.html")
        elif path == "/account":
            self._html("account.html")
        elif path == "/backend":
            self._html("backend.html")
        elif path == "/database":
            self._html("database.html")
        elif path in ("/styles.css", "/app.js", "/portal.css", "/auth.js", "/backend.js", "/database.js"):
            name = path.lstrip("/")
            file = ROOT / name
            if not file.is_file():
                self._json(404, {"error": "not_found"})
                return
            data = file.read_bytes()
            ctype = "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8"
            self.send_response(200)
            self._headers(ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path == "/api/health":
            with db_session() as conn:
                configured = conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone() is not None
            self._json(200, {"ok": True, "service": "DSA Atlas backend", "database": "SQLite", "adminConfigured": configured, "bind": "127.0.0.1"})
        elif path == "/api/auth/status":
            user, _ = self._session()
            with db_session() as conn:
                configured = conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone() is not None
            self._json(200, {"configured": configured, "adminEmail": ADMIN_EMAIL, "user": safe_user(user)})
        elif path == "/api/me/data":
            user = self._require_user()
            if user is None:
                return
            with db_session() as conn:
                completed = [r[0] for r in conn.execute("SELECT lesson_id FROM lesson_progress WHERE user_id=?", (user["id"],))]
                bookmarks = [r[0] for r in conn.execute("SELECT problem_id FROM bookmarks WHERE user_id=?", (user["id"],))]
            self._json(200, {"completed": completed, "bookmarks": bookmarks})
        elif path == "/api/problems":
            with db_session() as conn:
                rows = conn.execute("SELECT * FROM custom_problems ORDER BY created_at DESC").fetchall()
            self._json(200, {"problems": [problem_dict(row) for row in rows]})
        elif path == "/api/admin/overview":
            user = self._require_user(admin=True)
            if user is None:
                return
            with db_session() as conn:
                counts = {table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in ("users", "sessions", "lesson_progress", "bookmarks", "custom_problems")}
                users = [safe_user(r) for r in conn.execute("SELECT * FROM users ORDER BY created_at DESC")]
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            self._json(200, {"counts": counts, "users": users, "tables": tables, "databaseFile": DB_PATH.name})
        else:
            self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._origin_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "origin_rejected"})
            return
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "json_required"})
            return
        try:
            data = self._body()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return
        path = urlparse(self.path).path
        if path in ("/api/auth/setup", "/api/auth/register", "/api/auth/login"):
            email = normalize_email(data.get("email"))
            rate_key = f"{self.client_address[0]}:{email}"
            if rate_limited(rate_key):
                self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "too_many_attempts"})
                return
            if path == "/api/auth/setup":
                self._setup(data, email)
            elif path == "/api/auth/register":
                self._register(data, email)
            else:
                self._login(data, email)
        elif path == "/api/auth/logout":
            user, token_hash = self._session()
            if token_hash:
                with db_session() as conn:
                    conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            self._json(200, {"ok": True}, {"Set-Cookie": "dsa_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
        elif path == "/api/me/data":
            user = self._require_user()
            if user is None:
                return
            self._save_user_data(user, data)
        elif path == "/api/me/profile":
            user = self._require_user()
            if user is None:
                return
            self._update_profile(user, data)
        elif path == "/api/admin/questions":
            user = self._require_user(admin=True)
            if user is None:
                return
            self._add_question(user, data)
        else:
            self._json(404, {"error": "not_found"})

    def do_PUT(self) -> None:
        if not self._origin_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "origin_rejected"})
            return
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "json_required"})
            return
        try:
            data = self._body()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return
        if urlparse(self.path).path != "/api/me/data":
            self._json(404, {"error": "not_found"})
            return
        user = self._require_user()
        if user is not None:
            self._save_user_data(user, data)

    def _setup(self, data: dict, email: str) -> None:
        display = str(data.get("displayName", "")).strip()[:60]
        password = data.get("password")
        if email != ADMIN_EMAIL:
            self._json(403, {"error": "admin_email_fixed"})
            return
        if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
            self._json(400, {"error": "password_length", "message": "Use a password with at least 12 characters."})
            return
        salt, digest = hash_password(password)
        try:
            with db_session() as conn:
                exists = conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone()
                if exists:
                    self._json(409, {"error": "admin_already_configured"})
                    return
                conn.execute("INSERT INTO users(id,email,display_name,password_salt,password_hash,role) VALUES (?,?,?,?,?,'admin')", (str(uuid.uuid4()), email, display or "DSA Atlas Admin", salt, digest))
                user_id = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()[0]
        except sqlite3.IntegrityError:
            self._json(409, {"error": "email_already_registered"})
            return
        session = self._new_session(user_id)
        self._json(201, {"ok": True, "user": session["user"]}, {"Set-Cookie": session["cookie"]})

    def _register(self, data: dict, email: str) -> None:
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            self._json(400, {"error": "invalid_email"})
            return
        if email == ADMIN_EMAIL:
            self._json(403, {"error": "admin_email_reserved", "message": "This address is reserved for first-run administrator setup."})
            return
        password = data.get("password")
        display = str(data.get("displayName", "")).strip()[:60]
        if not display:
            self._json(400, {"error": "display_name_required"})
            return
        if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
            self._json(400, {"error": "password_length", "message": "Use a password with at least 12 characters."})
            return
        salt, digest = hash_password(password)
        user_id = str(uuid.uuid4())
        try:
            with db_session() as conn:
                conn.execute("INSERT INTO users(id,email,display_name,password_salt,password_hash,role) VALUES (?,?,?,?,?,'user')", (user_id, email, display, salt, digest))
        except sqlite3.IntegrityError:
            self._json(409, {"error": "email_already_registered"})
            return
        session = self._new_session(user_id)
        self._json(201, {"ok": True, "user": session["user"]}, {"Set-Cookie": session["cookie"]})

    def _login(self, data: dict, email: str) -> None:
        password = data.get("password")
        with db_session() as conn:
            user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user is None or not isinstance(password, str) or not check_password(password, user["password_salt"], user["password_hash"]):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_credentials", "message": "Email or password was not accepted."})
            return
        session = self._new_session(user["id"])
        self._json(200, {"ok": True, "user": session["user"]}, {"Set-Cookie": session["cookie"]})

    def _save_user_data(self, user: sqlite3.Row, data: dict) -> None:
        completed = data.get("completed", [])
        bookmarks = data.get("bookmarks", [])
        if not isinstance(completed, list) or not isinstance(bookmarks, list) or len(completed) > 5000 or len(bookmarks) > 5000:
            self._json(400, {"error": "invalid_learning_data"})
            return
        completed = list(dict.fromkeys(str(x)[:100] for x in completed if isinstance(x, (str, int))))
        bookmarks = list(dict.fromkeys(str(x)[:100] for x in bookmarks if isinstance(x, (str, int))))
        with db_session() as conn:
            conn.execute("DELETE FROM lesson_progress WHERE user_id=?", (user["id"],))
            conn.executemany("INSERT INTO lesson_progress(user_id,lesson_id) VALUES (?,?)", [(user["id"], x) for x in completed])
            conn.execute("DELETE FROM bookmarks WHERE user_id=?", (user["id"],))
            conn.executemany("INSERT INTO bookmarks(user_id,problem_id) VALUES (?,?)", [(user["id"], x) for x in bookmarks])
        self._json(200, {"ok": True})

    def _update_profile(self, user: sqlite3.Row, data: dict) -> None:
        display = str(data.get("displayName", "")).strip()[:60]
        if not display:
            self._json(400, {"error": "display_name_required"})
            return
        with db_session() as conn:
            conn.execute("UPDATE users SET display_name=? WHERE id=?", (display, user["id"]))
            updated = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        self._json(200, {"ok": True, "user": safe_user(updated)})

    def _add_question(self, user: sqlite3.Row, data: dict) -> None:
        title = str(data.get("title", "")).strip()[:100]
        topic = str(data.get("topic", "")).strip()[:80]
        difficulty = str(data.get("difficulty", ""))
        description = str(data.get("description", "")).strip()[:1200]
        starter = str(data.get("starter", ""))[:10000]
        raw_tags = data.get("tags", [])
        if not isinstance(raw_tags, list):
            raw_tags = []
        tags = [str(t).strip()[:40] for t in raw_tags[:8] if str(t).strip()]
        if not title or not topic or not description or difficulty not in ("Easy", "Medium", "Hard"):
            self._json(400, {"error": "invalid_question"})
            return
        problem_id = "custom-" + uuid.uuid4().hex
        with db_session() as conn:
            conn.execute("INSERT INTO custom_problems(id,title,topic,difficulty,tags_json,description,starter,created_by) VALUES (?,?,?,?,?,?,?,?)", (problem_id, title, topic, difficulty, json.dumps(tags), description, starter, user["id"]))
            row = conn.execute("SELECT * FROM custom_problems WHERE id=?", (problem_id,)).fetchone()
        self._json(201, {"ok": True, "problem": problem_dict(row)})

    def do_HEAD(self) -> None:
        self._json(200, {"ok": True})


def main() -> None:
    init_db()
    print(f"DSA Atlas frontend/backend: http://{HOST}:{PORT}/")
    print(f"Backend details: http://{HOST}:{PORT}/backend")
    print(f"SQLite database view: http://{HOST}:{PORT}/database")
    print("Bound to loopback only; do not expose this development server to the internet.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
