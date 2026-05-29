"""
سنڌو — Sindhu Cultural Hub · Flask Backend  v4.0
=================================================
v4 adds:
  - Full user accounts: username/password + Google OAuth
  - JWT session tokens (stored client-side)
  - recordings linked to user_id
  - Full profile endpoint: stats, badges, recordings, activity feed
  - /api/users/<id>/profile   — rich profile
  - /api/auth/register        — username + password
  - /api/auth/login           — returns JWT
  - /api/auth/google          — exchange Google id_token → JWT
  - /api/auth/me              — validate token, return current user
"""

import os, uuid, sqlite3, hashlib, hmac, time, base64, json
from pathlib import Path
from datetime import datetime, date, timedelta
from contextlib import contextmanager
from functools import wraps

import cloudinary, cloudinary.uploader
import jwt                          # PyJWT
import bcrypt
from flask import Flask, request, jsonify, redirect, Response
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ──────────────────────────────────────────────────
# App & config
# ──────────────────────────────────────────────────
app = Flask(__name__)

ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "*").split(",")
CORS(app, origins=ALLOWED_ORIGINS, supports_credentials=True)

limiter = Limiter(
    get_remote_address, app=app,
    default_limits=["300 per day", "60 per hour"],
    storage_uri="memory://",
)

BASE_DIR    = Path(__file__).parent
DB_PATH     = os.environ.get("DB_PATH", str(BASE_DIR / "sindhu.db"))
MAX_FILE_MB = int(os.environ.get("MAX_FILE_MB", 20))
JWT_SECRET  = os.environ.get("JWT_SECRET", "change-me-in-production-please")
JWT_EXPIRY  = int(os.environ.get("JWT_EXPIRY_DAYS", 30))
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")

ALLOWED_MIME = {
    "audio/webm","audio/ogg","audio/wav",
    "audio/mpeg","audio/mp4","audio/x-m4a",
}

cloudinary.config(
    cloud_name = os.environ.get("CLOUDINARY_CLOUD_NAME"),
    api_key    = os.environ.get("CLOUDINARY_API_KEY"),
    api_secret = os.environ.get("CLOUDINARY_API_SECRET"),
    secure     = True,
)

# ──────────────────────────────────────────────────
# Database
# ──────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

@contextmanager
def db_conn():
    conn = get_db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def _existing_columns(conn, table: str) -> set:
    """Return the set of column names for an existing table (empty set if table doesn't exist)."""
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {r[1] for r in rows}
    except Exception:
        return set()

def init_db():
    """Create schema and run migrations. Uses raw sqlite3 to avoid db_conn's FK/rollback behaviour."""
    import sqlite3 as _sq3
    conn = _sq3.connect(DB_PATH)
    conn.row_factory = _sq3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        # Step 1: create all tables (executescript auto-commits each statement)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            TEXT PRIMARY KEY,
                username      TEXT UNIQUE NOT NULL,
                display_name  TEXT,
                email         TEXT UNIQUE,
                password_hash TEXT,
                google_id     TEXT UNIQUE,
                avatar_url    TEXT,
                city          TEXT,
                bio           TEXT,
                created_at    TEXT NOT NULL,
                last_seen     TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
            CREATE INDEX IF NOT EXISTS idx_users_email    ON users(email);
            CREATE INDEX IF NOT EXISTS idx_users_google   ON users(google_id);

            CREATE TABLE IF NOT EXISTS recordings (
                id          TEXT PRIMARY KEY,
                word_sd     TEXT NOT NULL,
                word_en     TEXT,
                elder_name  TEXT DEFAULT 'anonymous',
                elder_city  TEXT,
                filename    TEXT,
                mime_type   TEXT,
                file_size   INTEGER,
                audio_url   TEXT,
                created_at  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_rec_word_sd    ON recordings(word_sd);
            CREATE INDEX IF NOT EXISTS idx_rec_elder_name ON recordings(elder_name);
            CREATE INDEX IF NOT EXISTS idx_rec_created_at ON recordings(created_at);

            CREATE TABLE IF NOT EXISTS shares (
                user_id     TEXT PRIMARY KEY,
                share_count INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS shares_legacy (
                elder_name_lower TEXT PRIMARY KEY,
                share_count      INTEGER DEFAULT 0
            );
        """)

        # Step 2: migrations — add columns that older DBs may be missing
        existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(recordings)").fetchall()}
        if "user_id" not in existing_cols:
            conn.execute("ALTER TABLE recordings ADD COLUMN user_id TEXT")
            conn.commit()

        conn.execute("CREATE INDEX IF NOT EXISTS idx_rec_user_id ON recordings(user_id)")
        conn.commit()
    finally:
        conn.close()

init_db()


# ──────────────────────────────────────────────────
def make_token(user_id: str) -> str:
    payload = {
        "sub": user_id,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY * 86400,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        return None

def get_bearer() -> str | None:
    h = request.headers.get("Authorization", "")
    if h.startswith("Bearer "):
        return h[7:]
    return request.args.get("token") or None

def require_auth(f):
    """Decorator: injects current_user into kwargs, returns 401 if missing."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = get_bearer()
        if not token:
            return jsonify({"error": "Authentication required."}), 401
        payload = decode_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token."}), 401
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE id=?", (payload["sub"],)).fetchone()
        if not user:
            return jsonify({"error": "User not found."}), 401
        kwargs["current_user"] = dict(user)
        return f(*args, **kwargs)
    return wrapper

def optional_auth(f):
    """Decorator: injects current_user=None if no token."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = get_bearer()
        kwargs["current_user"] = None
        if token:
            payload = decode_token(token)
            if payload:
                with db_conn() as conn:
                    user = conn.execute("SELECT * FROM users WHERE id=?", (payload["sub"],)).fetchone()
                if user:
                    kwargs["current_user"] = dict(user)
        return f(*args, **kwargs)
    return wrapper

def user_public(u: dict) -> dict:
    """Strip sensitive fields for API responses."""
    return {k: u[k] for k in ("id","username","display_name","email","avatar_url","city","bio","created_at","last_seen") if k in u}

# ──────────────────────────────────────────────────
# Badge definitions
# ──────────────────────────────────────────────────
BADGES = [
    {"id":"first_voice",    "icon":"🎙","nameEn":"First Voice",    "tier":"bronze",   "req":"Record 1 word",              "check": lambda s: s["recordings"] >= 1},
    {"id":"five_words",     "icon":"🖐", "nameEn":"Five Words",     "tier":"bronze",   "req":"Record 5 words",             "check": lambda s: s["recordings"] >= 5},
    {"id":"ten_words",      "icon":"🔟","nameEn":"Ten Words",      "tier":"bronze",   "req":"Record 10 words",            "check": lambda s: s["recordings"] >= 10},
    {"id":"elder_voice",    "icon":"👴","nameEn":"Elder Voice",    "tier":"bronze",   "req":"Include elder name",         "check": lambda s: s["hasElderName"]},
    {"id":"sharer",         "icon":"📤","nameEn":"Sharer",         "tier":"bronze",   "req":"Share 1 card",               "check": lambda s: s["shares"] >= 1},
    {"id":"keeper",         "icon":"📦","nameEn":"Keeper",         "tier":"silver",   "req":"Record 25 words",            "check": lambda s: s["recordings"] >= 25},
    {"id":"polyglot",       "icon":"🌐","nameEn":"Word Master",    "tier":"silver",   "req":"10 unique words",            "check": lambda s: s["uniqueWords"] >= 10},
    {"id":"archivist",      "icon":"📜","nameEn":"Archivist",      "tier":"silver",   "req":"Record 50 words",            "check": lambda s: s["recordings"] >= 50},
    {"id":"family_archive", "icon":"👨‍👩‍👧‍👦","nameEn":"Family Archive","tier":"silver",  "req":"3 different elders",         "check": lambda s: s["uniqueElders"] >= 3},
    {"id":"week_streak",    "icon":"🔥","nameEn":"Week Streak",    "tier":"silver",   "req":"7-day recording streak",     "check": lambda s: s["streak"] >= 7},
    {"id":"ambassador",     "icon":"🌟","nameEn":"Ambassador",     "tier":"silver",   "req":"Share 10 cards",             "check": lambda s: s["shares"] >= 10},
    {"id":"century",        "icon":"💯","nameEn":"Century",        "tier":"gold",     "req":"Record 100 words",           "check": lambda s: s["recordings"] >= 100},
    {"id":"full_set",       "icon":"🗝","nameEn":"Complete Set",   "tier":"gold",     "req":"All 20 core words",          "check": lambda s: s["uniqueWords"] >= 20},
    {"id":"village_memory", "icon":"🏡","nameEn":"Village Memory", "tier":"gold",     "req":"5 different elders",         "check": lambda s: s["uniqueElders"] >= 5},
    {"id":"month_streak",   "icon":"📅","nameEn":"Month Streak",   "tier":"gold",     "req":"30-day recording streak",    "check": lambda s: s["streak"] >= 30},
    {"id":"legend",         "icon":"👑","nameEn":"Legend",         "tier":"platinum", "req":"200 words + 10 elders + 30d","check": lambda s: s["recordings"] >= 200 and s["uniqueElders"] >= 10 and s["streak"] >= 30},
    {"id":"sindhi_heart",   "icon":"❤️","nameEn":"Sindhi Heart",  "tier":"diamond",  "req":"Community nomination only",  "check": lambda s: s.get("communityNominated", False)},
]

def compute_badges(stats: dict) -> list:
    earned = []
    for b in BADGES:
        try:
            if b["check"](stats):
                earned.append({k: v for k, v in b.items() if k != "check"})
        except Exception:
            pass
    return earned

# ──────────────────────────────────────────────────
# Stats helpers
# ──────────────────────────────────────────────────
def compute_streak(date_strs: set) -> int:
    if not date_strs:
        return 0
    dates = sorted({date.fromisoformat(d) for d in date_strs}, reverse=True)
    today = date.today()
    streak = 0
    current = today
    for d in dates:
        if d == current or d == current - timedelta(days=1):
            streak += 1
            current = d
        elif d < current - timedelta(days=1):
            break
    return streak

def build_user_stats(conn, user_id: str) -> dict:
    """Compute full stats for a single user."""
    rows = conn.execute(
        "SELECT word_sd, elder_name, created_at FROM recordings WHERE user_id=?", (user_id,)
    ).fetchall()
    share_row = conn.execute("SELECT share_count FROM shares WHERE user_id=?", (user_id,)).fetchone()
    shares = share_row["share_count"] if share_row else 0

    unique_words   = set()
    unique_elders  = set()
    dates          = set()
    has_elder_name = False

    for r in rows:
        unique_words.add((r["word_sd"] or "").strip())
        en = (r["elder_name"] or "").strip()
        if en and en != "anonymous":
            unique_elders.add(en.lower())
            has_elder_name = True
        if r["created_at"]:
            dates.add(r["created_at"][:10])

    return {
        "recordings":        len(rows),
        "uniqueWords":       len(unique_words),
        "uniqueElders":      len(unique_elders),
        "hasElderName":      has_elder_name,
        "streak":            compute_streak(dates),
        "shares":            shares,
        "communityNominated": False,
    }

def build_activity_feed(conn, user_id: str, limit: int = 20) -> list:
    rows = conn.execute("""
        SELECT id, word_sd, word_en, elder_name, elder_city, audio_url, created_at
        FROM recordings WHERE user_id=?
        ORDER BY created_at DESC LIMIT ?
    """, (user_id, limit)).fetchall()
    return [dict(r) for r in rows]

def build_contributor_stats(conn) -> list:
    """Build stats for all users (for leaderboard)."""
    users = conn.execute("SELECT id, username, display_name, city FROM users").fetchall()
    result = []
    for u in users:
        stats = build_user_stats(conn, u["id"])
        stats["user_id"]  = u["id"]
        stats["name"]     = u["display_name"] or u["username"]
        stats["city"]     = u["city"] or ""
        result.append(stats)
    return [r for r in result if r["recordings"] > 0]

# ──────────────────────────────────────────────────
# Audio validation
# ──────────────────────────────────────────────────
def validate_audio(file) -> tuple:
    file.seek(0, 2); size = file.tell(); file.seek(0)
    if size == 0:
        return False, "Empty audio file."
    if size > MAX_FILE_MB * 1024 * 1024:
        return False, f"File too large. Maximum is {MAX_FILE_MB} MB."
    mime = (file.mimetype or "").split(";")[0].strip()
    if mime and mime not in ALLOWED_MIME:
        return False, f"Unsupported audio type: {mime}."
    return True, ""

# ══════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════

@app.route("/")
def index():
    html_path = BASE_DIR / "sindhu.html"
    if html_path.exists():
        html = html_path.read_text(encoding="utf-8")
        api_base    = os.environ.get("API_BASE", "")
        google_cid  = GOOGLE_CLIENT_ID
        api_base_js = f'"{api_base}"' if api_base else "null"
        injection   = (
            f'<script>window.__SINDHU_API_BASE__ = {api_base_js}; '
            f'window.__GOOGLE_CLIENT_ID__ = "{google_cid}";</script>'
        )
        html = html.replace("<script>", injection + "\n<script>", 1)
        return Response(html, mimetype="text/html")
    return jsonify({"service": "Sindhu Heritage API", "version": "4.0.0"})


@app.route("/health")
def health():
    try:
        with db_conn() as conn:
            conn.execute("SELECT 1")
        db_status = "connected"
    except Exception as e:
        db_status = f"error: {e}"
    return jsonify({"status": "ok" if db_status == "connected" else "degraded", "version": "4.0.0", "db": db_status})


# ══════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════

@app.route("/api/auth/register", methods=["POST"])
@limiter.limit("10 per hour")
def auth_register():
    body     = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip().lower()
    password = (body.get("password") or "").strip()
    display  = (body.get("display_name") or username).strip()
    city     = (body.get("city") or "").strip()

    if not username or len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if not username.replace("_","").replace(".","").replace("-","").isalnum():
        return jsonify({"error": "Username: letters, numbers, _ . - only."}), 400
    if not password or len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    uid     = str(uuid.uuid4())
    now     = datetime.utcnow().isoformat() + "Z"

    try:
        with db_conn() as conn:
            conn.execute("""
                INSERT INTO users (id, username, display_name, password_hash, city, created_at, last_seen)
                VALUES (?,?,?,?,?,?,?)
            """, (uid, username, display, pw_hash, city, now, now))
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already taken."}), 409

    token = make_token(uid)
    with db_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return jsonify({"token": token, "user": user_public(dict(user))}), 201


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("20 per hour")
def auth_login():
    body     = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip().lower()
    password = (body.get("password") or "").strip()

    if not username or not password:
        return jsonify({"error": "Username and password required."}), 400

    with db_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if not user or not user["password_hash"]:
        return jsonify({"error": "Invalid username or password."}), 401
    if not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        return jsonify({"error": "Invalid username or password."}), 401

    # Update last_seen
    with db_conn() as conn:
        conn.execute("UPDATE users SET last_seen=? WHERE id=?",
                     (datetime.utcnow().isoformat()+"Z", user["id"]))

    token = make_token(user["id"])
    return jsonify({"token": token, "user": user_public(dict(user))})


@app.route("/api/auth/google", methods=["POST"])
@limiter.limit("20 per hour")
def auth_google():
    """Exchange a Google id_token for a Sindhu JWT."""
    body     = request.get_json(silent=True) or {}
    id_token = (body.get("id_token") or "").strip()
    if not id_token:
        return jsonify({"error": "id_token required."}), 400

    # Verify with Google's tokeninfo endpoint
    import urllib.request, urllib.error
    try:
        url = f"https://oauth2.googleapis.com/tokeninfo?id_token={id_token}"
        with urllib.request.urlopen(url, timeout=5) as resp:
            info = json.loads(resp.read())
    except Exception as e:
        return jsonify({"error": f"Google token verification failed: {e}"}), 401

    if GOOGLE_CLIENT_ID and info.get("aud") != GOOGLE_CLIENT_ID:
        return jsonify({"error": "Token audience mismatch."}), 401
    if info.get("email_verified") != "true":
        return jsonify({"error": "Google email not verified."}), 401

    google_id = info["sub"]
    email     = info.get("email", "")
    name      = info.get("name", email.split("@")[0])
    avatar    = info.get("picture", "")
    now       = datetime.utcnow().isoformat() + "Z"

    with db_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE google_id=?", (google_id,)).fetchone()
        if not user:
            # Try linking by email
            user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user:
            # Update Google info
            conn.execute("""
                UPDATE users SET google_id=?, avatar_url=?, last_seen=?, email=COALESCE(email,?)
                WHERE id=?
            """, (google_id, avatar, now, email, user["id"]))
            uid = user["id"]
        else:
            # New account via Google
            uid      = str(uuid.uuid4())
            username = email.split("@")[0].lower().replace(".","_")[:30]
            # Ensure unique username
            base = username
            suffix = 1
            while True:
                exists = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
                if not exists:
                    break
                username = f"{base}{suffix}"; suffix += 1
            conn.execute("""
                INSERT INTO users (id, username, display_name, email, google_id, avatar_url, created_at, last_seen)
                VALUES (?,?,?,?,?,?,?,?)
            """, (uid, username, name, email, google_id, avatar, now, now))

        user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

    token = make_token(uid)
    return jsonify({"token": token, "user": user_public(dict(user))})


@app.route("/api/auth/me", methods=["GET"])
@require_auth
def auth_me(current_user):
    with db_conn() as conn:
        conn.execute("UPDATE users SET last_seen=? WHERE id=?",
                     (datetime.utcnow().isoformat()+"Z", current_user["id"]))
    return jsonify({"user": user_public(current_user)})


@app.route("/api/auth/update", methods=["PATCH"])
@require_auth
def auth_update(current_user):
    body = request.get_json(silent=True) or {}
    fields, params = [], []
    for col in ("display_name", "city", "bio", "avatar_url"):
        if col in body:
            fields.append(f"{col}=?")
            params.append((body[col] or "").strip())
    if not fields:
        return jsonify({"error": "Nothing to update."}), 400
    params.append(current_user["id"])
    with db_conn() as conn:
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id=?", params)
        user = conn.execute("SELECT * FROM users WHERE id=?", (current_user["id"],)).fetchone()
    return jsonify({"user": user_public(dict(user))})


# ══════════════════════════════════════════════════
# RECORDINGS
# ══════════════════════════════════════════════════

@app.route("/api/recordings", methods=["POST"])
@limiter.limit("30 per hour")
@optional_auth
def upload_recording(current_user):
    if "audio" not in request.files:
        return jsonify({"error": "No audio file. Send multipart field 'audio'."}), 400

    audio_file = request.files["audio"]
    word_sd    = request.form.get("word_sd", "").strip()
    word_en    = request.form.get("word_en", "").strip()
    # Prefer user's display name if logged in
    if current_user:
        elder_name = current_user.get("display_name") or current_user.get("username") or "anonymous"
        elder_city = current_user.get("city") or request.form.get("elder_city", "").strip()
    else:
        elder_name = request.form.get("elder_name", "anonymous").strip()
        elder_city = request.form.get("elder_city", "").strip()

    if not word_sd:
        return jsonify({"error": "word_sd is required."}), 400

    ok, err = validate_audio(audio_file)
    if not ok:
        return jsonify({"error": err}), 400

    mime = (audio_file.mimetype or "audio/webm").split(";")[0].strip()
    rid  = str(uuid.uuid4())

    try:
        upload_result = cloudinary.uploader.upload(
            audio_file, resource_type="video",
            public_id=f"sindhu/{rid}", folder="sindhu_audio",
        )
        audio_url = upload_result["secure_url"]
        file_size = upload_result.get("bytes", 0)
        filename  = upload_result["public_id"]
    except Exception as e:
        return jsonify({"error": f"Audio upload failed: {str(e)}"}), 500

    record = {
        "id":         rid,
        "user_id":    current_user["id"] if current_user else None,
        "word_sd":    word_sd,
        "word_en":    word_en,
        "elder_name": elder_name,
        "elder_city": elder_city,
        "filename":   filename,
        "mime_type":  mime,
        "file_size":  file_size,
        "audio_url":  audio_url,
        "created_at": datetime.utcnow().isoformat() + "Z",
    }

    with db_conn() as conn:
        conn.execute("""
            INSERT INTO recordings
              (id, user_id, word_sd, word_en, elder_name, elder_city,
               filename, mime_type, file_size, audio_url, created_at)
            VALUES
              (:id, :user_id, :word_sd, :word_en, :elder_name, :elder_city,
               :filename, :mime_type, :file_size, :audio_url, :created_at)
        """, record)

    return jsonify(record), 201


@app.route("/api/recordings", methods=["GET"])
def list_recordings():
    word_sd    = request.args.get("word_sd", "").strip()
    elder_name = request.args.get("elder_name", "").strip()
    city       = request.args.get("city", "").strip()
    user_id    = request.args.get("user_id", "").strip()
    try:
        limit  = min(int(request.args.get("limit", 50)), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        limit, offset = 50, 0

    where_clauses, params = [], []
    if word_sd:
        where_clauses.append("word_sd=?"); params.append(word_sd)
    if elder_name:
        where_clauses.append("LOWER(elder_name) LIKE ?"); params.append(f"%{elder_name.lower()}%")
    if city:
        where_clauses.append("LOWER(elder_city) LIKE ?"); params.append(f"%{city.lower()}%")
    if user_id:
        where_clauses.append("user_id=?"); params.append(user_id)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    with db_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM recordings {where_sql}", params).fetchone()[0]
        rows  = conn.execute(
            f"SELECT * FROM recordings {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            params + [limit, offset]
        ).fetchall()

    return jsonify({"total": total, "limit": limit, "offset": offset, "results": [dict(r) for r in rows]})


@app.route("/api/recordings/<rid>", methods=["GET"])
def get_recording(rid):
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM recordings WHERE id=?", (rid,)).fetchone()
    if not row: return jsonify({"error": "Not found."}), 404
    return jsonify(dict(row))


@app.route("/api/recordings/<rid>/audio", methods=["GET"])
def get_audio(rid):
    with db_conn() as conn:
        row = conn.execute("SELECT audio_url FROM recordings WHERE id=?", (rid,)).fetchone()
    if not row or not row["audio_url"]: return jsonify({"error": "Audio not found."}), 404
    return redirect(row["audio_url"], code=302)


@app.route("/api/recordings/<rid>", methods=["DELETE"])
@limiter.limit("20 per hour")
@require_auth
def delete_recording(rid, current_user):
    with db_conn() as conn:
        row = conn.execute("SELECT filename, user_id FROM recordings WHERE id=?", (rid,)).fetchone()
        if not row: return jsonify({"error": "Not found."}), 404
        if row["user_id"] != current_user["id"]:
            return jsonify({"error": "Not your recording."}), 403
        try:
            cloudinary.uploader.destroy(row["filename"], resource_type="video")
        except Exception:
            pass
        conn.execute("DELETE FROM recordings WHERE id=?", (rid,))
    return jsonify({"deleted": True, "id": rid})


# ══════════════════════════════════════════════════
# USER PROFILES
# ══════════════════════════════════════════════════

@app.route("/api/users/<uid>/profile", methods=["GET"])
def get_user_profile(uid):
    with db_conn() as conn:
        # Accept username or UUID
        user = conn.execute("SELECT * FROM users WHERE id=? OR username=?", (uid, uid)).fetchone()
        if not user:
            return jsonify({"error": "User not found."}), 404
        user = dict(user)
        stats    = build_user_stats(conn, user["id"])
        activity = build_activity_feed(conn, user["id"])

    stats["earnedBadges"] = compute_badges(stats)
    return jsonify({
        "user":     user_public(user),
        "stats":    stats,
        "activity": activity,
    })


@app.route("/api/users", methods=["GET"])
def list_users():
    """Public list of users with recording counts (for search)."""
    q = request.args.get("q", "").strip().lower()
    with db_conn() as conn:
        if q:
            rows = conn.execute("""
                SELECT id, username, display_name, avatar_url, city
                FROM users WHERE LOWER(username) LIKE ? OR LOWER(display_name) LIKE ?
                ORDER BY username LIMIT 20
            """, (f"%{q}%", f"%{q}%")).fetchall()
        else:
            rows = conn.execute("""
                SELECT id, username, display_name, avatar_url, city FROM users
                ORDER BY created_at DESC LIMIT 50
            """).fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


# ══════════════════════════════════════════════════
# LEADERBOARD & STATS
# ══════════════════════════════════════════════════

@app.route("/api/stats", methods=["GET"])
def get_stats():
    with db_conn() as conn:
        contribs = build_contributor_stats(conn)
        word_rows = conn.execute("""
            SELECT word_sd, word_en, COUNT(*) as cnt FROM recordings
            GROUP BY word_sd ORDER BY cnt DESC
        """).fetchall()
        recent_rows = conn.execute(
            "SELECT * FROM recordings ORDER BY created_at DESC LIMIT 5"
        ).fetchall()
    return jsonify({
        "total_recordings":    sum(c["recordings"] for c in contribs),
        "unique_words":        len(word_rows),
        "unique_contributors": len(contribs),
        "words":  [{"word_sd":r["word_sd"],"word_en":r["word_en"],"count":r["cnt"]} for r in word_rows],
        "recent": [dict(r) for r in recent_rows],
    })


@app.route("/api/leaderboard", methods=["GET"])
def get_leaderboard():
    sort_by = request.args.get("sort", "recordings")
    try:
        limit = min(int(request.args.get("limit", 50)), 200)
    except ValueError:
        limit = 50

    with db_conn() as conn:
        contribs = build_contributor_stats(conn)

    for c in contribs:
        c["badgeCount"] = len(compute_badges(c))

    if sort_by == "badges":
        contribs.sort(key=lambda x: -x["badgeCount"])
    elif sort_by == "words":
        contribs.sort(key=lambda x: -x["uniqueWords"])
    else:
        contribs.sort(key=lambda x: -x["recordings"])

    users = contribs[:limit]
    for u in users:
        u["earnedBadges"] = compute_badges(u)

    return jsonify({"users": users, "total": len(contribs)})


# ── Legacy name-based profile (kept for old links) ─
@app.route("/api/profile", methods=["GET"])
def get_profile_legacy():
    name = request.args.get("name", "").strip()
    if not name:
        return jsonify({"error": "name query param required."}), 400
    with db_conn() as conn:
        contribs = build_contributor_stats(conn)
    match = next((c for c in contribs if c["name"].lower() == name.lower()), None)
    if not match:
        return jsonify({"error": f"Contributor '{name}' not found."}), 404
    match["earnedBadges"] = compute_badges(match)
    return jsonify(match)


@app.route("/api/profile/share", methods=["POST"])
@limiter.limit("100 per hour")
@optional_auth
def log_share(current_user):
    body = request.get_json(silent=True) or {}
    if current_user:
        uid = current_user["id"]
    else:
        # Anonymous share logging not counted
        return jsonify({"shares": 0})

    with db_conn() as conn:
        conn.execute("""
            INSERT INTO shares (user_id, share_count) VALUES (?, 1)
            ON CONFLICT(user_id) DO UPDATE SET share_count = share_count + 1
        """, (uid,))
        row = conn.execute("SELECT share_count FROM shares WHERE user_id=?", (uid,)).fetchone()
    return jsonify({"shares": row["share_count"]})


# ── Error handlers ─────────────────────────────────
@app.errorhandler(404)
def not_found(e):     return jsonify({"error": "Endpoint not found."}), 404
@app.errorhandler(405)
def method_na(e):     return jsonify({"error": "Method not allowed."}), 405
@app.errorhandler(413)
def too_large(e):     return jsonify({"error": f"Request too large. Max {MAX_FILE_MB} MB."}), 413
@app.errorhandler(429)
def rate_lim(e):      return jsonify({"error": "Too many requests. Please slow down."}), 429
@app.errorhandler(500)
def internal(e):      return jsonify({"error": "Internal server error."}), 500


if __name__ == "__main__":
    host  = os.environ.get("HOST", "0.0.0.0")
    port  = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0").lower() in ("1","true","yes")
    print(f"Starting Sindhu Heritage API v4 on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
    