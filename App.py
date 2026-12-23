import os
import sqlite3
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "ares.db")
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("ARES_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # localhost over HTTP
    MAX_CONTENT_LENGTH=16 * 1024,
)

MAX_FAILURES = 5
LOCK_MINUTES = 2
DEMO_EVENTS_PER_RUN = 5

def now():
    return datetime.now(timezone.utc)

def stamp(value=None):
    return (value or now()).isoformat(timespec="seconds")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            failed_count INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        # A demo-only account is used by the simulator; it has no real password.
        conn.execute("""INSERT OR IGNORE INTO users
            (username, password_hash, created_at)
            VALUES ('demo_target', 'SIMULATOR_ONLY_NO_PASSWORD', ?)""", (stamp(),))

def log_event(username, outcome, detail):
    db().execute(
        "INSERT INTO events (username, outcome, detail, created_at) VALUES (?, ?, ?, ?)",
        (username[:40], outcome, detail[:120], stamp())
    )
    db().commit()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in first.", "warn")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; form-action 'self'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    return response

@app.route("/")
def index():
    return redirect(url_for("dashboard") if "user_id" in session else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not (3 <= len(username) <= 24) or not username.replace("_", "").isalnum():
            flash("Username must be 3–24 letters, numbers, or underscores.", "error")
        elif len(password) < 10:
            flash("Use a password with at least 10 characters.", "error")
        else:
            try:
                db().execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), stamp())
                )
                db().commit()
                log_event(username, "REGISTERED", "Local account created")
                flash("Account created. You can now sign in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:40]
        password = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and user["username"] == "demo_target":
            log_event(username, "BLOCKED", "Simulator-only account cannot be used to sign in")
            flash("That is a simulator-only account.", "error")
        elif user:
            locked_until = user["locked_until"]
            if locked_until:
                try:
                    if datetime.fromisoformat(locked_until) > now():
                        log_event(username, "LOCKED", "Login blocked during temporary lockout")
                        flash("Account temporarily locked. Try again later.", "error")
                        return render_template("login.html")
                except ValueError:
                    pass
            if check_password_hash(user["password_hash"], password):
                db().execute(
                    "UPDATE users SET failed_count = 0, locked_until = NULL WHERE id = ?",
                    (user["id"],)
                )
                db().commit()
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                log_event(username, "SUCCESS", "Successful local login")
                return redirect(url_for("dashboard"))
            failures = user["failed_count"] + 1
            lock_until = stamp(now() + timedelta(minutes=LOCK_MINUTES)) if failures >= MAX_FAILURES else None
            db().execute(
                "UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?",
                (0 if lock_until else failures, lock_until, user["id"])
            )
            db().commit()
            log_event(username, "FAILED", "Incorrect password")
            flash("Incorrect username or password.", "error")
            if lock_until:
                log_event(username, "LOCKOUT", f"Temporary lockout for {LOCK_MINUTES} minutes")
                flash(f"Too many failures. Account locked for {LOCK_MINUTES} minutes.", "warn")
        else:
            log_event(username or "unknown", "FAILED", "Unknown username")
            flash("Incorrect username or password.", "error")
    return render_template("login.html")

@app.route("/dashboard")
@login_required
def dashboard():
    total = db().execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
    failed = db().execute("SELECT COUNT(*) AS n FROM events WHERE outcome IN ('FAILED','BLOCKED')").fetchone()["n"]
    success = db().execute("SELECT COUNT(*) AS n FROM events WHERE outcome = 'SUCCESS'").fetchone()["n"]
    recent = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 8").fetchall()
    return render_template("dashboard.html", total=total, failed=failed, success=success, recent=recent)

@app.route("/logs")
@login_required
def logs():
    rows = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("logs.html", rows=rows)

@app.route("/simulator", methods=["GET", "POST"])
@login_required
def simulator():
    if request.method == "POST":
        # This creates illustrative audit events only. It never tests passwords,
        # reads a wordlist, or sends requests to another service.
        for i in range(DEMO_EVENTS_PER_RUN):
            log_event("demo_target", "SIMULATED_FAIL", f"Illustrative failed attempt {i+1}; no password tested")
        flash("Added 5 simulated failure events. No passwords were guessed or checked.", "success")
        return redirect(url_for("simulator"))
    count = db().execute(
        "SELECT COUNT(*) AS n FROM events WHERE outcome = 'SIMULATED_FAIL'"
    ).fetchone()["n"]
    return render_template("simulator.html", count=count)

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    username = session.get("username", "unknown")
    session.clear()
    log_event(username, "LOGOUT", "User signed out")
    flash("Signed out.", "success")
    return redirect(url_for("login"))

@app.errorhandler(413)
def too_large(_error):
    return "Request too large.", 413

if __name__ == "__main__":
    init_db()
    print("ARES Login Lab running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
