#!/usr/bin/env python3
"""
brute_force_target.py (IP-based tracking + exponential backoff)

- Tracks failed attempts by client IP (and optionally by username).
- Implements exponential backoff delays and optional account lockout.
- Safe for local lab testing only.
"""

from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import logging
import time

app = Flask(__name__)
app.secret_key = "dev-secret-key"  # change for lab use

# ---------------- Configuration ----------------
RATE_LIMIT_ATTEMPTS = 5         # allowed failed attempts before lockout/backoff
LOCKOUT_SECONDS = 60 * 5       # lockout duration in seconds (5 minutes)
ENABLE_LOCKOUT = True          # if True, lock account after threshold
ENABLE_IP_TRACKING = True      # track by IP
ENABLE_USERNAME_TRACKING = False  # optionally track by username as well
MAX_BACKOFF_SECONDS = 300      # maximum backoff delay (5 minutes)
BASE_BACKOFF_SECONDS = 2       # initial backoff multiplier (2^n)
# ------------------------------------------------

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

# In-memory "user database" (username -> password hash)
USERS = {
    "alice": generate_password_hash("p@ssw0rd123"),
    "bob": generate_password_hash("hunter2"),
}

# In-memory tracking stores:
# By IP: ip -> {"count": int, "first_failed_at": datetime, "locked_until": datetime|None, "backoff_until": datetime|None}
IP_TRACK = {}
# By username (optional): same shape as IP_TRACK
USER_TRACK = {}

def now():
    return datetime.utcnow()

def record_failed_ip(ip: str):
    entry = IP_TRACK.get(ip, {"count": 0, "first_failed_at": now(), "locked_until": None, "backoff_until": None})
    entry["count"] = entry.get("count", 0) + 1
    # set backoff (exponential)
    exponent = max(0, entry["count"] - RATE_LIMIT_ATTEMPTS)
    if exponent > 0:
        # backoff grows as BASE_BACKOFF_SECONDS ** exponent but capped
        backoff = min(MAX_BACKOFF_SECONDS, BASE_BACKOFF_SECONDS ** exponent)
        entry["backoff_until"] = now() + timedelta(seconds=backoff)
        logging.warning("IP %s backoff for %s seconds (count=%d)", ip, backoff, entry["count"])
    # lockout if enabled & exceeded hard threshold
    if ENABLE_LOCKOUT and entry["count"] >= RATE_LIMIT_ATTEMPTS * 2:  # stricter threshold for full lockout
        entry["locked_until"] = now() + timedelta(seconds=LOCKOUT_SECONDS)
        logging.warning("IP %s locked out until %s", ip, entry["locked_until"].isoformat())
    IP_TRACK[ip] = entry

def record_failed_user(username: str):
    entry = USER_TRACK.get(username, {"count": 0, "first_failed_at": now(), "locked_until": None, "backoff_until": None})
    entry["count"] = entry.get("count", 0) + 1
    exponent = max(0, entry["count"] - RATE_LIMIT_ATTEMPTS)
    if exponent > 0:
        backoff = min(MAX_BACKOFF_SECONDS, BASE_BACKOFF_SECONDS ** exponent)
        entry["backoff_until"] = now() + timedelta(seconds=backoff)
        logging.warning("User %s backoff for %s seconds (count=%d)", username, backoff, entry["count"])
    if ENABLE_LOCKOUT and entry["count"] >= RATE_LIMIT_ATTEMPTS * 2:
        entry["locked_until"] = now() + timedelta(seconds=LOCKOUT_SECONDS)
        logging.warning("User %s locked out until %s", username, entry["locked_until"].isoformat())
    USER_TRACK[username] = entry

def is_ip_locked_or_backoff(ip: str) -> tuple[bool, str]:
    """Return (blocked_bool, reason_str)."""
    entry = IP_TRACK.get(ip)
    if not entry:
        return False, ""
    # check lockout first
    locked_until = entry.get("locked_until")
    if locked_until and now() < locked_until:
        return True, "ip_locked"
    # check backoff
    backoff_until = entry.get("backoff_until")
    if backoff_until and now() < backoff_until:
        return True, "ip_backoff"
    return False, ""

def is_user_locked_or_backoff(username: str) -> tuple[bool, str]:
    entry = USER_TRACK.get(username)
    if not entry:
        return False, ""
    locked_until = entry.get("locked_until")
    if locked_until and now() < locked_until:
        return True, "user_locked"
    backoff_until = entry.get("backoff_until")
    if backoff_until and now() < backoff_until:
        return True, "user_backoff"
    return False, ""

@app.route("/login", methods=["POST"])
def login():
    """
    Expects JSON: {"username": "...", "password": "..."}
    Implements IP-based backoff and optional username backoff/lockout.
    """
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    client_ip = request.remote_addr or "unknown"

    # Check IP-based status
    if ENABLE_IP_TRACKING:
        blocked, reason = is_ip_locked_or_backoff(client_ip)
        if blocked:
            if reason == "ip_locked":
                logging.info("Blocked login for locked IP %s (user=%s)", client_ip, username)
                return jsonify({"ok": False, "error": "ip_locked", "message": "Too many failed attempts from your IP (locked)."}), 429
            if reason == "ip_backoff":
                # return 429 with a hint (do not reveal durations in prod)
                backoff_until = IP_TRACK[client_ip]["backoff_until"]
                seconds_left = int((backoff_until - now()).total_seconds())
                logging.info("IP %s in backoff (%s seconds left)", client_ip, seconds_left)
                return jsonify({"ok": False, "error": "ip_backoff", "message": f"Slow down — try again after {seconds_left}s."}), 429

    # Check username-based status (optional)
    if ENABLE_USERNAME_TRACKING and username:
        blocked_u, reason_u = is_user_locked_or_backoff(username)
        if blocked_u:
            if reason_u == "user_locked":
                logging.info("Blocked login for locked user %s from IP %s", username, client_ip)
                return jsonify({"ok": False, "error": "user_locked", "message": "Account temporarily locked."}), 429
            if reason_u == "user_backoff":
                backoff_until = USER_TRACK[username]["backoff_until"]
                seconds_left = int((backoff_until - now()).total_seconds())
                logging.info("User %s in backoff (%s seconds left)", username, seconds_left)
                return jsonify({"ok": False, "error": "user_backoff", "message": f"Slow down — try again after {seconds_left}s."}), 429

    # Check credentials
    stored_hash = USERS.get(username)
    if stored_hash and check_password_hash(stored_hash, password):
        # success: reset tracking for user and IP
        if client_ip in IP_TRACK:
            IP_TRACK.pop(client_ip, None)
        if username in USER_TRACK:
            USER_TRACK.pop(username, None)
        logging.info("Successful login for %s from %s", username, client_ip)
        return jsonify({"ok": True, "message": "Login successful."})

    # Failed attempt path
    # Record IP fail
    if ENABLE_IP_TRACKING:
        record_failed_ip(client_ip)
    # Record username fail (optional)
    if ENABLE_USERNAME_TRACKING and username:
        record_failed_user(username)

    # For backoff behavior, give a consistent response (do not reveal too much)
    logging.info("Failed login for %s from %s", username, client_ip)
    return jsonify({"ok": False, "error": "bad_credentials", "message": "Invalid username or password."}), 401

@app.route("/")
def index():
    return """
    <h2>Brute-force Test Target (IP backoff)</h2>
    <p>POST JSON to <code>/login</code> with username/password to test.</p>
    <p>Examples:</p>
    <pre>
    curl -X POST -H "Content-Type: application/json" -d '{"username":"alice","password":"p@ssw0rd123"}' http://127.0.0.1:5000/login
    </pre>
    <p>Config flags at top of file: ENABLE_IP_TRACKING, ENABLE_USERNAME_TRACKING, ENABLE_LOCKOUT</p>
    """

if __name__ == "__main__":
    app.run(debug=True)
