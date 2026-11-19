
import os
import io
import sys
import json
import hmac
import time
import qrcode
import sqlite3
import secrets
import threading

from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps
from zoneinfo import ZoneInfo

from flask import (
    Flask, render_template, request, redirect,
    jsonify, session, url_for, send_file
)
from werkzeug.security import check_password_hash
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from pywebpush import webpush, WebPushException
from werkzeug.security import generate_password_hash


# ==========================================================
# CONFIGURATION
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "database" / "queueless.db"

IST = ZoneInfo("Asia/Kolkata")
MEALS = ("Breakfast", "Lunch", "Dinner")

MAX_SIMULTANEOUS_SLOTS = 3


def now_ist():
    return datetime.now(IST)


def ist_iso(value=None):
    if value is None:
        value = now_ist()
    return value.isoformat(timespec="seconds")


def load_env():
    env_file = BASE_DIR / ".env"

    if not env_file.exists():
        return

    for line in env_file.read_text(
        encoding="utf-8"
    ).splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if "=" not in line:
            continue

        key, value = line.split("=", 1)

        os.environ.setdefault(
            key.strip(),
            value.strip().strip('"').strip("'")
        )


load_env()

import secrets

app = Flask(__name__)

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024
)


STAFF_PASSWORD_HASH = (
    os.environ.get("STAFF_PASSWORD_HASH")
    or generate_password_hash("QueueLess@2026")
)

TEACHER_CODE = (
    os.environ.get("TEACHER_CODE")
    or "Teacher@2026"
)

VAPID_PUBLIC_KEY = (
    "BJss8D6tYkDjwOXEs9eouELznin4EWk4mzgxmscP1QZbzkS8K_"
    "q15_dsLplRES7XZj7TU-tgRGMuRrDgWEeUBMg"
)

VAPID_PRIVATE_KEY = str(
    BASE_DIR / "vapid_private.pem"
)

VAPID_EMAIL = os.environ.get(
    "VAPID_EMAIL",
    "mailto:queueless@example.com"
)

csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)


# ==========================================================
# DATABASE
# ==========================================================

def get_connection():
    conn = sqlite3.connect(
        DATABASE,
        timeout=15
    )

    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")

    return conn


def create_tables():
    DATABASE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = get_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                meal TEXT NOT NULL,
                token TEXT UNIQUE,
                status TEXT DEFAULT 'Waiting',
                created_at TEXT,
                tracking_secret TEXT,
                slot_id INTEGER
            )
        """)

        columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(registrations)"
            )
        }

        if "tracking_secret" not in columns:
            conn.execute("""
                ALTER TABLE registrations
                ADD COLUMN tracking_secret TEXT
            """)

        if "slot_id" not in columns:
            conn.execute("""
                ALTER TABLE registrations
                ADD COLUMN slot_id INTEGER
            """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS meal_slots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                meal TEXT NOT NULL,
                start_at TEXT NOT NULL,
                end_at TEXT NOT NULL,
                capacity INTEGER NOT NULL,
                restricted INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS slot_bookings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slot_id INTEGER NOT NULL,
                registration_id INTEGER NOT NULL UNIQUE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS push_subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT UNIQUE NOT NULL,
                subscription_json TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS queue_alerts (
                token TEXT PRIMARY KEY,
                alert_type TEXT NOT NULL,
                sent_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS queue_stage_alerts (
                token TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                sent_at TEXT NOT NULL,
                PRIMARY KEY(token, alert_type)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_registrations_slot
            ON registrations(slot_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_slot_bookings_slot
            ON slot_bookings(slot_id)
        """)

        old_records = conn.execute("""
            SELECT id
            FROM registrations
            WHERE tracking_secret IS NULL
               OR tracking_secret = ''
        """).fetchall()

        for record in old_records:
            conn.execute("""
                UPDATE registrations
                SET tracking_secret = ?
                WHERE id = ?
            """, (
                secrets.token_urlsafe(32),
                record["id"]
            ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================================
# RESET TEST DATA
# ==========================================================

def reset_test_data():
    """
    Runs only with:
        py -3.14 app.py --reset-test-data
    """

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        tables = [
            "queue_stage_alerts",
            "queue_alerts",
            "push_subscriptions",
            "slot_bookings",
            "registrations",
            "meal_slots"
        ]

        for table in tables:
            conn.execute(f"DELETE FROM {table}")

        conn.commit()

        print(
            "Test data cleared successfully. "
            "Staff credentials and settings retained."
        )

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================================
# AUTOMATIC CLEANUP
# ==========================================================

def cleanup_expired_slots():
    cutoff = ist_iso(
        now_ist() - timedelta(minutes=30)
    )

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        expired_slots = conn.execute("""
            SELECT id
            FROM meal_slots
            WHERE end_at <= ?
        """, (cutoff,)).fetchall()

        for slot in expired_slots:
            slot_id = slot["id"]

            people = conn.execute("""
                SELECT token
                FROM registrations
                WHERE slot_id = ?
            """, (slot_id,)).fetchall()

            for person in people:
                token = person["token"]

                conn.execute("""
                    DELETE FROM push_subscriptions
                    WHERE token = ?
                """, (token,))

                conn.execute("""
                    DELETE FROM queue_alerts
                    WHERE token = ?
                """, (token,))

                conn.execute("""
                    DELETE FROM queue_stage_alerts
                    WHERE token = ?
                """, (token,))

            conn.execute("""
                DELETE FROM slot_bookings
                WHERE slot_id = ?
            """, (slot_id,))

            conn.execute("""
                DELETE FROM registrations
                WHERE slot_id = ?
            """, (slot_id,))

            conn.execute("""
                DELETE FROM meal_slots
                WHERE id = ?
            """, (slot_id,))

        conn.commit()

    except Exception:
        conn.rollback()
        app.logger.exception(
            "Automatic slot cleanup failed."
        )

    finally:
        conn.close()


def cleanup_loop():
    while True:
        cleanup_expired_slots()
        time.sleep(15)


# ==========================================================
# STAFF LOGIN PROTECTION
# ==========================================================

def staff_required(function):

    @wraps(function)
    def decorated(*args, **kwargs):

        if not session.get("staff_logged_in"):
            return redirect(
                url_for("staff_login")
            )

        return function(*args, **kwargs)

    return decorated


# ==========================================================
# SECURE TOKEN TRACKING
# ==========================================================

def secure_registration(conn, token, secret):

    if not secret or len(secret) > 128:
        return None

    person = conn.execute("""
        SELECT *
        FROM registrations
        WHERE token = ?
    """, (token,)).fetchone()

    if person is None:
        return None

    saved_secret = person["tracking_secret"] or ""

    if not hmac.compare_digest(
        saved_secret,
        secret
    ):
        return None

    return person


def tracking_error():
    return jsonify({
        "error": "Tracking link not found."
    }), 404


# ==========================================================
# QUEUE PRIORITY
# ==========================================================

def count_people_ahead(conn, person):
    """
    Teachers first, then students.
    Only people in the same slot count.
    """

    return conn.execute("""
        SELECT COUNT(*)
        FROM registrations

        WHERE slot_id = ?
          AND status = 'Waiting'

          AND (
              (
                  category = 'Teacher'
                  AND ? = 'Student'
              )

              OR

              (
                  category = ?
                  AND id < ?
              )
          )
    """, (
        person["slot_id"],
        person["category"],
        person["category"],
        person["id"]
    )).fetchone()[0]


# ==========================================================
# PUSH NOTIFICATIONS
# ==========================================================

def send_push_notification(
    token,
    subscription_json,
    title,
    message
):

    if not subscription_json:
        return False

    try:
        subscription = json.loads(
            subscription_json
        )

        webpush(
            subscription_info=subscription,
            data=json.dumps({
                "title": title,
                "body": message,
                "url": "/"
            }),
            vapid_private_key=VAPID_PRIVATE_KEY,
            vapid_claims={
                "sub": VAPID_EMAIL
            },
            timeout=10
        )

        return True

    except WebPushException as error:

        app.logger.warning(
            "Push notification failed: %s",
            error
        )

        response = error.response

        if (
            response is not None
            and response.status_code in (404, 410)
        ):
            conn = get_connection()

            try:
                conn.execute("""
                    DELETE FROM push_subscriptions
                    WHERE token = ?
                      AND subscription_json = ?
                """, (
                    token,
                    subscription_json
                ))

                conn.commit()

            finally:
                conn.close()

        return False

    except Exception:
        app.logger.exception(
            "Push notification error."
        )

        return False


def notify_queue_stage(slot_id):

    conn = get_connection()

    try:
        people = conn.execute("""
            SELECT
                r.*,
                p.subscription_json

            FROM registrations AS r

            JOIN push_subscriptions AS p
              ON r.token = p.token

            WHERE r.slot_id = ?
              AND r.status = 'Waiting'
        """, (slot_id,)).fetchall()

        candidates = []

        for person in people:
            ahead = count_people_ahead(
                conn,
                person
            )

            candidates.append((
                person["token"],
                person["subscription_json"],
                ahead
            ))

    finally:
        conn.close()

    messages = {
        0: (
            "position_1",
            "QueueLess - Your Turn!",
            "It's your turn. Please come to the counter."
        ),
        1: (
            "position_2",
            "QueueLess - You Are Next!",
            "You are next. Please be ready."
        ),
        2: (
            "position_3",
            "QueueLess - Your Turn Is Near!",
            "Only two people are ahead of you."
        )
    }

    for token, subscription_json, ahead in candidates:

        if ahead not in messages:
            continue

        alert_type, title, message = messages[ahead]

        conn = get_connection()

        try:
            already_sent = conn.execute("""
                SELECT 1
                FROM queue_stage_alerts
                WHERE token = ?
                  AND alert_type = ?
            """, (
                token,
                alert_type
            )).fetchone()

        finally:
            conn.close()

        if already_sent:
            continue

        success = send_push_notification(
            token,
            subscription_json,
            title,
            message
        )

        if success:
            conn = get_connection()

            try:
                conn.execute("""
                    INSERT OR IGNORE
                    INTO queue_stage_alerts
                    (token, alert_type, sent_at)
                    VALUES (?, ?, ?)
                """, (
                    token,
                    alert_type,
                    ist_iso()
                ))

                conn.commit()

            finally:
                conn.close()


# ==========================================================
# HOME
# ==========================================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================================
# REGISTRATION QR CODE
# ==========================================================

@app.route("/registration-qr")
def registration_qr():

    registration_url = url_for(
        "register",
        _external=True
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=(
            qrcode.constants.ERROR_CORRECT_M
        ),
        box_size=10,
        border=4
    )

    qr.add_data(registration_url)
    qr.make(fit=True)

    image = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    buffer = io.BytesIO()

    image.save(
        buffer,
        format="PNG"
    )

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="image/png"
    )


# ==========================================================
# ACTIVE SLOTS
# ==========================================================

def get_active_slots(conn):

    current_time = ist_iso()

    return conn.execute("""
        SELECT
            s.*,

            (
                SELECT COUNT(*)
                FROM slot_bookings AS b
                WHERE b.slot_id = s.id
            ) AS booked

        FROM meal_slots AS s

        WHERE s.start_at <= ?
          AND s.end_at > ?
          AND s.restricted = 0

        ORDER BY s.start_at, s.id
    """, (
        current_time,
        current_time
    )).fetchall()


def slot_to_dict(slot):
    remaining = max(
        0,
        slot["capacity"] - slot["booked"]
    )

    return {
        "id": slot["id"],
        "meal": slot["meal"],
        "start": slot["start_at"],
        "end": slot["end_at"],
        "capacity": slot["capacity"],
        "remaining": remaining,
        "available": remaining > 0
    }


# ==========================================================
# ACTIVE MEAL API
# SUPPORTS UP TO THREE ACTIVE SLOTS
# ==========================================================

@app.route("/api/active-meal")
def active_meal():

    conn = get_connection()

    try:
        slots = get_active_slots(conn)

        result = [
            slot_to_dict(slot)
            for slot in slots
        ]

        available_slots = [
            slot
            for slot in result
            if slot["available"]
        ]

        data = {
            "available": len(available_slots) > 0,
            "slots": result,
            "active_count": len(result),
            "max_active_slots": MAX_SIMULTANEOUS_SLOTS,
            "timezone": "IST"
        }

        if not result:
            data["message"] = (
                "No meal registration is open right now."
            )

        elif not available_slots:
            data["message"] = (
                "All currently active meal slots are full."
            )

        elif len(result) == 1:
            # Keep compatibility with the existing
            # registration page for one active slot.
            data.update(result[0])

            data["message"] = (
                "Registration is open."
                if result[0]["available"]
                else "This slot is full."
            )

        else:
            data["message"] = (
                "Multiple meals are available. "
                "Please select your meal."
            )

        response = jsonify(data)
        response.headers["Cache-Control"] = "no-store"

        return response

    finally:
        conn.close()


# ==========================================================
# SLOTS API
# ==========================================================

@app.route("/api/slots")
def available_slots():

    meal = request.args.get(
        "meal", ""
    )

    if meal not in MEALS:
        return jsonify({
            "slots": [],
            "timezone": "IST"
        })

    conn = get_connection()

    try:
        slots = conn.execute("""
            SELECT
                s.*,

                (
                    SELECT COUNT(*)
                    FROM slot_bookings
                    WHERE slot_id = s.id
                ) AS booked

            FROM meal_slots AS s

            WHERE s.meal = ?
              AND s.restricted = 0
              AND s.end_at > ?

            ORDER BY s.start_at
        """, (
            meal,
            ist_iso()
        )).fetchall()

        result = []

        for slot in slots:
            remaining = (
                slot["capacity"] - slot["booked"]
            )

            if remaining <= 0:
                continue

            result.append({
                "id": slot["id"],
                "meal": slot["meal"],
                "start": slot["start_at"],
                "end": slot["end_at"],
                "remaining": remaining
            })

        return jsonify({
            "slots": result,
            "timezone": "IST"
        })

    finally:
        conn.close()


# ==========================================================
# REGISTRATION
# ==========================================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
@limiter.limit(
    "10 per minute",
    methods=["POST"]
)
def register():

    if request.method == "GET":
        return render_template(
            "register.html"
        )

    name = request.form.get(
        "name", ""
    ).strip()

    category = request.form.get(
        "category", ""
    )

    teacher_code = request.form.get(
        "teacher_code", ""
    )

    slot_id_text = request.form.get(
        "slot_id", ""
    )

    if not name or len(name) > 100:
        return (
            "Please enter a valid name.",
            400
        )

    if category not in ("Student", "Teacher"):
        return (
            "Please select Student or Teacher.",
            400
        )

    if category == "Teacher":

        if not TEACHER_CODE:
            return (
                "Teacher verification is not configured.",
                503
            )

        if not hmac.compare_digest(
            teacher_code,
            TEACHER_CODE
        ):
            return (
                "Invalid teacher verification password.",
                403
            )

    try:
        slot_id = int(slot_id_text)

    except (ValueError, TypeError):
        return (
            "Please select an available meal slot.",
            400
        )

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        slot = conn.execute("""
            SELECT *
            FROM meal_slots
            WHERE id = ?
        """, (slot_id,)).fetchone()

        if slot is None:
            return (
                "Selected meal slot does not exist.",
                404
            )

        current_time = ist_iso()

        if (
            slot["start_at"] > current_time
            or slot["end_at"] <= current_time
        ):
            return (
                "This meal slot is not currently active.",
                400
            )

        if slot["restricted"]:
            return (
                "Registration is restricted for this slot.",
                403
            )

        booked = conn.execute("""
            SELECT COUNT(*)
            FROM slot_bookings
            WHERE slot_id = ?
        """, (slot_id,)).fetchone()[0]

        if booked >= slot["capacity"]:
            return (
                "This meal slot is full.",
                409
            )

        token = secrets.token_hex(5).upper()

        tracking_secret = secrets.token_urlsafe(32)

        cursor = conn.execute("""
            INSERT INTO registrations (
                name,
                category,
                meal,
                token,
                status,
                created_at,
                tracking_secret,
                slot_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            name,
            category,
            slot["meal"],
            token,
            "Waiting",
            ist_iso(),
            tracking_secret,
            slot_id
        ))

        registration_id = cursor.lastrowid

        conn.execute("""
            INSERT INTO slot_bookings (
                slot_id,
                registration_id
            )
            VALUES (?, ?)
        """, (
            slot_id,
            registration_id
        ))

        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()

        return (
            "Unable to generate token. Please retry.",
            409
        )

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return redirect(
        url_for(
            "track_token",
            token=token,
            tracking_secret=tracking_secret
        )
    )


# ==========================================================
# TOKEN TRACKING PAGE
# ==========================================================

@app.route(
    "/track/<token>/<tracking_secret>"
)
def track_token(token, tracking_secret):

    conn = get_connection()

    try:
        person = secure_registration(
            conn,
            token,
            tracking_secret
        )

        if person is None:
            return (
                "Tracking link not found.",
                404
            )

        return render_template(
            "register.html",
            token=person["token"],
            tracking_secret=tracking_secret,
            name=person["name"],
            meal=person["meal"],
            category=person["category"]
        )

    finally:
        conn.close()


# ==========================================================
# LEGACY TOKEN LINK
# ==========================================================

@app.route("/track/<token>")
def legacy_track_token(token):

    return (
        "This tracking link is incomplete. "
        "Please use your original private tracking link.",
        403
    )


# ==========================================================
# TOKEN STATUS API
# ==========================================================

@app.route(
    "/token-status/<token>/<tracking_secret>"
)
def token_status(token, tracking_secret):

    conn = get_connection()

    try:
        person = secure_registration(
            conn,
            token,
            tracking_secret
        )

        if person is None:
            return tracking_error()

        return jsonify({
            "token": person["token"],
            "name": person["name"],
            "meal": person["meal"],
            "category": person["category"],
            "status": person["status"],
            "slot_id": person["slot_id"]
        })

    finally:
        conn.close()


# ==========================================================
# QUEUE POSITION API
# ==========================================================

@app.route(
    "/queue-position/<token>/<tracking_secret>"
)
def queue_position(token, tracking_secret):

    conn = get_connection()

    try:
        person = secure_registration(
            conn,
            token,
            tracking_secret
        )

        if person is None:
            return tracking_error()

        if person["status"] == "Completed":

            return jsonify({
                "token": person["token"],
                "status": "Completed",
                "people_ahead": 0,
                "position": 0
            })

        people_ahead = count_people_ahead(
            conn,
            person
        )

        return jsonify({
            "token": person["token"],
            "status": "Waiting",
            "people_ahead": people_ahead,
            "position": people_ahead + 1
        })

    finally:
        conn.close()


# ==========================================================
# VAPID PUBLIC KEY
# ==========================================================

@app.route("/vapid-public-key")
def vapid_public_key():

    return jsonify({
        "publicKey": VAPID_PUBLIC_KEY
    })


# ==========================================================
# PUSH SUBSCRIPTION
# ==========================================================

@app.route(
    "/subscribe/<token>/<tracking_secret>",
    methods=["POST"]
)
def subscribe(token, tracking_secret):

    subscription = request.get_json(
        silent=True
    )

    if not isinstance(subscription, dict):
        return jsonify({
            "error": "Invalid subscription data."
        }), 400

    if (
        not isinstance(
            subscription.get("endpoint"),
            str
        )
        or not isinstance(
            subscription.get("keys"),
            dict
        )
    ):
        return jsonify({
            "error": "Incomplete subscription data."
        }), 400

    if len(json.dumps(subscription)) > 16000:
        return jsonify({
            "error": "Subscription data is too large."
        }), 400

    conn = get_connection()

    try:
        person = secure_registration(
            conn,
            token,
            tracking_secret
        )

        if person is None:
            return tracking_error()

        slot_id = person["slot_id"]

        conn.execute("""
            INSERT INTO push_subscriptions
            (token, subscription_json)
            VALUES (?, ?)

            ON CONFLICT(token)
            DO UPDATE SET
                subscription_json =
                    excluded.subscription_json
        """, (
            token,
            json.dumps(subscription)
        ))

        conn.commit()

    finally:
        conn.close()

    if slot_id is not None:
        notify_queue_stage(slot_id)

    return jsonify({
        "message": "Notifications enabled."
    })

# ==========================================================
# STAFF LOGIN
# ==========================================================

@app.route(
    "/staff-login",
    methods=["GET", "POST"]
)
@limiter.limit(
    "5 per minute",
    methods=["POST"]
)
def staff_login():

    if session.get("staff_logged_in"):
        return redirect(
            url_for("dashboard")
        )

    error = None

    if request.method == "POST":

        password = request.form.get(
            "password", ""
        )

        if not STAFF_PASSWORD_HASH:
            error = (
                "Staff password is not configured."
            )

        elif check_password_hash(
            STAFF_PASSWORD_HASH,
            password
        ):
            session.clear()

            session["staff_logged_in"] = True

            return redirect(
                url_for("dashboard")
            )

        else:
            error = "Incorrect staff password."

    return render_template(
        "staff_login.html",
        error=error
    )


# ==========================================================
# STAFF LOGOUT
# ==========================================================

@app.route(
    "/staff-logout",
    methods=["POST"]
)
@staff_required
def staff_logout():

    session.clear()

    return redirect(
        url_for("staff_login")
    )


# ==========================================================
# MAXIMUM THREE OVERLAPPING SLOTS
# ==========================================================

def can_add_slot(conn, start_iso, end_iso):
    """
    Allow at most three simultaneous slots.

    This checks every start/end boundary rather
    than just counting overlapping rows.
    """

    existing = conn.execute("""
        SELECT start_at, end_at
        FROM meal_slots
        WHERE start_at < ?
          AND end_at > ?
    """, (
        end_iso,
        start_iso
    )).fetchall()

    events = [
        (start_iso, 1),
        (end_iso, -1)
    ]

    for slot in existing:
        start = max(
            start_iso,
            slot["start_at"]
        )

        end = min(
            end_iso,
            slot["end_at"]
        )

        events.append((start, 1))
        events.append((end, -1))

    # At the same timestamp, process an ending
    # before a new beginning.
    events.sort(key=lambda item: (
        item[0],
        item[1]
    ))

    active = 0

    for _, change in events:
        active += change

        if active > MAX_SIMULTANEOUS_SLOTS:
            return False

    return True


# ==========================================================
# CREATE MEAL SLOT
# ==========================================================

@app.route(
    "/staff/slots",
    methods=["POST"]
)
@staff_required
def create_slot():

    meal = request.form.get(
        "meal", ""
    )

    if meal not in MEALS:
        return "Invalid meal.", 400

    try:
        start = datetime.fromisoformat(
            request.form["start_at"]
        )

        end = datetime.fromisoformat(
            request.form["end_at"]
        )

        capacity = int(
            request.form["capacity"]
        )

    except (KeyError, ValueError, TypeError):
        return (
            "Invalid date, time or capacity.",
            400
        )

    if start.tzinfo or end.tzinfo:
        return (
            "Enter local IST date and time.",
            400
        )

    start = start.replace(tzinfo=IST)
    end = end.replace(tzinfo=IST)

    current_time = now_ist()

    if start <= current_time:
        return (
            "The start time has already passed. "
            "Please choose a future time.",
            400
        )

    if end <= start:
        return (
            "End time must be after start time.",
            400
        )

    if end - start > timedelta(hours=12):
        return (
            "A slot cannot be longer than 12 hours.",
            400
        )

    if not 1 <= capacity <= 10000:
        return (
            "Capacity must be between 1 and 10000.",
            400
        )

    start_iso = ist_iso(start)
    end_iso = ist_iso(end)

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        # Overlapping slots, including the same meal,
        # are allowed.
        # Only reject if more than three run simultaneously.
        if not can_add_slot(
            conn,
            start_iso,
            end_iso
        ):
            conn.rollback()

            return (
                "Maximum 3 overlapping meal "
                "slots are allowed.",
                409
            )

        conn.execute("""
            INSERT INTO meal_slots
            (
                meal,
                start_at,
                end_at,
                capacity,
                restricted
            )
            VALUES (?, ?, ?, ?, 0)
        """, (
            meal,
            start_iso,
            end_iso,
            capacity
        ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return redirect(
        url_for("dashboard") + "#slot-management",
        code=303
    )


# ==========================================================
# RESTRICT / REOPEN SLOT
# ==========================================================

@app.route(
    "/staff/slots/<int:slot_id>/restrict",
    methods=["POST"]
)
@staff_required
def restrict_slot(slot_id):

    conn = get_connection()

    try:
        conn.execute("""
            UPDATE meal_slots

            SET restricted =
                CASE restricted
                    WHEN 1 THEN 0
                    ELSE 1
                END

            WHERE id = ?
              AND end_at > ?
        """, (
            slot_id,
            ist_iso()
        ))

        conn.commit()

    finally:
        conn.close()

    return redirect(
        url_for("dashboard") + "#slot-management",
        code=303
    )


# ==========================================================
# DELETE SLOT
# ==========================================================

@app.route(
    "/staff/slots/<int:slot_id>/delete",
    methods=["POST"]
)
@staff_required
def delete_slot(slot_id):

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        people = conn.execute("""
            SELECT token
            FROM registrations
            WHERE slot_id = ?
        """, (slot_id,)).fetchall()

        for person in people:
            token = person["token"]

            conn.execute("""
                DELETE FROM push_subscriptions
                WHERE token = ?
            """, (token,))

            conn.execute("""
                DELETE FROM queue_alerts
                WHERE token = ?
            """, (token,))

            conn.execute("""
                DELETE FROM queue_stage_alerts
                WHERE token = ?
            """, (token,))

        conn.execute("""
            DELETE FROM slot_bookings
            WHERE slot_id = ?
        """, (slot_id,))

        conn.execute("""
            DELETE FROM registrations
            WHERE slot_id = ?
        """, (slot_id,))

        conn.execute("""
            DELETE FROM meal_slots
            WHERE id = ?
        """, (slot_id,))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return redirect(
        url_for("dashboard") + "#slot-management",
        code=303
    )


# ==========================================================
# STAFF DASHBOARD
# ==========================================================

@app.route("/dashboard")
@staff_required
def dashboard():

    cleanup_expired_slots()

    conn = get_connection()

    try:
        slots = conn.execute("""
            SELECT
                s.*,

                (
                    SELECT COUNT(*)
                    FROM slot_bookings AS b
                    WHERE b.slot_id = s.id
                ) AS booked

            FROM meal_slots AS s

            ORDER BY s.start_at, s.id
        """).fetchall()

        registrations = conn.execute("""
            SELECT *
            FROM registrations

            ORDER BY
                CASE
                    WHEN category = 'Teacher'
                    THEN 0
                    ELSE 1
                END,
                id
        """).fetchall()

        slot_registrations = conn.execute("""
            SELECT *
            FROM registrations

            WHERE slot_id IS NOT NULL

            ORDER BY
                slot_id,

                CASE
                    WHEN status = 'Completed'
                    THEN 0
                    ELSE 1
                END,

                CASE
                    WHEN category = 'Teacher'
                    THEN 0
                    ELSE 1
                END,

                id
        """).fetchall()

    finally:
        conn.close()

    registrations_by_slot = {}

    for person in slot_registrations:
        slot_id = person["slot_id"]

        registrations_by_slot.setdefault(
            slot_id,
            []
        ).append(person)

    return render_template(
        "dashboard.html",
        slots=slots,
        registrations=registrations,
        registrations_by_slot=registrations_by_slot,
        now_ist=ist_iso(),
        now_ist_local=now_ist().strftime(
            "%Y-%m-%dT%H:%M"
        )
    )


# ==========================================================
# COMPLETE REGISTRATION
# ==========================================================

@app.route(
    "/complete/<int:registration_id>",
    methods=["POST"]
)
@staff_required
def complete(registration_id):

    conn = get_connection()

    try:
        person = conn.execute("""
            SELECT
                r.*,
                p.subscription_json

            FROM registrations AS r

            LEFT JOIN push_subscriptions AS p
              ON r.token = p.token

            WHERE r.id = ?
        """, (
            registration_id,
        )).fetchone()

        if person is None:
            return (
                "Registration not found.",
                404
            )

        token = person["token"]
        slot_id = person["slot_id"]

        subscription_json = (
            person["subscription_json"]
        )

        cursor = conn.execute("""
            UPDATE registrations

            SET status = 'Completed'

            WHERE id = ?
              AND status = 'Waiting'
        """, (
            registration_id,
        ))

        updated = cursor.rowcount > 0

        conn.commit()

    finally:
        conn.close()

    if not updated:
        return redirect(
            url_for("dashboard")
        )

    if subscription_json:
        send_push_notification(
            token,
            subscription_json,
            "QueueLess - Completed",
            (
                f"Token {token}: You have been served. "
                "Thank you for using QueueLess!"
            )
        )

    if slot_id is not None:
        notify_queue_stage(slot_id)

    return redirect(
        url_for("dashboard")
    )


# ==========================================================
# SERVICE WORKER
# ==========================================================

@app.route("/service-worker.js")
def service_worker():

    response = app.send_static_file(
        "service-worker.js"
    )

    response.headers[
        "Service-Worker-Allowed"
    ] = "/"

    response.headers[
        "Content-Type"
    ] = "application/javascript"

    return response


# ==========================================================
# INITIALIZE DATABASE
# ==========================================================

create_tables()


# ==========================================================
# ONE-TIME RESET COMMAND
# ==========================================================

if __name__ == "__main__":

    if "--reset-test-data" in sys.argv:

        reset_test_data()

        sys.exit(0)


# ==========================================================
# AUTOMATIC CLEANUP THREAD
# ==========================================================

cleanup_expired_slots()

threading.Thread(
    target=cleanup_loop,
    daemon=True,
    name="slot-cleanup"
).start()


# ==========================================================
# START FLASK
# ==========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
