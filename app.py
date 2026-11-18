
from flask import (
    Flask, render_template, request, redirect,
    jsonify, session, url_for
)
import sqlite3
import json
import os
import secrets
import qrcode
import io
from flask import send_file
import hmac
from pathlib import Path
from datetime import datetime
from functools import wraps

from werkzeug.security import check_password_hash
from flask_wtf.csrf import CSRFProtect
from pywebpush import webpush, WebPushException
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent


def load_env_file():
    env_path = BASE_DIR / ".env"

    if not env_path.exists():
        return

    for line in env_path.read_text(
        encoding="utf-8"
    ).splitlines():
        line = line.strip()

        if (
            not line
            or line.startswith("#")
            or "=" not in line
        ):
            continue

        key, value = line.split("=", 1)
        os.environ.setdefault(
            key.strip(),
            value.strip()
        )


load_env_file()

app = Flask(__name__)

DATABASE = BASE_DIR / "database" / "queueless.db"

TEACHER_CODE = os.environ.get(
    "TEACHER_CODE", "QLTEACH2026"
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

STAFF_PASSWORD_HASH = os.environ.get(
    "STAFF_PASSWORD_HASH", ""
)

FLASK_SECRET_KEY = os.environ.get(
    "FLASK_SECRET_KEY"
)

if not FLASK_SECRET_KEY:
    raise RuntimeError(
        "FLASK_SECRET_KEY is missing from .env."
    )

app.secret_key = FLASK_SECRET_KEY

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024
)

csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)


# ==========================================
# DATABASE
# ==========================================

def get_connection():
    conn = sqlite3.connect(
        DATABASE,
        timeout=15
    )
    conn.row_factory = sqlite3.Row
    return conn


def create_table():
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
                tracking_secret TEXT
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
                PRIMARY KEY (token, alert_type)
            )
        """)

        # Make the migration safe even if an older
        # database contains registrations without secrets.
        rows = conn.execute("""
            SELECT id
            FROM registrations
            WHERE tracking_secret IS NULL
               OR tracking_secret = ''
        """).fetchall()

        for row in rows:
            conn.execute("""
                UPDATE registrations
                SET tracking_secret = ?
                WHERE id = ?
            """, (
                secrets.token_urlsafe(32),
                row["id"]
            ))

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_registrations_tracking_secret
            ON registrations(tracking_secret)
        """)

        conn.commit()

    finally:
        conn.close()


# ==========================================
# SECURITY HELPERS
# ==========================================

def staff_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):
        if not session.get("staff_logged_in"):
            return redirect(
                url_for("staff_login")
            )

        return function(*args, **kwargs)

    return decorated_function


def get_secure_registration(
    conn, token, tracking_secret
):
    """
    Check the public token AND its private secret.

    Knowing QL0001 alone is not sufficient
    to view or modify its tracking information.
    """

    if (
        not tracking_secret
        or len(tracking_secret) > 128
    ):
        return None

    registration = conn.execute("""
        SELECT *
        FROM registrations
        WHERE token = ?
    """, (token,)).fetchone()

    if registration is None:
        return None

    saved_secret = (
        registration["tracking_secret"] or ""
    )

    if not hmac.compare_digest(
        saved_secret,
        tracking_secret
    ):
        return None

    return registration


def tracking_not_found():
    return jsonify({
        "error": "Tracking link not found."
    }), 404


# ==========================================
# PUSH NOTIFICATION HELPER
# ==========================================

def send_push_notification(
    token,
    subscription_json,
    title,
    body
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
                "body": body,
                "url": "/"
            }),
            vapid_private_key=VAPID_PRIVATE_KEY,
            vapid_claims={
                "sub": VAPID_EMAIL
            },
            timeout=10
        )

        print(
            f"Push notification accepted for {token}"
        )

        return True

    except WebPushException as error:
        print(
            f"Push notification failed for {token}: "
            f"{error}"
        )

        if (
            error.response is not None
            and error.response.status_code
            in (404, 410)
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

    except Exception as error:
        print(
            f"Notification error for {token}: "
            f"{error}"
        )
        return False


# ==========================================
# FIRST THREE POSITION NOTIFICATIONS
# ==========================================

def notify_queue_stage(meal):
    """
    Position 1: Collect your food.
    Position 2: You are next.
    Position 3: Your turn is near.

    Each stage is sent once per token.
    """

    conn = get_connection()

    try:
        candidates = conn.execute("""
            SELECT
                r.token,
                p.subscription_json,

                (
                    SELECT COUNT(*)
                    FROM registrations AS ahead

                    WHERE ahead.status = 'Waiting'
                      AND ahead.meal = r.meal

                      AND (
                          (
                              ahead.category = 'Teacher'
                              AND r.category = 'Student'
                          )

                          OR

                          (
                              ahead.category = r.category
                              AND ahead.id < r.id
                          )
                      )
                ) AS people_ahead

            FROM registrations AS r

            JOIN push_subscriptions AS p
                ON p.token = r.token

            WHERE r.status = 'Waiting'
              AND r.meal = ?
        """, (meal,)).fetchall()

    finally:
        conn.close()

    messages = {
        0: (
            "position_1",
            "QueueLess - Collect Your Food!",
            "It's your turn! Please come to "
            "the counter and collect your food."
        ),

        1: (
            "position_2",
            "QueueLess - You Are Next!",
            "You are next! Please be ready."
        ),

        2: (
            "position_3",
            "QueueLess - Your Turn Is Near!",
            "Your turn is near! Please get ready."
        )
    }

    for person in candidates:
        message = messages.get(
            person["people_ahead"]
        )

        if message is None:
            continue

        alert_type, title, body = message
        token = person["token"]

        check_conn = get_connection()

        try:
            already_sent = check_conn.execute("""
                SELECT 1
                FROM queue_stage_alerts
                WHERE token = ?
                  AND alert_type = ?
            """, (
                token,
                alert_type
            )).fetchone()

        finally:
            check_conn.close()

        if already_sent:
            continue

        success = send_push_notification(
            token=token,
            subscription_json=(
                person["subscription_json"]
            ),
            title=title,
            body=body
        )

        if success:
            save_conn = get_connection()

            try:
                save_conn.execute("""
                    INSERT OR IGNORE
                    INTO queue_stage_alerts
                    (token, alert_type, sent_at)
                    VALUES (?, ?, ?)
                """, (
                    token,
                    alert_type,
                    datetime.now().isoformat(
                        timespec="seconds"
                    )
                ))

                save_conn.commit()

            finally:
                save_conn.close()


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")
# ==========================================
# DYNAMIC QR CODE FOR REGISTRATION
# ==========================================

@app.route("/registration-qr")
def registration_qr():
    registration_url = url_for(
        "register",
        _external=True
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4
    )

    qr.add_data(registration_url)
    qr.make(fit=True)

    image = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    image_buffer = io.BytesIO()
    image.save(image_buffer, format="PNG")
    image_buffer.seek(0)

    response = send_file(
        image_buffer,
        mimetype="image/png"
    )

    response.headers["Cache-Control"] = "no-store"

    return response

# ==========================================
# REGISTRATION
# ==========================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
@limiter.limit(
    "10 per minute",
    methods=["POST"]
)
def register():

    if request.method == "POST":
        name = request.form.get(
            "name", ""
        ).strip()

        category = request.form.get(
            "category", ""
        )

        meal = request.form.get(
            "meal", ""
        )

        teacher_code = request.form.get(
            "teacher_code", ""
        )

        if not name or len(name) > 100:
            return (
                "Enter a name of up to 100 characters.",
                400
            )

        if category not in (
            "Student",
            "Teacher"
        ):
            return "Invalid category.", 400

        if meal not in (
            "Breakfast",
            "Lunch",
            "Dinner"
        ):
            return "Invalid meal selection.", 400

        if category == "Teacher":
            if not hmac.compare_digest(
                teacher_code,
                TEACHER_CODE
            ):
                return (
                    "Invalid teacher verification code.",
                    403
                )

        tracking_secret = (
            secrets.token_urlsafe(32)
        )

        conn = get_connection()

        try:
            cursor = conn.cursor()

            cursor.execute("""
                INSERT INTO registrations
                (name, category, meal, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                name,
                category,
                meal,
                datetime.now().isoformat(
                    timespec="seconds"
                )
            ))

            registration_id = (
                cursor.lastrowid
            )

            token = (
                f"QL{registration_id:04d}"
            )

            cursor.execute("""
                UPDATE registrations
                SET token = ?,
                    tracking_secret = ?
                WHERE id = ?
            """, (
                token,
                tracking_secret,
                registration_id
            ))

            conn.commit()

        finally:
            conn.close()

        notify_queue_stage(meal)

        return redirect(
            url_for(
                "track_token",
                token=token,
                tracking_secret=tracking_secret
            ),
            code=303
        )

    return render_template(
        "register.html"
    )


# ==========================================
# SECURE PERSONAL TRACKING PAGE
# ==========================================

@app.route(
    "/track/<token>/<tracking_secret>"
)
def track_token(
    token,
    tracking_secret
):
    conn = get_connection()

    try:
        registration = (
            get_secure_registration(
                conn,
                token,
                tracking_secret
            )
        )

    finally:
        conn.close()

    if registration is None:
        return "Tracking link not found.", 404

    response = app.make_response(
        render_template(
            "register.html",
            token=registration["token"],
            name=registration["name"],
            tracking_secret=tracking_secret
        )
    )

    response.headers["Cache-Control"] = (
        "no-store"
    )

    response.headers["Referrer-Policy"] = (
        "no-referrer"
    )

    return response


# ==========================================
# OLD UNSAFE TRACKING LINK
# ==========================================

@app.route("/track/<token>")
def old_tracking_link(token):
    return (
        "This tracking link is outdated. "
        "Please use your new secure tracking link.",
        404
    )


# ==========================================
# SECURE TOKEN STATUS API
# ==========================================

@app.route(
    "/token-status/<token>/<tracking_secret>"
)
def token_status(
    token,
    tracking_secret
):
    conn = get_connection()

    try:
        registration = (
            get_secure_registration(
                conn,
                token,
                tracking_secret
            )
        )

        if registration is None:
            return tracking_not_found()

        status = registration["status"]

    finally:
        conn.close()

    response = jsonify({
        "status": status
    })

    response.headers["Cache-Control"] = (
        "no-store"
    )

    return response


# ==========================================
# SECURE LIVE QUEUE POSITION API
# ==========================================

@app.route(
    "/queue-position/<token>/<tracking_secret>"
)
def queue_position(
    token,
    tracking_secret
):
    conn = get_connection()

    try:
        registration = (
            get_secure_registration(
                conn,
                token,
                tracking_secret
            )
        )

        if registration is None:
            return tracking_not_found()

        if registration["status"] == "Completed":
            return jsonify({
                "token": token,
                "status": "Completed",
                "people_ahead": 0,
                "position": 0
            })

        people_ahead = conn.execute("""
            SELECT COUNT(*)
            FROM registrations

            WHERE status = 'Waiting'
              AND meal = ?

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
            registration["meal"],
            registration["category"],
            registration["category"],
            registration["id"]
        )).fetchone()[0]

    finally:
        conn.close()

    response = jsonify({
        "token": token,
        "status": "Waiting",
        "people_ahead": people_ahead,
        "position": people_ahead + 1
    })

    response.headers["Cache-Control"] = (
        "no-store"
    )

    return response


# ==========================================
# VAPID PUBLIC KEY
# ==========================================

@app.route("/vapid-public-key")
def vapid_public_key():
    return jsonify({
        "publicKey": VAPID_PUBLIC_KEY
    })


# ==========================================
# SECURE PUSH SUBSCRIPTION
# ==========================================

@app.route(
    "/subscribe/<token>/<tracking_secret>",
    methods=["POST"]
)
@limiter.limit("10 per minute")
def subscribe(
    token,
    tracking_secret
):
    subscription = request.get_json(
        silent=True
    )

    if not isinstance(
        subscription,
        dict
    ):
        return jsonify({
            "error": "Invalid subscription data"
        }), 400

    endpoint = subscription.get(
        "endpoint"
    )

    keys = subscription.get("keys")

    if (
        not isinstance(endpoint, str)
        or not endpoint.startswith("https://")
        or len(endpoint) > 2048
    ):
        return jsonify({
            "error": "Invalid subscription endpoint"
        }), 400

    if not isinstance(keys, dict):
        return jsonify({
            "error": "Subscription keys are missing"
        }), 400

    if (
        not isinstance(keys.get("p256dh"), str)
        or not isinstance(keys.get("auth"), str)
        or not keys["p256dh"]
        or not keys["auth"]
    ):
        return jsonify({
            "error": "Incomplete subscription keys"
        }), 400

    conn = get_connection()

    try:
        registration = (
            get_secure_registration(
                conn,
                token,
                tracking_secret
            )
        )

        if registration is None:
            return tracking_not_found()

        meal = registration["meal"]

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

    notify_queue_stage(meal)

    return jsonify({
        "message":
            "Push subscription saved successfully"
    })


# ==========================================
# STAFF LOGIN
# ==========================================

@app.route(
    "/staff-login",
    methods=["GET", "POST"]
)
@limiter.limit(
    "5 per minute",
    methods=["POST"]
)
def staff_login():

    if session.get(
        "staff_logged_in"
    ):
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

            session["staff_logged_in"] = (
                True
            )

            return redirect(
                url_for("dashboard")
            )

        else:
            error = (
                "Incorrect staff password."
            )

    return render_template(
        "staff_login.html",
        error=error
    )


# ==========================================
# STAFF LOGOUT
# ==========================================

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


# ==========================================
# STAFF DASHBOARD
# ==========================================

@app.route("/dashboard")
@staff_required
def dashboard():

    conn = get_connection()

    try:
        registrations = conn.execute("""
            SELECT *
            FROM registrations

            ORDER BY
                CASE
                    WHEN category = 'Teacher'
                    THEN 0
                    ELSE 1
                END,
                id ASC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "dashboard.html",
        registrations=registrations
    )


# ==========================================
# COMPLETE TOKEN
# ==========================================

@app.route(
    "/complete/<int:registration_id>",
    methods=["POST"]
)
@staff_required
def complete(registration_id):

    conn = get_connection()

    try:
        cursor = conn.cursor()

        result = cursor.execute("""
            SELECT
                r.token,
                r.meal,
                p.subscription_json

            FROM registrations AS r

            LEFT JOIN push_subscriptions AS p
                ON r.token = p.token

            WHERE r.id = ?
        """, (
            registration_id,
        )).fetchone()

        if result is None:
            return (
                "Registration not found.",
                404
            )

        token = result["token"]
        meal = result["meal"]

        subscription_json = (
            result["subscription_json"]
        )

        cursor.execute("""
            UPDATE registrations
            SET status = 'Completed'
            WHERE id = ?
              AND status = 'Waiting'
        """, (
            registration_id,
        ))

        was_updated = (
            cursor.rowcount > 0
        )

        conn.commit()

    finally:
        conn.close()

    if not was_updated:
        return redirect(
            url_for("dashboard")
        )

    if subscription_json:
        send_push_notification(
            token=token,
            subscription_json=(
                subscription_json
            ),
            title=(
                "QueueLess - You Have Been Served!"
            ),
            body=(
                f"Token {token}: You have been served. "
                "Thank you for using QueueLess!"
            )
        )

    notify_queue_stage(meal)

    return redirect(
        url_for("dashboard")
    )


# ==========================================
# SERVICE WORKER
# ==========================================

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


# ==========================================
# INITIALIZE DATABASE
# ==========================================

create_table()


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(
        debug=False,
        host="127.0.0.1",
        port=5000
    )
