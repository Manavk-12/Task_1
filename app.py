import os
import sqlite3
import secrets
import hashlib
import hmac
import time
from functools import wraps

from flask import (
    Flask, render_template, request,
    jsonify, redirect, url_for, session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
import csv
from io import StringIO, BytesIO
from openpyxl import load_workbook
from flask import Flask, render_template, request, jsonify
from email_validator import validate_email, EmailNotValidError

from services.email_service import (
    get_gmail_service,
    send_single_email
)

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Please configure the SECRET_KEY environment variable.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "true",
    PERMANENT_SESSION_LIFETIME=3600
)

DATABASE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "auth.db"
)

# ==========================================
# USER DATABASE
# ==========================================

def get_db():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection




def init_database():

    connection = get_db()

    # Create or preserve existing users
    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER NOT NULL DEFAULT 1
        )
    """)

    # Check existing users table columns
    columns = connection.execute(
        "PRAGMA table_info(users)"
    ).fetchall()

    column_names = [column["name"] for column in columns]

    # Add email column to existing database
    if "email" not in column_names:
        connection.execute(
            "ALTER TABLE users ADD COLUMN email TEXT"
        )
    # Create login attempt tracking table
    connection.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0
        )
    """)
    # Create OTP table
    connection.execute("""
        CREATE TABLE IF NOT EXISTS email_otps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            otp_hash TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            used INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    # Create sent emails history table
    connection.execute("""
        CREATE TABLE IF NOT EXISTS sent_emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            recipient TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Sent',
            message_id TEXT,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    connection.commit()
    connection.close()


# Initialize database when application starts
init_database()


def hash_otp(email, otp):

    message = f"{email.lower()}:{otp}"

    return hmac.new(
        app.secret_key.encode(),
        message.encode(),
        hashlib.sha256
    ).hexdigest()


def send_otp_email(email, otp):

    service = get_gmail_service()

    subject = "MailFlow Login Verification Code"

    body = f"""
Hello,

Your MailFlow verification code is:

{otp}

This code expires in 5 minutes.

If you did not request this code, please ignore this email.

Regards,
MailFlow Team
"""

    send_single_email(
        service,
        email,
        subject,
        body
    )

# ==========================================
# INITIAL ADMINISTRATOR
# ==========================================

def create_initial_admin():

    username = os.environ.get("ADMIN_USERNAME")
    password = os.environ.get("ADMIN_PASSWORD")

    if not username or not password:
        return

    connection = get_db()

    existing = connection.execute(
        "SELECT id FROM users WHERE username = ?",
        (username.strip().lower(),)
    ).fetchone()

    if not existing:

        connection.execute("""
            INSERT INTO users (
                username,
                password_hash,
                role
            )
            VALUES (?, ?, 'admin')
        """, (
            username.strip().lower(),
            generate_password_hash(password)
        ))

        connection.commit()

    connection.close()


create_initial_admin()

# ==========================================
# LOGIN AND ADMIN SECURITY
# ==========================================

def get_current_user():

    user_id = session.get("user_id")

    if not user_id:
        return None

    connection = get_db()

    try:
        user = connection.execute("""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not user or not user["is_active"]:
            return None

        return user

    finally:
        connection.close()


def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        user = get_current_user()

        if not user:
            session.clear()
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        user = get_current_user()

        if not user:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "admin":
            return "Access denied. Administrator only.", 403

        return function(*args, **kwargs)

    return wrapper


def process_recipients(raw_text):

    emails = []
    invalid_emails = []
    seen = set()

    raw_emails = (
        raw_text.replace(",", "\n")
        .replace(";", "\n")
        .splitlines()
    )

    for item in raw_emails:

        email = item.strip()

        if not email:
            continue

        try:
            result = validate_email(
                email,
                check_deliverability=False
            )

            normalized = result.normalized.lower()

            if normalized not in seen:
                seen.add(normalized)
                emails.append(normalized)

        except EmailNotValidError:
            invalid_emails.append(email)

    return emails, invalid_emails


# ==========================================
# FORGOT PASSWORD - EMAIL OTP LOGIN
# ==========================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "GET":
        return render_template("forgot_password.html")

    email = request.form.get("email", "").strip().lower()

    if not email:
        return render_template(
            "forgot_password.html",
            message="Please enter your registered email address."
        )

    connection = get_db()

    user = connection.execute("""
        SELECT id, email
        FROM users
        WHERE email = ? AND is_active = 1
    """, (email,)).fetchone()

    # Always invalidate previous OTPs for this account.
    if user:
        connection.execute("""
            UPDATE email_otps
            SET used = 1
            WHERE user_id = ? AND used = 0
        """, (user["id"],))

    connection.commit()
    connection.close()

    # Do not reveal whether an email is registered.
    if user:

        otp = f"{secrets.randbelow(1000000):06d}"

        connection = get_db()

        connection.execute("""
            INSERT INTO email_otps (
                user_id,
                otp_hash,
                expires_at
            )
            VALUES (?, ?, ?)
        """, (
            user["id"],
            hash_otp(email, otp),
            int(time.time()) + 300
        ))

        connection.commit()
        connection.close()

        try:
            send_otp_email(email, otp)

            session["otp_email"] = email

        except Exception:
            app.logger.exception("OTP email sending failed")

            connection = get_db()

            connection.execute("""
                UPDATE email_otps
                SET used = 1
                WHERE user_id = ? AND used = 0
            """, (user["id"],))

            connection.commit()
            connection.close()

    else:
        session.pop("otp_email", None)

    return render_template(
        "verify_code.html",
        message="If this email is registered, a verification code has been sent."
    )


@app.route("/verify-code", methods=["GET", "POST"])
def verify_code():

    if request.method == "GET":

        if "otp_email" not in session:
            return redirect(url_for("forgot_password"))

        return render_template("verify_code.html")

    email = session.get("otp_email")

    otp = request.form.get("otp", "").strip()

    if not email or not otp.isdigit() or len(otp) != 6:
        return render_template(
            "verify_code.html",
            error="Please enter a valid six-digit code."
        )

    connection = get_db()

    user = connection.execute("""
        SELECT id, username, email, role
        FROM users
        WHERE email = ? AND is_active = 1
    """, (email,)).fetchone()

    if not user:
        connection.close()

        return render_template(
            "verify_code.html",
            error="Invalid or expired verification code."
        )

    record = connection.execute("""
        SELECT *
        FROM email_otps
        WHERE user_id = ?
          AND used = 0
        ORDER BY id DESC
        LIMIT 1
    """, (user["id"],)).fetchone()

    if not record:
        connection.close()

        return render_template(
            "verify_code.html",
            error="Invalid or expired verification code."
        )

    if record["expires_at"] < int(time.time()) or record["attempts"] >= 5:

        connection.execute("""
            UPDATE email_otps SET used = 1 WHERE id = ?
        """, (record["id"],))

        connection.commit()
        connection.close()

        return render_template(
            "verify_code.html",
            error="Your code has expired. Please request a new one."
        )

    submitted_hash = hash_otp(email, otp)

    if not hmac.compare_digest(
        submitted_hash,
        record["otp_hash"]
    ):

        connection.execute("""
            UPDATE email_otps
            SET attempts = attempts + 1
            WHERE id = ?
        """, (record["id"],))

        connection.commit()
        connection.close()

        return render_template(
            "verify_code.html",
            error="Incorrect verification code."
        )

    connection.execute("""
        UPDATE email_otps
        SET used = 1
        WHERE id = ?
    """, (record["id"],))

    connection.commit()
    connection.close()

    session.clear()

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session.permanent = True

    return redirect(url_for("home"))

# ==========================================
# LOGIN BRUTE-FORCE PROTECTION
# ==========================================

LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCK_SECONDS = 15 * 60


def get_login_lockout(username):

    connection = get_db()

    try:
        record = connection.execute("""
            SELECT failed_attempts, locked_until
            FROM login_attempts
            WHERE username = ?
        """, (username,)).fetchone()

        if record and record["locked_until"] > int(time.time()):
            return record["locked_until"]

        return 0

    finally:
        connection.close()


def record_failed_login(username):

    now = int(time.time())

    connection = get_db()

    try:
        connection.execute("BEGIN IMMEDIATE")

        record = connection.execute("""
            SELECT failed_attempts, locked_until
            FROM login_attempts
            WHERE username = ?
        """, (username,)).fetchone()

        if record and record["locked_until"] > now:
            connection.commit()
            return record["locked_until"]

        attempts = 1

        if record and record["locked_until"] == 0:
            attempts = record["failed_attempts"] + 1

        locked_until = 0

        if attempts >= LOGIN_MAX_ATTEMPTS:
            locked_until = now + LOGIN_LOCK_SECONDS

        connection.execute("""
            INSERT INTO login_attempts (
                username, failed_attempts, locked_until
            )
            VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                failed_attempts = excluded.failed_attempts,
                locked_until = excluded.locked_until
        """, (username, attempts, locked_until))

        connection.commit()

        return locked_until

    finally:
        connection.close()

# ==========================================
# LOGIN AND LOGOUT
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":

        if "user_id" in session:
            return redirect(url_for("home"))

        return render_template("login.html")

    username = request.form.get(
        "username", ""
    ).strip().lower()[:254]

    password = request.form.get("password", "")

    locked_until = get_login_lockout(username)

    if locked_until:
        return render_template(
            "login.html",
            error="Too many failed login attempts. Please try again in 15 minutes."
        )

    connection = get_db()

    user = connection.execute("""
        SELECT * FROM users
        WHERE username = ? AND is_active = 1
    """, (username,)).fetchone()

    connection.close()

    if user and check_password_hash(
        user["password_hash"], password
    ):

        connection = get_db()

        try:
            connection.execute("""
                DELETE FROM login_attempts
                WHERE username = ?
            """, (username,))

            connection.commit()

        finally:
            connection.close()

        session.clear()

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        session.permanent = True

        return redirect(url_for("home"))
    record_failed_login(username)

    return render_template(
        "login.html",
        error="Invalid username or password."
    )


@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))

@app.route("/")
@login_required
def home():

    return render_template("index.html")


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def manage_users():

    connection = get_db()

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if not username or not email or not password:
            connection.close()
            return render_template(
                "admin.html",
                error="All fields are required."
            )

        try:
            email = validate_email(
                email,
                check_deliverability=False
            ).normalized.lower()

        except EmailNotValidError:
            connection.close()
            return render_template(
                "admin.html",
                error="Please enter a valid email address."
            )

        if len(password) < 12:
            connection.close()
            return render_template(
                "admin.html",
                error="Password must be at least 12 characters."
            )

        try:
            connection.execute("""
                INSERT INTO users (
                    username,
                    email,
                    password_hash,
                    role
                )
                VALUES (?, ?, ?, 'user')
            """, (
                username,
                email,
                generate_password_hash(password)
            ))

            connection.commit()

            connection.close()

            return redirect(url_for("manage_users"))

        except sqlite3.IntegrityError:
            connection.close()
            return render_template(
                "admin.html",
                error="Username or email already exists."
            )

    users = connection.execute("""
        SELECT id, username, email, role, is_active, created_at
        FROM users
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return render_template(
        "admin.html",
        users=users
    )

@app.route("/validate", methods=["POST"])
@login_required
def validate_recipients():

    data = request.get_json(silent=True) or {}

    raw_text = data.get("recipients", "")

    if not raw_text.strip():
        return jsonify({
            "success": False,
            "message": "Please enter email addresses."
        }), 400

    valid, invalid = process_recipients(raw_text)

    return jsonify({
        "success": True,
        "valid": valid,
        "invalid": invalid,
        "valid_count": len(valid),
        "invalid_count": len(invalid)
    })


@app.route("/upload_recipients", methods=["POST"])
@login_required
def upload_recipients():

    if "file" not in request.files:
        return jsonify({"message": "Please select a file."}), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({"message": "No file selected."}), 400

    filename = file.filename.lower()

    try:
        if filename.endswith(".csv"):
            content = file.read().decode("utf-8-sig")
            reader = csv.reader(StringIO(content))
            rows = list(reader)

        elif filename.endswith(".xlsx"):
            workbook = load_workbook(
                BytesIO(file.read()),
                read_only=True,
                data_only=True
            )
            sheet = workbook.active
            rows = list(sheet.iter_rows(values_only=True))
            workbook.close()

        else:
            return jsonify({
                "message": "Only CSV and XLSX files are supported."
            }), 400

        if not rows:
            return jsonify({"message": "The uploaded file is empty."}), 400

        # Use the Email column if present; otherwise use the first column.
        first_row = rows[0]
        email_column = next(
            (
                index for index, value in enumerate(first_row)
                if str(value or "").strip().lower() in
                ("email", "email address", "email id")
            ),
            None
        )

        if email_column is None:
            email_column = 0
            data_rows = rows
        else:
            data_rows = rows[1:]

        recipients = []

        for row in data_rows:
            if len(row) > email_column:
                value = row[email_column]

                if value is not None:
                    email = str(value).strip()

                    if email:
                        recipients.append(email)

            if len(recipients) > 1000:
                return jsonify({
                    "message": "Maximum 1000 email addresses per upload."
                }), 400

        if not recipients:
            return jsonify({
                "message": "No email addresses found in the file."
            }), 400

        return jsonify({
            "success": True,
            "recipients": recipients,
            "count": len(recipients),
            "message": "Recipients uploaded successfully."
        })

    except Exception:
        app.logger.exception("Recipient file upload failed")
        return jsonify({
            "message": "Unable to read the file. Please check its format."
        }), 400

@app.route("/send", methods=["POST"])
@login_required
def send_emails():
    
    data = request.get_json(silent=True) or {}

    raw_text = data.get("recipients", "")
    subject = data.get("subject", "").strip()
    body = data.get("message", "").strip()

    if not raw_text.strip() or not subject or not body:
        return jsonify({
            "success": False,
            "message": "Recipients, subject and message are required."
        }), 400

    recipients, invalid = process_recipients(raw_text)

    if invalid:
        return jsonify({
            "success": False,
            "message": "Please correct invalid email addresses before sending.",
            "invalid": invalid
        }), 400

    if not recipients:
        return jsonify({
            "success": False,
            "message": "No valid recipients found."
        }), 400

    # Initial safety limit for testing
    if len(recipients) > 25:
        return jsonify({
            "success": False,
            "message": "Maximum 25 recipients per request during initial testing."
        }), 400

    try:
        service = get_gmail_service()

    except Exception:
        app.logger.exception("Gmail authentication failed")

        return jsonify({
            "success": False,
            "message": "Gmail authentication failed. Check your OAuth setup."
        }), 500

    results = []

    for recipient in recipients:

        try:
            message_id = send_single_email(
                service,
                recipient,
                subject,
                body
            )

            # Save successfully sent email in user's history
            try:
                connection = get_db()

                connection.execute("""
                    INSERT INTO sent_emails (
                        user_id,
                        recipient,
                        subject,
                        body,
                        status,
                        message_id
                    )
                    VALUES (?, ?, ?, ?, 'Sent', ?)
                """, (
                    session["user_id"],
                    recipient,
                    subject,
                    body,
                    message_id
                ))

                connection.commit()
                connection.close()

            except Exception as history_error:
                print("Sent email history save failed:", history_error)
                try:
                    connection.close()
                except:
                    pass

            results.append({
                "email": recipient,
                "status": "Sent",
                "message_id": message_id
            })

        except Exception:
            app.logger.exception(
                "Email sending failed for %s", recipient
            )

            results.append({
                "email": recipient,
                "status": "Failed"
            })

    sent_count = sum(
        item["status"] == "Sent" for item in results
    )

    return jsonify({
        "success": sent_count == len(recipients),
        "sent_count": sent_count,
        "failed_count": len(recipients) - sent_count,
        "results": results
    })


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():

    error = None
    success = None

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if len(username) < 3:
            error = "Username must contain at least 3 characters."

        elif len(password) < 12:
            error = "Password must contain at least 12 characters."

        else:
            connection = get_db()

            try:
                connection.execute("""
                    INSERT INTO users (
                        username,
                        email,
                        password_hash,
                        role,
                        is_active,
                        created_at
                    )
                    VALUES (?, ?, ?, 'user', 1, CURRENT_TIMESTAMP)
                """, (
                    username,
                    email,
                    generate_password_hash(password)
                ))

                connection.commit()

                return redirect(url_for("admin"))

            except sqlite3.IntegrityError:
                error = "Username or email already exists."

            finally:
                connection.close()

    connection = get_db()

    try:
        users = connection.execute("""
            SELECT id, username, email, role, is_active, created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "admin.html",
        users=users,
        error=error,
        success=success
    )

# ==========================================
# EDIT USER
# ==========================================

@app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_user(user_id):

    connection = get_db()

    try:
        user = connection.execute("""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not user:
            return redirect(url_for("admin"))

        if request.method == "POST":

            username = request.form.get(
                "username", ""
            ).strip().lower()

            email = request.form.get(
                "email", ""
            ).strip().lower()

            password = request.form.get("password", "")

            role = request.form.get("role", "user")

            is_active = 1 if request.form.get("is_active") == "on" else 0

            if len(username) < 3:
                error = "Username must contain at least 3 characters."

            elif role not in ("user", "admin"):
                error = "Invalid user role."

            elif password and len(password) < 12:
                error = "Password must contain at least 12 characters."

            else:
                try:
                    email = validate_email(
                        email,
                        check_deliverability=False
                    ).normalized.lower()

                    active_admins = connection.execute("""
                        SELECT COUNT(*) AS total
                        FROM users
                        WHERE role = 'admin' AND is_active = 1
                    """).fetchone()["total"]

                    removing_admin = (
                        user["role"] == "admin"
                        and user["is_active"]
                        and (role != "admin" or not is_active)
                    )

                    if removing_admin and active_admins <= 1:
                        error = "You cannot deactivate or demote the last active administrator."

                    else:
                        if password:
                            connection.execute("""
                                UPDATE users
                                SET username = ?,
                                    email = ?,
                                    password_hash = ?,
                                    role = ?,
                                    is_active = ?
                                WHERE id = ?
                            """, (
                                username,
                                email,
                                generate_password_hash(password),
                                role,
                                is_active,
                                user_id
                            ))
                        else:
                            connection.execute("""
                                UPDATE users
                                SET username = ?,
                                    email = ?,
                                    role = ?,
                                    is_active = ?
                                WHERE id = ?
                            """, (
                                username,
                                email,
                                role,
                                is_active,
                                user_id
                            ))

                        connection.commit()
                        return redirect(url_for("admin"))

                except EmailNotValidError:
                    error = "Please enter a valid email address."

                except sqlite3.IntegrityError:
                    error = "Username or email already exists."

            return render_template(
                "edit_user.html",
                user=user,
                error=error
            )

        return render_template(
            "edit_user.html",
            user=user
        )

    finally:
        connection.close()


# ==========================================
# DELETE USER
# ==========================================

@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):

    current_user_id = session.get("user_id")

    if current_user_id == user_id:
        return redirect(url_for("admin"))

    connection = get_db()

    try:
        user = connection.execute("""
            SELECT id, username, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not user:
            return redirect(url_for("admin"))

        if user["role"] == "admin" and user["is_active"]:

            active_admins = connection.execute("""
                SELECT COUNT(*) AS total
                FROM users
                WHERE role = 'admin' AND is_active = 1
            """).fetchone()["total"]

            if active_admins <= 1:
                return redirect(url_for("admin"))

        connection.execute("""
            DELETE FROM email_otps
            WHERE user_id = ?
        """, (user_id,))

        connection.execute("""
            DELETE FROM login_attempts
            WHERE username = ?
        """, (user["username"],))

        connection.execute("""
            DELETE FROM users
            WHERE id = ?
        """, (user_id,))

        connection.commit()

    finally:
        connection.close()

    return redirect(url_for("admin"))

@app.route("/sent")
@login_required
def sent_emails():

    connection = get_db()

    emails = connection.execute("""
        SELECT
            id,
            recipient,
            subject,
            body,
            status,
            message_id,
            sent_at
        FROM sent_emails
        WHERE user_id = ?
        ORDER BY sent_at DESC, id DESC
    """, (session["user_id"],)).fetchall()

    connection.close()

    return render_template("sent.html", emails=emails)
if __name__ == "__main__":
    app.run(debug=True)
