import csv
import io
import json
import os
import random
import sys
from functools import wraps
from typing import Any, Dict, Optional

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from geopy.geocoders import Nominatim
from werkzeug.security import check_password_hash, generate_password_hash

# Ensure Backend modules import cleanly whether run from repo root or Backend/
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from config import Config
from db import (
    get_db,
    init_db,
    log_audit,
    record_verification_transaction,
    utc_now_iso,
)
from fraud_engine import generate_valid_aadhaar, verhoeff_validate
from validators import (
    clean_digits,
    format_aadhaar,
    mask_aadhaar,
    sanitize_csv_cell,
    validate_registration,
    validate_submission,
)

FRONTEND_DIR = os.path.abspath(os.path.join(BACKEND_DIR, "..", "Frontend"))
STATIC_DIR = os.path.join(FRONTEND_DIR, "static")


def create_app(sqlite_path: Optional[str] = None, seed_demo: Optional[bool] = None) -> Flask:
    app = Flask(__name__, template_folder=FRONTEND_DIR, static_folder=STATIC_DIR)
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB max upload for batch CSV
    app.config["CUSTOM_SQLITE_PATH"] = sqlite_path

    # Initialize database schema & seed demo data if empty
    init_db(sqlite_path=sqlite_path, seed=seed_demo)

    geolocator = Nominatim(user_agent="aadhaar_shield_fraud_system")

    def open_db():
        return get_db(sqlite_path=app.config.get("CUSTOM_SQLITE_PATH"))

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("admin_id"):
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required"}), 401
                flash("Please sign in to access the AadhaarShield console.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    def get_client_ip() -> str:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.remote_addr or "127.0.0.1"

    def resolve_location(lat: Optional[float], lon: Optional[float], fallback_city: str = "") -> str:
        if fallback_city:
            return fallback_city.strip()
        if lat is not None and lon is not None and Config.ENABLE_EXTERNAL_GEOCODE:
            try:
                loc = geolocator.reverse(f"{lat}, {lon}", timeout=Config.GEO_TIMEOUT_SECONDS)
                if loc:
                    address = loc.raw.get("address", {})
                    city = (
                        address.get("city")
                        or address.get("town")
                        or address.get("village")
                        or address.get("county")
                        or ""
                    )
                    state = address.get("state", "")
                    if city and state:
                        return f"{city}, {state}"
                    if state:
                        return state
                    if city:
                        return city
            except Exception:
                pass
        if lat is not None and lon is not None:
            return f"GPS ({lat:.3f}, {lon:.3f})"
        return "Unknown"

    def parse_reasons(raw_reasons: Any) -> list:
        if isinstance(raw_reasons, list):
            return raw_reasons
        try:
            return json.loads(raw_reasons or "[]")
        except Exception:
            return []

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @app.context_processor
    def inject_globals():
        open_alerts = 0
        backend_name = "sqlite"
        if session.get("admin_id"):
            db = open_db()
            try:
                backend_name = db.backend
                row = db.fetchone("SELECT COUNT(*) AS cnt FROM alerts WHERE alert_status IN ('Open', 'Investigating')")
                open_alerts = int(row["cnt"]) if row else 0
            except Exception:
                pass
            finally:
                db.close()
        return {
            "current_user": {
                "id": session.get("admin_id"),
                "username": session.get("username"),
                "full_name": session.get("full_name"),
                "role": session.get("role"),
            },
            "open_alerts_badge": open_alerts,
            "db_backend": backend_name,
        }

    # ------------------------------------------------------------------
    # Public Landing & Authentication
    # ------------------------------------------------------------------

    @app.route("/")
    def landing():
        db = open_db()
        try:
            total_row = db.fetchone("SELECT COUNT(*) AS cnt FROM users")
            fraud_row = db.fetchone("SELECT COUNT(*) AS cnt FROM users WHERE status != 'Safe'")
            alert_row = db.fetchone("SELECT COUNT(*) AS cnt FROM alerts WHERE alert_status = 'Open'")
            stats = {
                "total": int(total_row["cnt"]) if total_row else 0,
                "flagged": int(fraud_row["cnt"]) if fraud_row else 0,
                "open_alerts": int(alert_row["cnt"]) if alert_row else 0,
            }
        finally:
            db.close()
        return render_template("landing.html", stats=stats)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET" and session.get("admin_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            identifier = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            if not identifier or not password:
                flash("Please enter both username/email and password.", "danger")
                return render_template("login.html"), 400

            db = open_db()
            try:
                admin = db.fetchone(
                    "SELECT * FROM admins WHERE username = %s OR email = %s",
                    (identifier, identifier),
                )
                if admin and check_password_hash(admin["password_hash"], password):
                    session["admin_id"] = admin["id"]
                    session["username"] = admin["username"]
                    session["full_name"] = admin["full_name"]
                    session["role"] = admin["role"]
                    session.permanent = bool(request.form.get("remember"))
                    db.execute(
                        "UPDATE admins SET last_login = %s WHERE id = %s",
                        (utc_now_iso(), admin["id"]),
                    )
                    log_audit(db, admin["username"], "LOGIN", "Console", "Successful login", get_client_ip())
                    db.commit()

                    next_url = request.args.get("next") or request.form.get("next") or ""
                    if next_url.startswith("/") and not next_url.startswith("//"):
                        return redirect(next_url)
                    return redirect(url_for("dashboard"))

                flash("Invalid credentials. Please verify your username and password.", "danger")
                return render_template("login.html"), 401
            finally:
                db.close()

        return render_template("login.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html"), 400

            ok, err = validate_registration(full_name, username, email, password)
            if not ok:
                flash(err, "danger")
                return render_template("register.html"), 400

            db = open_db()
            try:
                existing = db.fetchone(
                    "SELECT id FROM admins WHERE username = %s OR email = %s",
                    (username, email),
                )
                if existing:
                    flash("An account with that username or email already exists.", "danger")
                    return render_template("register.html"), 409

                new_id = db.insert_returning_id(
                    """
                    INSERT INTO admins (full_name, username, email, password_hash, role, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (full_name, username, email, generate_password_hash(password), "analyst", utc_now_iso()),
                )
                log_audit(db, username, "REGISTER", f"Admin #{new_id}", "New analyst account created", get_client_ip())
                db.commit()
                flash("Account created successfully! Please sign in.", "success")
                return redirect(url_for("login"))
            finally:
                db.close()

        return render_template("register.html")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            new_password = request.form.get("new_password") or ""

            if len(new_password) < 6:
                flash("New password must be at least 6 characters.", "danger")
                return render_template("forgot_password.html"), 400

            db = open_db()
            try:
                admin = db.fetchone(
                    "SELECT id, username FROM admins WHERE username = %s AND email = %s",
                    (username, email),
                )
                if not admin:
                    flash("No matching account found for that username and email combination.", "danger")
                    return render_template("forgot_password.html"), 404

                db.execute(
                    "UPDATE admins SET password_hash = %s WHERE id = %s",
                    (generate_password_hash(new_password), admin["id"]),
                )
                log_audit(db, admin["username"], "PASSWORD_RESET", "Account", "Password updated", get_client_ip())
                db.commit()
                flash("Password reset successful. Sign in with your new password.", "success")
                return redirect(url_for("login"))
            finally:
                db.close()

        return render_template("forgot_password.html")

    @app.route("/logout")
    def logout():
        actor = session.get("username")
        if actor:
            db = open_db()
            try:
                log_audit(db, actor, "LOGOUT", "Console", "User signed out", get_client_ip())
                db.commit()
            finally:
                db.close()
        session.clear()
        flash("You have been signed out securely.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Verification Studio & Result Views
    # ------------------------------------------------------------------

    @app.route("/index")
    @app.route("/verify")
    @login_required
    def index():
        sample_prefix = f"{random.randint(4, 9)}{random.randint(1000000000, 9999999999)}"[:11]
        sample_valid_aadhaar = generate_valid_aadhaar(sample_prefix)
        return render_template(
            "index.html",
            active_page="home",
            sample_valid_aadhaar=sample_valid_aadhaar,
        )

    @app.route("/submit", methods=["POST"])
    @login_required
    def submit():
        name = request.form.get("name", "")
        aadhaar = request.form.get("aadhaar", "")
        mobile = request.form.get("mobile", "")
        email = request.form.get("email", "")
        address = request.form.get("address", "")
        manual_location = request.form.get("manual_location", "")

        ok, err, cleaned = validate_submission(name, aadhaar, mobile, email, address)
        if not ok:
            flash(err, "danger")
            return redirect(url_for("index"))

        lat_raw = request.form.get("latitude")
        lon_raw = request.form.get("longitude")
        try:
            latitude = float(lat_raw) if lat_raw not in (None, "") else None
            longitude = float(lon_raw) if lon_raw not in (None, "") else None
        except ValueError:
            latitude, longitude = None, None

        location_name = resolve_location(latitude, longitude, fallback_city=manual_location)
        ip_address = get_client_ip()
        actor = session.get("username", "Admin")

        db = open_db()
        try:
            result = record_verification_transaction(
                db=db,
                name=cleaned["name"],
                aadhaar=cleaned["aadhaar"],
                mobile=cleaned["mobile"],
                email=cleaned["email"],
                address=cleaned["address"],
                ip_address=ip_address,
                latitude=latitude,
                longitude=longitude,
                location_name=location_name,
                actor=actor,
            )
            db.commit()
            session["last_result_id"] = result["user_id"]
            return redirect(url_for("result_detail", user_id=result["user_id"]))
        finally:
            db.close()

    @app.route("/result")
    @login_required
    def result_latest():
        last_id = session.get("last_result_id")
        db = open_db()
        try:
            row = None
            if last_id:
                row = db.fetchone("SELECT * FROM users WHERE id = %s", (last_id,))
            if not row:
                row = db.fetchone("SELECT * FROM users ORDER BY id DESC LIMIT 1")
            if not row:
                return render_template("result.html", record=None, active_page="result")
            row["reasons"] = parse_reasons(row.get("risk_reasons"))
            row["formatted_aadhaar"] = format_aadhaar(row["aadhaar"])
            return render_template("result.html", record=row, active_page="result")
        finally:
            db.close()

    @app.route("/result/<int:user_id>")
    @login_required
    def result_detail(user_id: int):
        db = open_db()
        try:
            row = db.fetchone("SELECT * FROM users WHERE id = %s", (user_id,))
            if not row:
                flash("Verification record not found.", "warning")
                return redirect(url_for("dashboard"))
            session["last_result_id"] = user_id
            row["reasons"] = parse_reasons(row.get("risk_reasons"))
            row["formatted_aadhaar"] = format_aadhaar(row["aadhaar"])
            return render_template("result.html", record=row, active_page="result")
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Batch CSV Verification
    # ------------------------------------------------------------------

    @app.route("/batch-verify", methods=["GET", "POST"])
    @login_required
    def batch_verify():
        batch_results = None
        summary = None

        if request.method == "POST":
            csv_text = ""
            if request.form.get("use_sample") == "1":
                a1 = generate_valid_aadhaar("44112233445")
                a2 = generate_valid_aadhaar("66778899001")
                csv_text = (
                    "name,aadhaar,mobile,email,address,location\n"
                    f"Meera Krishnan,{a1},9811223344,meera@example.in,T Nagar Chennai,Chennai Tamil Nadu\n"
                    "Fake Sequence,123456789012,9999999999,fake@example.in,Unknown Sector,Delhi\n"
                    f"Arjun Reddy,{a2},9848012345,arjun@example.in,Jubilee Hills,Hyderabad Telangana\n"
                    "Invalid Mobile,777777777777,1234509876,bad@example.in,MG Road,Pune Maharashtra\n"
                )
            else:
                uploaded = request.files.get("csv_file")
                if not uploaded or not uploaded.filename:
                    flash("Please choose a CSV file to upload.", "danger")
                    return render_template("batch_verify.html", active_page="batch")
                try:
                    csv_text = uploaded.read().decode("utf-8-sig")
                except UnicodeDecodeError:
                    flash("Unable to decode file. Please upload a valid UTF-8 CSV.", "danger")
                    return render_template("batch_verify.html", active_page="batch")

            reader = csv.DictReader(io.StringIO(csv_text))
            if not reader.fieldnames:
                flash("CSV file is empty or missing header columns.", "danger")
                return render_template("batch_verify.html", active_page="batch")

            batch_results = []
            safe_cnt = 0
            suspicious_cnt = 0
            fraud_cnt = 0
            skipped_cnt = 0
            actor = session.get("username", "Admin")
            ip_address = get_client_ip()

            db = open_db()
            try:
                for idx, raw_row in enumerate(reader, start=1):
                    if idx > 100:
                        break
                    norm = {k.strip().lower(): (v or "").strip() for k, v in raw_row.items() if k}
                    ok, err, cleaned = validate_submission(
                        norm.get("name", ""),
                        norm.get("aadhaar", ""),
                        norm.get("mobile", ""),
                        norm.get("email", ""),
                        norm.get("address", ""),
                    )
                    if not ok:
                        skipped_cnt += 1
                        batch_results.append({
                            "row": idx,
                            "name": norm.get("name", "—"),
                            "masked_aadhaar": mask_aadhaar(norm.get("aadhaar", "")),
                            "status": "Invalid Input",
                            "risk_score": "-",
                            "detail": err,
                            "user_id": None,
                        })
                        continue

                    res = record_verification_transaction(
                        db=db,
                        name=cleaned["name"],
                        aadhaar=cleaned["aadhaar"],
                        mobile=cleaned["mobile"],
                        email=cleaned["email"],
                        address=cleaned["address"],
                        ip_address=ip_address,
                        latitude=None,
                        longitude=None,
                        location_name=norm.get("location") or "Batch Upload",
                        actor=actor,
                    )
                    if res["status"] == "Safe":
                        safe_cnt += 1
                    elif res["status"] == "Suspicious":
                        suspicious_cnt += 1
                    else:
                        fraud_cnt += 1

                    batch_results.append({
                        "row": idx,
                        "name": res["name"],
                        "masked_aadhaar": res["masked_aadhaar"],
                        "status": res["status"],
                        "risk_score": res["risk_score"],
                        "detail": res["reasons"][0]["title"] if res["reasons"] else "",
                        "user_id": res["user_id"],
                    })

                db.execute(
                    """
                    INSERT INTO reports (report_title, report_type, total_records, fraud_count, generated_by, generated_date, summary_json)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        f"Batch Scan ({len(batch_results)} rows)",
                        "Batch Scan",
                        len(batch_results),
                        fraud_cnt + suspicious_cnt,
                        actor,
                        utc_now_iso(),
                        json.dumps({"safe": safe_cnt, "suspicious": suspicious_cnt, "fraud": fraud_cnt, "skipped": skipped_cnt}),
                    ),
                )
                log_audit(db, actor, "BATCH_VERIFY", f"{len(batch_results)} rows", f"Fraud={fraud_cnt}, Safe={safe_cnt}", ip_address)
                db.commit()
            finally:
                db.close()

            summary = {
                "total": len(batch_results),
                "safe": safe_cnt,
                "suspicious": suspicious_cnt,
                "fraud": fraud_cnt,
                "skipped": skipped_cnt,
            }

        return render_template(
            "batch_verify.html",
            active_page="batch",
            batch_results=batch_results,
            summary=summary,
        )

    @app.route("/batch-sample-csv")
    @login_required
    def batch_sample_csv():
        a1 = generate_valid_aadhaar("44112233445")
        a2 = generate_valid_aadhaar("66778899001")
        content = (
            "name,aadhaar,mobile,email,address,location\n"
            f"Meera Krishnan,{a1},9811223344,meera@example.in,T Nagar Chennai,Chennai Tamil Nadu\n"
            "Test Anomaly,123456789012,9999999999,test@example.in,Sector 18,Noida Uttar Pradesh\n"
            f"Arjun Reddy,{a2},9848012345,arjun@example.in,Jubilee Hills,Hyderabad Telangana\n"
        )
        return Response(
            content,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=aadhaar_batch_template.csv"},
        )

    # ------------------------------------------------------------------
    # Admin Dashboard & Record Actions
    # ------------------------------------------------------------------

    @app.route("/dashboard")
    @login_required
    def dashboard():
        aadhaar_q = clean_digits(request.args.get("aadhaar", ""))
        name_q = (request.args.get("name") or "").strip()
        status_q = (request.args.get("status") or "").strip()
        risk_q = (request.args.get("risk_level") or "").strip()

        db = open_db()
        try:
            all_rows = db.fetchall("SELECT status, risk_score, verhoeff_valid FROM users")
            total_users = len(all_rows)
            safe_users = sum(1 for r in all_rows if r["status"] == "Safe")
            suspicious_users = sum(1 for r in all_rows if r["status"] == "Suspicious")
            fraud_users = sum(1 for r in all_rows if r["status"] == "Fraud")
            flagged_total = suspicious_users + fraud_users
            fraud_rate = round((flagged_total / total_users) * 100, 1) if total_users > 0 else 0.0
            avg_risk = round(sum(int(r["risk_score"]) for r in all_rows) / total_users, 1) if total_users > 0 else 0.0

            clauses = []
            params = []
            if aadhaar_q:
                clauses.append("aadhaar LIKE %s")
                params.append(f"%{aadhaar_q}%")
            if name_q:
                clauses.append("LOWER(name) LIKE LOWER(%s)")
                params.append(f"%{name_q}%")
            if status_q:
                clauses.append("status = %s")
                params.append(status_q)
            if risk_q:
                clauses.append("risk_level = %s")
                params.append(risk_q)

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            users = db.fetchall(
                f"SELECT * FROM users {where_sql} ORDER BY id DESC",
                tuple(params),
            )
            for u in users:
                u["reasons"] = parse_reasons(u.get("risk_reasons"))
                u["masked_aadhaar"] = u.get("masked_aadhaar") or mask_aadhaar(u["aadhaar"])
                u["formatted_aadhaar"] = format_aadhaar(u["aadhaar"])

            return render_template(
                "dashboard.html",
                users=users,
                total_users=total_users,
                safe_users=safe_users,
                suspicious_users=suspicious_users,
                fraud_users=fraud_users,
                flagged_total=flagged_total,
                fraud_rate=fraud_rate,
                avg_risk=avg_risk,
                filters={
                    "aadhaar": aadhaar_q,
                    "name": name_q,
                    "status": status_q,
                    "risk_level": risk_q,
                },
                active_page="dashboard",
            )
        finally:
            db.close()

    @app.route("/record/<int:user_id>/review", methods=["POST"])
    @login_required
    def review_record(user_id: int):
        new_review = (request.form.get("review_status") or "").strip()
        allowed = {"Verified", "Under Review", "Flagged", "Cleared"}
        if new_review not in allowed:
            flash("Invalid review status.", "danger")
            return redirect(url_for("dashboard"))

        db = open_db()
        try:
            db.execute("UPDATE users SET review_status = %s WHERE id = %s", (new_review, user_id))
            log_audit(db, session.get("username", "Admin"), "REVIEW_RECORD", f"User #{user_id}", f"Review status -> {new_review}", get_client_ip())
            db.commit()
            flash(f"Record #{user_id} marked as '{new_review}'.", "success")
            return redirect(request.referrer or url_for("dashboard"))
        finally:
            db.close()

    @app.route("/delete/<int:user_id>", methods=["POST", "GET"])
    @login_required
    def delete_user(user_id: int):
        db = open_db()
        try:
            rec = db.fetchone("SELECT id, name, masked_aadhaar FROM users WHERE id = %s", (user_id,))
            if rec:
                db.execute("DELETE FROM users WHERE id = %s", (user_id,))
                log_audit(
                    db,
                    session.get("username", "Admin"),
                    "DELETE_RECORD",
                    f"User #{user_id} ({rec['masked_aadhaar']})",
                    f"Deleted record for {rec['name']}",
                    get_client_ip(),
                )
                db.commit()
                flash(f"Record #{user_id} deleted successfully.", "success")
            else:
                flash("Record not found.", "warning")
            return redirect(url_for("dashboard"))
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Alerts Center
    # ------------------------------------------------------------------

    @app.route("/alerts")
    @login_required
    def alerts():
        status_filter = (request.args.get("status") or "").strip()
        severity_filter = (request.args.get("severity") or "").strip()

        db = open_db()
        try:
            clauses = []
            params = []
            if status_filter:
                clauses.append("a.alert_status = %s")
                params.append(status_filter)
            if severity_filter:
                clauses.append("a.severity = %s")
                params.append(severity_filter)

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            all_alerts = db.fetchall(
                f"""
                SELECT a.*, u.name, u.masked_aadhaar, u.mobile, u.risk_score, u.location, u.status AS user_status
                FROM alerts a
                JOIN users u ON a.user_id = u.id
                {where_sql}
                ORDER BY a.id DESC
                """,
                tuple(params),
            )

            counts_rows = db.fetchall("SELECT severity, alert_status FROM alerts")
            counts = {
                "total": len(counts_rows),
                "open": sum(1 for r in counts_rows if r["alert_status"] == "Open"),
                "investigating": sum(1 for r in counts_rows if r["alert_status"] == "Investigating"),
                "resolved": sum(1 for r in counts_rows if r["alert_status"] == "Resolved"),
                "critical_high": sum(1 for r in counts_rows if r["severity"] in ("Critical", "High") and r["alert_status"] in ("Open", "Investigating")),
                "medium": sum(1 for r in counts_rows if r["severity"] == "Medium" and r["alert_status"] in ("Open", "Investigating")),
            }

            return render_template(
                "alerts.html",
                alerts=all_alerts,
                counts=counts,
                filters={"status": status_filter, "severity": severity_filter},
                active_page="alerts",
            )
        finally:
            db.close()

    @app.route("/alerts/<int:alert_id>/update", methods=["POST"])
    @login_required
    def update_alert(alert_id: int):
        new_status = (request.form.get("alert_status") or "").strip()
        notes = (request.form.get("resolution_notes") or "").strip()
        allowed = {"Open", "Investigating", "Resolved", "Dismissed"}

        if new_status not in allowed:
            flash("Invalid alert status.", "danger")
            return redirect(url_for("alerts"))

        db = open_db()
        try:
            db.execute(
                """
                UPDATE alerts
                SET alert_status = %s, resolution_notes = %s, assigned_to = %s, updated_at = %s
                WHERE id = %s
                """,
                (new_status, notes, session.get("username", "SOC Team"), utc_now_iso(), alert_id),
            )
            log_audit(
                db,
                session.get("username", "Admin"),
                "UPDATE_ALERT",
                f"Alert #{alert_id}",
                f"Status -> {new_status}",
                get_client_ip(),
            )
            db.commit()
            flash(f"Alert #{alert_id} updated to '{new_status}'.", "success")
            return redirect(url_for("alerts"))
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Analytics & Threat Intelligence
    # ------------------------------------------------------------------

    def build_analytics_payload(db) -> Dict[str, Any]:
        users = db.fetchall("SELECT status, risk_level, risk_score, verhoeff_valid, risk_reasons, location, time FROM users")
        total = len(users)
        safe = sum(1 for u in users if u["status"] == "Safe")
        suspicious = sum(1 for u in users if u["status"] == "Suspicious")
        fraud = sum(1 for u in users if u["status"] == "Fraud")
        verhoeff_pass = sum(1 for u in users if int(u["verhoeff_valid"]) == 1)
        verhoeff_fail = total - verhoeff_pass

        risk_dist = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        rule_counts: Dict[str, int] = {}
        location_risk: Dict[str, Dict[str, int]] = {}
        daily_counts: Dict[str, Dict[str, int]] = {}

        for u in users:
            lvl = u["risk_level"] if u["risk_level"] in risk_dist else "Low"
            risk_dist[lvl] += 1

            loc = u.get("location") or "Unknown"
            if loc not in location_risk:
                location_risk[loc] = {"total": 0, "flagged": 0}
            location_risk[loc]["total"] += 1
            if u["status"] != "Safe":
                location_risk[loc]["flagged"] += 1

            day = str(u["time"])[:10] if u.get("time") else "Unknown"
            if day not in daily_counts:
                daily_counts[day] = {"safe": 0, "flagged": 0}
            if u["status"] == "Safe":
                daily_counts[day]["safe"] += 1
            else:
                daily_counts[day]["flagged"] += 1

            for r in parse_reasons(u.get("risk_reasons")):
                if r.get("points", 0) > 0:
                    title = r.get("title", r.get("code", "Rule"))
                    rule_counts[title] = rule_counts.get(title, 0) + 1

        sorted_days = sorted(daily_counts.keys())[-10:]
        top_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:6]
        top_locations = sorted(location_risk.items(), key=lambda x: (x[1]["flagged"], x[1]["total"]), reverse=True)[:6]

        return {
            "total": total,
            "safe": safe,
            "suspicious": suspicious,
            "fraud": fraud,
            "verhoeff_pass": verhoeff_pass,
            "verhoeff_fail": verhoeff_fail,
            "avg_risk": round(sum(int(u["risk_score"]) for u in users) / total, 1) if total else 0.0,
            "risk_dist": risk_dist,
            "trend_labels": sorted_days,
            "trend_safe": [daily_counts[d]["safe"] for d in sorted_days],
            "trend_flagged": [daily_counts[d]["flagged"] for d in sorted_days],
            "rule_labels": [k for k, _ in top_rules],
            "rule_values": [v for _, v in top_rules],
            "top_locations": [{"location": k, **v} for k, v in top_locations],
        }

    @app.route("/analytics")
    @login_required
    def analytics():
        db = open_db()
        try:
            data = build_analytics_payload(db)
            return render_template("analytics.html", analytics=data, active_page="analytics")
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Reports & Audit Logs + CSV Export
    # ------------------------------------------------------------------

    @app.route("/reports")
    @login_required
    def reports():
        db = open_db()
        try:
            report_rows = db.fetchall("SELECT * FROM reports ORDER BY id DESC")
            audit_rows = db.fetchall("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30")
            return render_template(
                "reports.html",
                reports=report_rows,
                audit_logs=audit_rows,
                active_page="reports",
            )
        finally:
            db.close()

    @app.route("/reports/generate", methods=["POST"])
    @login_required
    def generate_report():
        report_type = (request.form.get("report_type") or "Fraud Summary").strip()
        custom_title = (request.form.get("report_title") or "").strip()
        title = custom_title or f"{report_type} — {utc_now_iso()[:10]}"
        actor = session.get("username", "Admin")

        db = open_db()
        try:
            analytics_data = build_analytics_payload(db)
            flagged = analytics_data["fraud"] + analytics_data["suspicious"]
            report_id = db.insert_returning_id(
                """
                INSERT INTO reports (report_title, report_type, total_records, fraud_count, generated_by, generated_date, summary_json)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    title,
                    report_type,
                    analytics_data["total"],
                    flagged,
                    actor,
                    utc_now_iso(),
                    json.dumps(analytics_data),
                ),
            )
            log_audit(db, actor, "GENERATE_REPORT", f"Report #{report_id}", title, get_client_ip())
            db.commit()
            flash(f"Report '{title}' generated successfully.", "success")
            return redirect(url_for("reports"))
        finally:
            db.close()

    @app.route("/reports/<int:report_id>/view")
    @login_required
    def view_report(report_id: int):
        db = open_db()
        try:
            rep = db.fetchone("SELECT * FROM reports WHERE id = %s", (report_id,))
            if not rep:
                flash("Report not found.", "warning")
                return redirect(url_for("reports"))
            try:
                summary = json.loads(rep["summary_json"] or "{}")
            except Exception:
                summary = {}
            flagged_users = db.fetchall(
                "SELECT id, name, masked_aadhaar, mobile, risk_score, risk_level, status, location, time FROM users WHERE status != 'Safe' ORDER BY risk_score DESC LIMIT 25"
            )
            return render_template(
                "report_view.html",
                report=rep,
                summary=summary,
                flagged_users=flagged_users,
                active_page="reports",
            )
        finally:
            db.close()

    @app.route("/export")
    @login_required
    def export():
        status_filter = (request.args.get("status") or "").strip()
        db = open_db()
        try:
            if status_filter:
                rows = db.fetchall("SELECT * FROM users WHERE status = %s ORDER BY id DESC", (status_filter,))
            else:
                rows = db.fetchall("SELECT * FROM users ORDER BY id DESC")

            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "ID", "Name", "Masked Aadhaar", "Mobile", "Email",
                "Risk Score", "Risk Level", "Status", "Review Status",
                "Verhoeff Valid", "Location", "IP Address", "Timestamp"
            ])
            for r in rows:
                writer.writerow([
                    r["id"],
                    sanitize_csv_cell(r["name"]),
                    sanitize_csv_cell(r.get("masked_aadhaar") or mask_aadhaar(r["aadhaar"])),
                    sanitize_csv_cell(r["mobile"]),
                    sanitize_csv_cell(r.get("email", "")),
                    r["risk_score"],
                    r["risk_level"],
                    r["status"],
                    r.get("review_status", ""),
                    "Valid" if int(r["verhoeff_valid"]) == 1 else "Invalid",
                    sanitize_csv_cell(r.get("location", "Unknown")),
                    sanitize_csv_cell(r.get("ip_address", "")),
                    sanitize_csv_cell(r.get("time", "")),
                ])

            log_audit(db, session.get("username", "Admin"), "EXPORT_CSV", f"{len(rows)} records", f"Filter={status_filter or 'All'}", get_client_ip())
            db.commit()

            return Response(
                output.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment;filename=aadhaar_shield_records.csv"},
            )
        finally:
            db.close()

    # ------------------------------------------------------------------
    # REST API Endpoints
    # ------------------------------------------------------------------

    @app.route("/api/health")
    def api_health():
        db = open_db()
        try:
            row = db.fetchone("SELECT COUNT(*) AS cnt FROM users")
            return jsonify({
                "status": "ok",
                "service": "AadhaarShield",
                "database": db.backend,
                "total_records": int(row["cnt"]) if row else 0,
                "timestamp": utc_now_iso(),
            })
        finally:
            db.close()

    @app.route("/api/verhoeff-check")
    @login_required
    def api_verhoeff_check():
        digits = clean_digits(request.args.get("aadhaar", ""))
        valid_len = len(digits) == 12 and digits.isdigit()
        checksum_ok = verhoeff_validate(digits) if valid_len else False
        prefix_ok = valid_len and not digits.startswith(("0", "1"))
        return jsonify({
            "digits": digits,
            "length": len(digits),
            "format_valid": valid_len,
            "verhoeff_valid": checksum_ok,
            "prefix_valid": prefix_ok,
            "masked": mask_aadhaar(digits) if digits else "",
        })

    @app.route("/api/generate-sample-aadhaar")
    @login_required
    def api_generate_sample_aadhaar():
        prefix = f"{random.randint(4, 9)}{random.randint(1000000000, 9999999999)}"[:11]
        num = generate_valid_aadhaar(prefix)
        return jsonify({"aadhaar": num, "formatted": format_aadhaar(num), "verhoeff_valid": True})

    @app.route("/api/analytics")
    @login_required
    def api_analytics():
        db = open_db()
        try:
            return jsonify(build_analytics_payload(db))
        finally:
            db.close()

    @app.route("/api/records/<int:user_id>")
    @login_required
    def api_record_detail(user_id: int):
        db = open_db()
        try:
            row = db.fetchone("SELECT * FROM users WHERE id = %s", (user_id,))
            if not row:
                return jsonify({"error": "Record not found"}), 404
            row["reasons"] = parse_reasons(row.get("risk_reasons"))
            return jsonify(row)
        finally:
            db.close()

    @app.route("/api/verify", methods=["POST"])
    @login_required
    def api_verify():
        payload = request.get_json(silent=True) or {}
        ok, err, cleaned = validate_submission(
            payload.get("name", ""),
            payload.get("aadhaar", ""),
            payload.get("mobile", ""),
            payload.get("email", ""),
            payload.get("address", ""),
        )
        if not ok:
            return jsonify({"error": err}), 400

        lat = payload.get("latitude")
        lon = payload.get("longitude")
        try:
            lat = float(lat) if lat is not None and lat != "" else None
            lon = float(lon) if lon is not None and lon != "" else None
        except (TypeError, ValueError):
            lat, lon = None, None

        loc_name = resolve_location(lat, lon, fallback_city=payload.get("location", ""))
        db = open_db()
        try:
            res = record_verification_transaction(
                db=db,
                name=cleaned["name"],
                aadhaar=cleaned["aadhaar"],
                mobile=cleaned["mobile"],
                email=cleaned["email"],
                address=cleaned["address"],
                ip_address=get_client_ip(),
                latitude=lat,
                longitude=lon,
                location_name=loc_name,
                actor=session.get("username", "API"),
            )
            db.commit()
            return jsonify(res), 201
        finally:
            db.close()

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
