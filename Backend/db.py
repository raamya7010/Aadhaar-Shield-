import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from werkzeug.security import generate_password_hash

from config import Config
from fraud_engine import evaluate_fraud_risk, generate_valid_aadhaar
from validators import mask_aadhaar

try:
    import psycopg
except ImportError:
    psycopg = None


class DBWrapper:
    """Unified database connection wrapper supporting PostgreSQL (psycopg) and SQLite."""

    def __init__(self, conn: Any, backend: str):
        self.conn = conn
        self.backend = backend

    def _adapt_sql(self, sql: str) -> str:
        if self.backend == "sqlite":
            return sql.replace("%s", "?")
        return sql

    def execute(self, sql: str, params: tuple = ()) -> Any:
        cur = self.conn.cursor()
        cur.execute(self._adapt_sql(sql), params)
        return cur

    def fetchall(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        cur = self.execute(sql, params)
        cols = [desc[0] for desc in cur.description] if cur.description else []
        rows = cur.fetchall()
        cur.close()
        return [dict(zip(cols, row)) for row in rows]

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        cur = self.execute(sql, params)
        cols = [desc[0] for desc in cur.description] if cur.description else []
        row = cur.fetchone()
        cur.close()
        if row is None:
            return None
        return dict(zip(cols, row))

    def insert_returning_id(self, sql: str, params: tuple = ()) -> int:
        cur = self.conn.cursor()
        if self.backend == "postgres":
            pg_sql = sql.rstrip().rstrip(";") + " RETURNING id"
            cur.execute(pg_sql, params)
            new_id = cur.fetchone()[0]
        else:
            cur.execute(self._adapt_sql(sql), params)
            new_id = cur.lastrowid
        cur.close()
        return int(new_id)

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


def get_db(sqlite_path: Optional[str] = None) -> DBWrapper:
    """Open a PostgreSQL connection if configured, otherwise fallback to SQLite."""
    if Config.use_postgres() and psycopg is not None and not sqlite_path:
        if Config.DATABASE_URL:
            conn = psycopg.connect(Config.DATABASE_URL)
        else:
            conn = psycopg.connect(
                host=Config.DB_HOST,
                port=Config.DB_PORT,
                dbname=Config.DB_NAME,
                user=Config.DB_USER,
                password=Config.DB_PASSWORD,
                sslmode=Config.DB_SSLMODE,
            )
        return DBWrapper(conn, "postgres")

    db_file = sqlite_path or Config.SQLITE_PATH
    conn = sqlite3.connect(db_file, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    return DBWrapper(conn, "sqlite")


def _schema_statements(backend: str) -> List[str]:
    pk = "SERIAL PRIMARY KEY" if backend == "postgres" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    return [
        f"""
        CREATE TABLE IF NOT EXISTS admins (
            id {pk},
            full_name VARCHAR(120) NOT NULL,
            username VARCHAR(50) UNIQUE NOT NULL,
            email VARCHAR(120) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(30) DEFAULT 'analyst',
            created_at VARCHAR(40) NOT NULL,
            last_login VARCHAR(40)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS users (
            id {pk},
            name VARCHAR(120) NOT NULL,
            aadhaar VARCHAR(16) NOT NULL,
            masked_aadhaar VARCHAR(24),
            mobile VARCHAR(15) NOT NULL,
            email VARCHAR(120) DEFAULT '',
            address VARCHAR(255) DEFAULT '',
            time VARCHAR(40) NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            risk_level VARCHAR(20) NOT NULL DEFAULT 'Low',
            status VARCHAR(20) NOT NULL DEFAULT 'Safe',
            review_status VARCHAR(30) NOT NULL DEFAULT 'Verified',
            verhoeff_valid INTEGER NOT NULL DEFAULT 1,
            anomaly_score REAL NOT NULL DEFAULT 0.0,
            ai_confidence REAL NOT NULL DEFAULT 92.0,
            risk_reasons TEXT NOT NULL DEFAULT '[]',
            ip_address VARCHAR(64) DEFAULT '127.0.0.1',
            latitude REAL,
            longitude REAL,
            location VARCHAR(120) DEFAULT 'Unknown'
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS verifications (
            id {pk},
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            verification_status VARCHAR(30) NOT NULL,
            verhoeff_passed INTEGER NOT NULL DEFAULT 1,
            verification_date VARCHAR(40) NOT NULL,
            remarks TEXT DEFAULT '',
            verified_by VARCHAR(60) DEFAULT 'AI Engine'
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS fraud_detections (
            id {pk},
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            risk_score INTEGER NOT NULL,
            risk_level VARCHAR(20) NOT NULL,
            fraud_status VARCHAR(20) NOT NULL,
            anomaly_score REAL NOT NULL DEFAULT 0.0,
            triggered_rules TEXT NOT NULL DEFAULT '[]',
            description TEXT DEFAULT '',
            detection_date VARCHAR(40) NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS alerts (
            id {pk},
            fraud_id INTEGER REFERENCES fraud_detections(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            severity VARCHAR(20) NOT NULL,
            alert_message TEXT NOT NULL,
            alert_status VARCHAR(30) NOT NULL DEFAULT 'Open',
            assigned_to VARCHAR(60) DEFAULT 'SOC Team',
            resolution_notes TEXT DEFAULT '',
            alert_date VARCHAR(40) NOT NULL,
            updated_at VARCHAR(40) NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS reports (
            id {pk},
            report_title VARCHAR(180) NOT NULL,
            report_type VARCHAR(60) NOT NULL,
            total_records INTEGER NOT NULL DEFAULT 0,
            fraud_count INTEGER NOT NULL DEFAULT 0,
            generated_by VARCHAR(60) NOT NULL,
            generated_date VARCHAR(40) NOT NULL,
            summary_json TEXT NOT NULL DEFAULT '{{}}'
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id {pk},
            actor VARCHAR(60) NOT NULL,
            action VARCHAR(80) NOT NULL,
            target VARCHAR(120) DEFAULT '',
            details TEXT DEFAULT '',
            ip_address VARCHAR(64) DEFAULT '127.0.0.1',
            created_at VARCHAR(40) NOT NULL
        )
        """,
    ]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def log_audit(db: DBWrapper, actor: str, action: str, target: str = "", details: str = "", ip: str = "127.0.0.1") -> None:
    db.execute(
        "INSERT INTO audit_logs (actor, action, target, details, ip_address, created_at) VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, action, target, details, ip, utc_now_iso()),
    )


def record_verification_transaction(
    db: DBWrapper,
    name: str,
    aadhaar: str,
    mobile: str,
    email: str,
    address: str,
    ip_address: str,
    latitude: Optional[float],
    longitude: Optional[float],
    location_name: str,
    actor: str = "System",
    timestamp_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Run AI Fraud Engine against DB context and persist across users, verifications, fraud_detections, and alerts."""
    existing_aadhaar = db.fetchall(
        "SELECT id, name, aadhaar, mobile, time, latitude, longitude FROM users WHERE aadhaar = %s",
        (aadhaar,),
    )
    same_mobile = db.fetchall(
        "SELECT id, name, aadhaar, mobile, time, latitude, longitude FROM users WHERE mobile = %s",
        (mobile,),
    )
    ip_row = db.fetchone(
        "SELECT COUNT(*) AS cnt FROM users WHERE ip_address = %s",
        (ip_address,),
    )
    same_ip_count = int(ip_row["cnt"]) if ip_row else 0

    assessment = evaluate_fraud_risk(
        name=name,
        aadhaar=aadhaar,
        mobile=mobile,
        ip_address=ip_address,
        latitude=latitude,
        longitude=longitude,
        existing_aadhaar_records=existing_aadhaar,
        same_mobile_records=same_mobile,
        same_ip_count=same_ip_count,
    )

    now_ts = timestamp_override or utc_now_iso()
    masked = mask_aadhaar(aadhaar)
    reasons_json = json.dumps(assessment["reasons"])

    if assessment["status"] == "Safe":
        review_status = "Verified"
        verification_status = "Passed"
    elif assessment["status"] == "Suspicious":
        review_status = "Under Review"
        verification_status = "Flagged"
    else:
        review_status = "Flagged"
        verification_status = "Failed"

    user_id = db.insert_returning_id(
        """
        INSERT INTO users (
            name, aadhaar, masked_aadhaar, mobile, email, address, time,
            risk_score, risk_level, status, review_status, verhoeff_valid,
            anomaly_score, ai_confidence, risk_reasons, ip_address,
            latitude, longitude, location
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            name,
            aadhaar,
            masked,
            mobile,
            email,
            address,
            now_ts,
            assessment["risk_score"],
            assessment["risk_level"],
            assessment["status"],
            review_status,
            1 if assessment["verhoeff_valid"] else 0,
            assessment["anomaly_score"],
            assessment["ai_confidence"],
            reasons_json,
            ip_address,
            latitude,
            longitude,
            location_name,
        ),
    )

    remarks = "; ".join(r["title"] for r in assessment["reasons"])
    db.execute(
        """
        INSERT INTO verifications (user_id, verification_status, verhoeff_passed, verification_date, remarks, verified_by)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (user_id, verification_status, 1 if assessment["verhoeff_valid"] else 0, now_ts, remarks, actor),
    )

    fraud_id = db.insert_returning_id(
        """
        INSERT INTO fraud_detections (user_id, risk_score, risk_level, fraud_status, anomaly_score, triggered_rules, description, detection_date)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            user_id,
            assessment["risk_score"],
            assessment["risk_level"],
            assessment["status"],
            assessment["anomaly_score"],
            reasons_json,
            remarks,
            now_ts,
        ),
    )

    alert_id = None
    if assessment["risk_score"] >= 25:
        severity = assessment["risk_level"]
        top_reason = assessment["reasons"][0]["title"] if assessment["reasons"] else "Anomaly Detected"
        alert_msg = f"{severity} Risk ({assessment['risk_score']}%): {top_reason} for {name} ({masked})"
        alert_id = db.insert_returning_id(
            """
            INSERT INTO alerts (fraud_id, user_id, severity, alert_message, alert_status, assigned_to, resolution_notes, alert_date, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (fraud_id, user_id, severity, alert_msg, "Open", "SOC Team", "", now_ts, now_ts),
        )

    log_audit(
        db,
        actor=actor,
        action="AADHAAR_VERIFICATION",
        target=f"User #{user_id} ({masked})",
        details=f"Status={assessment['status']}, Risk={assessment['risk_score']}%, Verhoeff={assessment['verhoeff_valid']}",
        ip=ip_address,
    )

    return {
        "user_id": user_id,
        "fraud_id": fraud_id,
        "alert_id": alert_id,
        "name": name,
        "aadhaar": aadhaar,
        "masked_aadhaar": masked,
        "mobile": mobile,
        "email": email,
        "address": address,
        "location": location_name,
        "latitude": latitude,
        "longitude": longitude,
        "ip_address": ip_address,
        "time": now_ts,
        "review_status": review_status,
        **assessment,
    }


def _ensure_user_columns(db: DBWrapper) -> None:
    """Safely add upgraded columns if an existing legacy users table is present."""
    extra_cols = [
        ("masked_aadhaar", "VARCHAR(24)"),
        ("email", "VARCHAR(120) DEFAULT ''"),
        ("address", "VARCHAR(255) DEFAULT ''"),
        ("risk_level", "VARCHAR(20) DEFAULT 'Low'"),
        ("review_status", "VARCHAR(30) DEFAULT 'Verified'"),
        ("verhoeff_valid", "INTEGER DEFAULT 1"),
        ("anomaly_score", "REAL DEFAULT 0.0"),
        ("ai_confidence", "REAL DEFAULT 92.0"),
        ("risk_reasons", "TEXT DEFAULT '[]'"),
    ]
    if db.backend == "postgres":
        for col, col_def in extra_cols:
            cur = db.execute(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col} {col_def}")
            cur.close()
    else:
        existing_rows = db.fetchall("PRAGMA table_info(users)")
        existing_names = {r["name"] for r in existing_rows}
        for col, col_def in extra_cols:
            if col not in existing_names:
                cur = db.execute(f"ALTER TABLE users ADD COLUMN {col} {col_def}")
                cur.close()


def init_db(sqlite_path: Optional[str] = None, seed: Optional[bool] = None) -> None:
    """Initialize relational schema and seed default admin & sample records if empty."""
    db = get_db(sqlite_path=sqlite_path)
    try:
        for stmt in _schema_statements(db.backend):
            cur = db.execute(stmt)
            cur.close()
        _ensure_user_columns(db)
        db.commit()

        admin_count_row = db.fetchone("SELECT COUNT(*) AS cnt FROM admins")
        if admin_count_row and int(admin_count_row["cnt"]) == 0:
            now_ts = utc_now_iso()
            try:
                db.execute(
                    """
                    INSERT INTO admins (full_name, username, email, password_hash, role, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        "UIDAI Security Admin",
                        "admin",
                        "admin@aadhaarshield.gov.in",
                        generate_password_hash("Admin@123"),
                        "admin",
                        now_ts,
                    ),
                )
                db.execute(
                    """
                    INSERT INTO admins (full_name, username, email, password_hash, role, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        "Senior Fraud Analyst",
                        "analyst",
                        "analyst@aadhaarshield.gov.in",
                        generate_password_hash("Analyst@123"),
                        "analyst",
                        now_ts,
                    ),
                )
                db.commit()
            except Exception:
                db.conn.rollback()

        should_seed = Config.SEED_DEMO_DATA if seed is None else seed
        user_count_row = db.fetchone("SELECT COUNT(*) AS cnt FROM users")
        if should_seed and user_count_row and int(user_count_row["cnt"]) == 0:
            _seed_sample_records(db)
            db.commit()
    finally:
        db.close()


def _seed_sample_records(db: DBWrapper) -> None:
    """Populate realistic Aadhaar verification records across India for immediate demo & analytics."""
    base_time = datetime.now(timezone.utc)
    valid_a1 = generate_valid_aadhaar("48291038471")
    valid_a2 = generate_valid_aadhaar("57392018462")
    valid_a3 = generate_valid_aadhaar("62948173625")
    valid_a4 = generate_valid_aadhaar("74829103845")
    valid_a5 = generate_valid_aadhaar("83920174651")
    valid_a6 = generate_valid_aadhaar("91827364552")

    samples = [
        ("Aarav Sharma", valid_a1, "9876543210", "aarav.sharma@example.in", "Connaught Place, New Delhi", "103.21.44.12", 28.6139, 77.2090, "New Delhi, Delhi", 5),
        ("Priya Nair", valid_a2, "9845012345", "priya.nair@example.in", "Indiranagar, Bengaluru", "106.51.72.88", 12.9716, 77.5946, "Bengaluru, Karnataka", 4),
        ("Rohan Deshmukh", valid_a3, "9765432109", "rohan.d@example.in", "Andheri West, Mumbai", "117.203.14.9", 19.0760, 72.8777, "Mumbai, Maharashtra", 4),
        ("Sneha Iyer", valid_a4, "9444123456", "sneha.iyer@example.in", "Adyar, Chennai", "49.205.81.22", 13.0827, 80.2707, "Chennai, Tamil Nadu", 3),
        # Suspicious: synthetic/invalid checksum + invalid prefix
        ("Vikram Mehta", "123456789012", "9988776655", "vikram.m@example.in", "Navrangpura, Ahmedabad", "182.74.11.45", 23.0225, 72.5714, "Ahmedabad, Gujarat", 2),
        # Duplicate + Identity mismatch against Aarav's Aadhaar in another city!
        ("Unknown Claimant", valid_a1, "9123456780", "claimant99@example.in", "Salt Lake, Kolkata", "45.112.90.14", 22.5726, 88.3639, "Kolkata, West Bengal", 1),
        # Valid clean record
        ("Ananya Verma", valid_a5, "9650112233", "ananya.v@example.in", "Gomti Nagar, Lucknow", "122.160.34.77", 26.8467, 80.9462, "Lucknow, Uttar Pradesh", 1),
        # Invalid mobile + bad Verhoeff checksum
        ("Rahul Kapoor", "888888888888", "1234567890", "rahul.k@example.in", "Banjara Hills, Hyderabad", "14.139.88.50", 17.3850, 78.4867, "Hyderabad, Telangana", 0),
        # Mobile linked to multiple Aadhaars
        ("Karan Malhotra", valid_a6, "9876543210", "karan.m@example.in", "Civil Lines, Jaipur", "103.55.12.98", 26.9124, 75.7873, "Jaipur, Rajasthan", 0),
    ]

    for name, aadhaar, mobile, email, address, ip, lat, lon, loc, days_ago in samples:
        ts = (base_time - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
        record_verification_transaction(
            db=db,
            name=name,
            aadhaar=aadhaar,
            mobile=mobile,
            email=email,
            address=address,
            ip_address=ip,
            latitude=lat,
            longitude=lon,
            location_name=loc,
            actor="Seed Engine",
            timestamp_override=ts,
        )

    # Create an initial baseline compliance report
    total_row = db.fetchone("SELECT COUNT(*) AS cnt FROM users")
    fraud_row = db.fetchone("SELECT COUNT(*) AS cnt FROM users WHERE status != 'Safe'")
    db.execute(
        """
        INSERT INTO reports (report_title, report_type, total_records, fraud_count, generated_by, generated_date, summary_json)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            "Initial UIDAI Fraud Baseline Audit",
            "Fraud Summary",
            int(total_row["cnt"]) if total_row else 0,
            int(fraud_row["cnt"]) if fraud_row else 0,
            "System",
            utc_now_iso(),
            json.dumps({"note": "Automated initial baseline intelligence report"}),
        ),
    )
