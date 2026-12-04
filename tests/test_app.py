import io
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(REPO_ROOT, "Backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import create_app
from config import Config
from fraud_engine import evaluate_fraud_risk, generate_valid_aadhaar, verhoeff_validate


@pytest.fixture()
def client(tmp_path):
    Config.ENABLE_EXTERNAL_GEOCODE = False
    db_file = str(tmp_path / "test_aadhaar.db")
    app = create_app(sqlite_path=db_file, seed_demo=True)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def login_as(client, username="admin", password="Admin@123"):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def test_verhoeff_checksum_math():
    valid_id = generate_valid_aadhaar("48291038471")
    assert len(valid_id) == 12
    assert verhoeff_validate(valid_id) is True

    # Flip one digit -> must fail Verhoeff
    flipped = valid_id[:-1] + str((int(valid_id[-1]) + 1) % 10)
    assert verhoeff_validate(flipped) is False


def test_fraud_engine_signals():
    valid_id = generate_valid_aadhaar("56789123451")

    clean = evaluate_fraud_risk(
        name="Neha Kulkarni",
        aadhaar=valid_id,
        mobile="9876501122",
        ip_address="103.21.1.1",
        latitude=19.076,
        longitude=72.877,
        existing_aadhaar_records=[],
        same_mobile_records=[],
        same_ip_count=0,
    )
    assert clean["status"] == "Safe"
    assert clean["risk_score"] < 25
    assert clean["verhoeff_valid"] is True

    # Impossible travel + duplicate identity mismatch
    recent_ts = (datetime.now(timezone.utc) - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")
    mismatch = evaluate_fraud_risk(
        name="Different Person",
        aadhaar=valid_id,
        mobile="9811111111",
        ip_address="103.21.1.1",
        latitude=28.6139,  # Delhi (~1148 km from Mumbai in 20 mins)
        longitude=77.2090,
        existing_aadhaar_records=[
            {
                "name": "Neha Kulkarni",
                "aadhaar": valid_id,
                "mobile": "9876501122",
                "time": recent_ts,
                "latitude": 19.076,
                "longitude": 72.877,
            }
        ],
        same_mobile_records=[],
        same_ip_count=1,
    )
    assert mismatch["status"] == "Fraud"
    assert mismatch["risk_score"] >= 80
    codes = {r["code"] for r in mismatch["reasons"]}
    assert "IDENTITY_MISMATCH_DUP" in codes
    assert "IMPOSSIBLE_TRAVEL" in codes


def test_public_routes_and_auth_guard(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"AadhaarShield" in res.data

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"

    # Protected routes should redirect to login when unauthenticated
    for path in ["/dashboard", "/index", "/result", "/alerts", "/analytics", "/reports", "/export"]:
        resp = client.get(path)
        assert resp.status_code == 302
        assert "/login" in resp.location

    api_resp = client.get("/api/analytics")
    assert api_resp.status_code == 401


def test_register_login_forgot_password_flow(client):
    reg = client.post(
        "/register",
        data={
            "full_name": "Test Analyst",
            "username": "tester01",
            "email": "tester01@example.in",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert reg.status_code == 200
    assert b"Account created successfully" in reg.data

    bad_login = client.post("/login", data={"username": "tester01", "password": "wrong"})
    assert bad_login.status_code == 401

    good_login = login_as(client, "tester01", "Password123")
    assert good_login.status_code == 200
    assert b"Admin Fraud Monitoring Dashboard" in good_login.data

    client.get("/logout", follow_redirects=True)

    reset = client.post(
        "/forgot-password",
        data={
            "username": "tester01",
            "email": "tester01@example.in",
            "new_password": "NewPassword123",
        },
        follow_redirects=True,
    )
    assert reset.status_code == 200
    assert b"Password reset successful" in reset.data

    new_login = login_as(client, "tester01", "NewPassword123")
    assert new_login.status_code == 200
    assert b"Admin Fraud Monitoring Dashboard" in new_login.data


def test_end_to_end_verification_alerts_reports_export(client):
    login_as(client)

    # 1. Submit a clean valid Aadhaar
    valid_num = generate_valid_aadhaar("71928374650")
    resp = client.post(
        "/submit",
        data={
            "name": "Deepak Verma",
            "aadhaar": valid_num,
            "mobile": "9810020030",
            "email": "deepak@example.in",
            "manual_location": "Pune, Maharashtra",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Deepak Verma" in resp.data
    assert b"Valid Checksum" in resp.data

    # /result route must work (was previously 404!)
    res_latest = client.get("/result")
    assert res_latest.status_code == 200
    assert b"Deepak Verma" in res_latest.data

    # 2. Submit synthetic fraud record -> should create an alert
    fraud_resp = client.post(
        "/submit",
        data={
            "name": "Fraud Actor",
            "aadhaar": "123456789012",
            "mobile": "1234567890",
            "manual_location": "New Delhi, Delhi",
        },
        follow_redirects=True,
    )
    assert fraud_resp.status_code == 200
    assert b"Fraud" in fraud_resp.data

    # 3. Check alerts page & update alert status
    alerts_page = client.get("/alerts")
    assert alerts_page.status_code == 200
    assert b"Fraud Actor" in alerts_page.data

    upd = client.post(
        "/alerts/1/update",
        data={"alert_status": "Resolved", "resolution_notes": "Verified false positive test"},
        follow_redirects=True,
    )
    assert upd.status_code == 200
    assert b"updated to" in upd.data

    # 4. Batch CSV verification
    batch_sample = client.post("/batch-verify", data={"use_sample": "1"}, follow_redirects=True)
    assert batch_sample.status_code == 200
    assert b"Meera Krishnan" in batch_sample.data

    csv_bytes = io.BytesIO(
        f"name,aadhaar,mobile,email,location\nSita Rao,{generate_valid_aadhaar('49182736455')},9845098450,sita@example.in,Mysuru\n".encode("utf-8")
    )
    batch_upload = client.post(
        "/batch-verify",
        data={"csv_file": (csv_bytes, "upload.csv")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert batch_upload.status_code == 200
    assert b"Sita Rao" in batch_upload.data

    # 5. Dashboard filter + API analytics + Reports + Export
    dash_filter = client.get("/dashboard?name=Deepak")
    assert dash_filter.status_code == 200
    assert b"Deepak Verma" in dash_filter.data

    analytics_api = client.get("/api/analytics")
    assert analytics_api.status_code == 200
    assert analytics_api.get_json()["total"] >= 10

    analytics_page = client.get("/analytics")
    assert analytics_page.status_code == 200

    gen_rep = client.post(
        "/reports/generate",
        data={"report_type": "High-Risk Audit", "report_title": "Test Audit Snapshot"},
        follow_redirects=True,
    )
    assert gen_rep.status_code == 200
    assert b"Test Audit Snapshot" in gen_rep.data

    rep_view = client.get("/reports/1/view")
    assert rep_view.status_code == 200

    csv_export = client.get("/export")
    assert csv_export.status_code == 200
    assert b"Masked Aadhaar" in csv_export.data
    assert b"Deepak Verma" in csv_export.data

    # 6. JSON /api/verify + live Verhoeff check
    vcheck = client.get(f"/api/verhoeff-check?aadhaar={valid_num}")
    assert vcheck.status_code == 200
    assert vcheck.get_json()["verhoeff_valid"] is True

    api_verify = client.post(
        "/api/verify",
        json={
            "name": "API Citizen",
            "aadhaar": generate_valid_aadhaar("61234567890"),
            "mobile": "9811122233",
            "location": "Kochi, Kerala",
        },
    )
    assert api_verify.status_code == 201
    created_id = api_verify.get_json()["user_id"]

    # Delete record
    del_resp = client.post(f"/delete/{created_id}", follow_redirects=True)
    assert del_resp.status_code == 200
    assert f"Record #{created_id} deleted".encode() in del_resp.data
