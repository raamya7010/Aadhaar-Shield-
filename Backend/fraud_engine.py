import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from validators import INDIAN_MOBILE_RE, clean_digits

# Verhoeff dihedral group D5 multiplication table
_D_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

# Verhoeff permutation table
_P_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]

_INV_TABLE = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_validate(number: str) -> bool:
    """Validate a numeric string using the UIDAI Verhoeff checksum algorithm."""
    digits = clean_digits(number)
    if not digits or not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _D_TABLE[c][_P_TABLE[idx % 8][int(ch)]]
    return c == 0


def verhoeff_generate_digit(partial_number: str) -> str:
    """Compute the Verhoeff check digit to append to an 11-digit prefix."""
    digits = clean_digits(partial_number)
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _D_TABLE[c][_P_TABLE[(idx + 1) % 8][int(ch)]]
    return str(_INV_TABLE[c])


def generate_valid_aadhaar(prefix11: str) -> str:
    """Return a 12-digit Aadhaar number with a mathematically valid Verhoeff checksum."""
    digits = clean_digits(prefix11)[:11].ljust(11, "4")
    return digits + verhoeff_generate_digit(digits)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two GPS coordinates."""
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _digit_entropy(aadhaar: str) -> float:
    """Normalized Shannon entropy of the 12 Aadhaar digits (0.0 to 1.0)."""
    if not aadhaar:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in aadhaar:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(aadhaar)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    max_entropy = math.log2(min(n, 10))
    return round(entropy / max_entropy, 3) if max_entropy > 0 else 0.0


def _is_sequential(digits: str) -> bool:
    """Detect ascending/descending numeric runs of length >= 6."""
    asc = "0123456789012"
    desc = "9876543210987"
    for i in range(len(digits) - 5):
        chunk = digits[i : i + 6]
        if chunk in asc or chunk in desc:
            return True
    return False


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        cleaned = str(ts).replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def evaluate_fraud_risk(
    name: str,
    aadhaar: str,
    mobile: str,
    ip_address: str,
    latitude: Optional[float],
    longitude: Optional[float],
    existing_aadhaar_records: List[Dict[str, Any]],
    same_mobile_records: List[Dict[str, Any]],
    same_ip_count: int,
) -> Dict[str, Any]:
    """
    AI & Rule-Based Aadhaar Fraud Risk Engine.

    Combines UIDAI Verhoeff checksum validation, pattern/entropy analysis,
    duplicate & identity-mismatch detection, multi-Aadhaar mobile reuse,
    IP burst velocity, geospatial impossible-travel analysis, and a
    weighted behavioral anomaly score.
    """
    reasons: List[Dict[str, Any]] = []
    risk_score = 0

    verhoeff_ok = verhoeff_validate(aadhaar)
    entropy = _digit_entropy(aadhaar)

    # 1. Duplicate Aadhaar & Identity Mismatch
    if existing_aadhaar_records:
        mismatch = any(
            rec.get("name", "").strip().lower() != name.strip().lower()
            or rec.get("mobile", "") != mobile
            for rec in existing_aadhaar_records
        )
        if mismatch:
            pts = 55
            risk_score += pts
            reasons.append({
                "code": "IDENTITY_MISMATCH_DUP",
                "title": "Duplicate Aadhaar with Identity Mismatch",
                "severity": "Critical",
                "points": pts,
                "detail": (
                    f"Aadhaar already registered {len(existing_aadhaar_records)} time(s) "
                    "under a different name or mobile number."
                ),
            })
        else:
            pts = 40
            risk_score += pts
            reasons.append({
                "code": "DUPLICATE_AADHAAR",
                "title": "Duplicate Aadhaar Submission",
                "severity": "High",
                "points": pts,
                "detail": f"Aadhaar already exists in {len(existing_aadhaar_records)} prior record(s).",
            })

    # 2. UIDAI Verhoeff Checksum Validation
    if not verhoeff_ok:
        pts = 35
        risk_score += pts
        reasons.append({
            "code": "VERHOEFF_FAILED",
            "title": "Invalid UIDAI Verhoeff Checksum",
            "severity": "High",
            "points": pts,
            "detail": "The 12-digit number fails the official UIDAI Verhoeff dihedral checksum.",
        })

    # 3. Aadhaar Structural / Prefix / Pattern Anomalies
    if aadhaar.startswith(("0", "1")):
        pts = 25
        risk_score += pts
        reasons.append({
            "code": "INVALID_UIDAI_PREFIX",
            "title": "Reserved/Invalid Aadhaar Prefix",
            "severity": "High",
            "points": pts,
            "detail": "Authentic UIDAI Aadhaar numbers never begin with digit 0 or 1.",
        })

    if aadhaar.startswith("123") or len(set(aadhaar)) <= 3 or _is_sequential(aadhaar):
        pts = 25
        risk_score += pts
        reasons.append({
            "code": "SYNTHETIC_PATTERN",
            "title": "Synthetic or Sequential Digit Pattern",
            "severity": "Medium",
            "points": pts,
            "detail": f"Abnormal digit distribution detected (entropy={entropy}, unique_digits={len(set(aadhaar))}).",
        })

    # 4. Mobile Number Validity & Multi-Aadhaar Reuse
    if not INDIAN_MOBILE_RE.match(mobile):
        pts = 20
        risk_score += pts
        reasons.append({
            "code": "INVALID_MOBILE_SERIES",
            "title": "Non-Standard Indian Mobile Series",
            "severity": "Medium",
            "points": pts,
            "detail": "Mobile number does not start with valid Indian telecom digits (6-9).",
        })

    distinct_aadhaars_for_mobile = {
        rec.get("aadhaar") for rec in same_mobile_records if rec.get("aadhaar") and rec.get("aadhaar") != aadhaar
    }
    if distinct_aadhaars_for_mobile:
        pts = 30 if len(distinct_aadhaars_for_mobile) >= 2 else 22
        risk_score += pts
        reasons.append({
            "code": "MOBILE_MULTI_AADHAAR",
            "title": "Mobile Linked to Multiple Aadhaar IDs",
            "severity": "High" if len(distinct_aadhaars_for_mobile) >= 2 else "Medium",
            "points": pts,
            "detail": f"This mobile number is linked to {len(distinct_aadhaars_for_mobile)} other Aadhaar number(s).",
        })

    # 5. IP Velocity / Automated Burst
    if same_ip_count >= 5:
        pts = 20
        risk_score += pts
        reasons.append({
            "code": "IP_VELOCITY_SPIKE",
            "title": "High Submission Velocity from IP",
            "severity": "Medium",
            "points": pts,
            "detail": f"IP address {ip_address} has submitted {same_ip_count} verification requests.",
        })

    # 6. Geospatial & Impossible Travel Anomaly
    if latitude is not None and longitude is not None:
        # India bounding box check
        if not (6.0 <= latitude <= 38.0 and 68.0 <= longitude <= 98.0):
            pts = 15
            risk_score += pts
            reasons.append({
                "code": "OFFSHORE_GEO_ORIGIN",
                "title": "Geolocation Outside Expected Region",
                "severity": "Medium",
                "points": pts,
                "detail": f"Coordinates ({latitude:.2f}, {longitude:.2f}) fall outside Indian geographic bounds.",
            })

        # Impossible travel against prior records for same Aadhaar or Mobile
        now_dt = datetime.now(timezone.utc)
        for rec in existing_aadhaar_records + same_mobile_records:
            prev_lat = rec.get("latitude")
            prev_lon = rec.get("longitude")
            prev_dt = _parse_iso(rec.get("time"))
            if prev_lat is not None and prev_lon is not None and prev_dt is not None:
                dist_km = haversine_km(float(prev_lat), float(prev_lon), latitude, longitude)
                hours = max((now_dt - prev_dt).total_seconds() / 3600.0, 0.05)
                speed = dist_km / hours
                if dist_km > 250 and speed > 180:
                    pts = 30
                    risk_score += pts
                    reasons.append({
                        "code": "IMPOSSIBLE_TRAVEL",
                        "title": "Geospatial Impossible Travel Detected",
                        "severity": "Critical",
                        "points": pts,
                        "detail": (
                            f"Location shifted by {dist_km:.0f} km in {hours:.1f}h "
                            f"(implied speed {speed:.0f} km/h)."
                        ),
                    })
                    break

    # 7. Behavioral Anomaly Vector (AI composite score 0.0 - 1.0)
    feature_vector = [
        0.0 if verhoeff_ok else 0.9,
        max(0.0, 1.0 - entropy) if entropy < 0.75 else 0.05,
        1.0 if existing_aadhaar_records else 0.0,
        min(1.0, len(distinct_aadhaars_for_mobile) * 0.5),
        min(1.0, max(0, same_ip_count - 2) * 0.25),
    ]
    anomaly_score = round(sum(feature_vector) / len(feature_vector), 3)

    if anomaly_score >= 0.45 and risk_score < 50:
        pts = 15
        risk_score += pts
        reasons.append({
            "code": "AI_ANOMALY_CLUSTER",
            "title": "AI Behavioral Anomaly Signal",
            "severity": "Medium",
            "points": pts,
            "detail": f"Multi-feature anomaly index ({anomaly_score:.2f}) exceeded baseline threshold.",
        })

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 80:
        risk_level = "Critical"
        status = "Fraud"
    elif risk_score >= 55:
        risk_level = "High"
        status = "Fraud"
    elif risk_score >= 25:
        risk_level = "Medium"
        status = "Suspicious"
    else:
        risk_level = "Low"
        status = "Safe"

    if not reasons:
        reasons.append({
            "code": "ALL_CHECKS_PASSED",
            "title": "All Identity & AI Checks Passed",
            "severity": "Low",
            "points": 0,
            "detail": "Valid Verhoeff checksum, unique Aadhaar binding, and clean telemetry.",
        })

    # Confidence rises when multiple independent signals corroborate
    signal_count = len([r for r in reasons if r["points"] > 0])
    ai_confidence = round(min(99.4, 88.5 + signal_count * 2.4 + (3.2 if verhoeff_ok and signal_count == 0 else 0.0)), 1)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "status": status,
        "verhoeff_valid": verhoeff_ok,
        "anomaly_score": anomaly_score,
        "ai_confidence": ai_confidence,
        "entropy": entropy,
        "reasons": reasons,
    }
