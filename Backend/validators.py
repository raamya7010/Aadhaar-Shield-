import re
from typing import Optional, Tuple


AADHAAR_RE = re.compile(r"^\d{12}$")
MOBILE_RE = re.compile(r"^\d{10}$")
INDIAN_MOBILE_RE = re.compile(r"^[6-9]\d{9}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def clean_digits(value: Optional[str]) -> str:
    """Strip spaces, hyphens, and non-digit formatting characters."""
    if not value:
        return ""
    return re.sub(r"[\s-]+", "", str(value).strip())


def mask_aadhaar(aadhaar: str) -> str:
    """Return UIDAI-compliant masked Aadhaar (XXXX-XXXX-1234)."""
    digits = clean_digits(aadhaar)
    if len(digits) == 12:
        return f"XXXX-XXXX-{digits[-4:]}"
    if len(digits) >= 4:
        return f"{'X' * (len(digits) - 4)}{digits[-4:]}"
    return "XXXX-XXXX-XXXX"


def format_aadhaar(aadhaar: str) -> str:
    """Format 12-digit Aadhaar as XXXX XXXX XXXX."""
    digits = clean_digits(aadhaar)
    if len(digits) == 12:
        return f"{digits[:4]} {digits[4:8]} {digits[8:]}"
    return digits


def mask_mobile(mobile: str) -> str:
    """Mask middle digits of a mobile number."""
    digits = clean_digits(mobile)
    if len(digits) == 10:
        return f"{digits[:2]}XXXXXX{digits[-2:]}"
    return digits


def sanitize_csv_cell(value) -> str:
    """Prevent CSV formula injection in spreadsheet exports."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def validate_submission(
    name: str,
    aadhaar: str,
    mobile: str,
    email: str = "",
    address: str = "",
) -> Tuple[bool, str, dict]:
    """Validate and normalize Aadhaar verification form submission."""
    clean_name = " ".join((name or "").strip().split())
    clean_aadhaar = clean_digits(aadhaar)
    clean_mobile = clean_digits(mobile)
    clean_email = (email or "").strip()
    clean_address = " ".join((address or "").strip().split())

    if len(clean_name) < 2 or len(clean_name) > 100:
        return False, "Full name must be between 2 and 100 characters.", {}

    if not AADHAAR_RE.match(clean_aadhaar):
        return False, "Aadhaar number must contain exactly 12 numeric digits.", {}

    if not MOBILE_RE.match(clean_mobile):
        return False, "Mobile number must contain exactly 10 numeric digits.", {}

    if clean_email and not EMAIL_RE.match(clean_email):
        return False, "Please provide a valid email address.", {}

    if len(clean_address) > 250:
        return False, "Address must not exceed 250 characters.", {}

    return True, "", {
        "name": clean_name,
        "aadhaar": clean_aadhaar,
        "mobile": clean_mobile,
        "email": clean_email,
        "address": clean_address,
    }


def validate_registration(full_name: str, username: str, email: str, password: str) -> Tuple[bool, str]:
    """Validate new analyst/admin registration inputs."""
    if len((full_name or "").strip()) < 2:
        return False, "Full name must be at least 2 characters."
    if not USERNAME_RE.match((username or "").strip()):
        return False, "Username must be 3-32 characters (letters, numbers, ., _, -)."
    if not EMAIL_RE.match((email or "").strip()):
        return False, "Please enter a valid email address."
    if len(password or "") < 6:
        return False, "Password must be at least 6 characters long."
    return True, ""
