import re
import secrets
import hashlib
import io
import zipfile
import ipaddress
from urllib.parse import urlsplit
from collections import deque
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(
    title="Phone Rakshak",
    description="Digital Fraud Risk Detection Platform",
    version="4.3.0",
    docs_url="/api/docs",
    redoc_url=None,
)

# The dashboard is hosted separately on Render Static Site.
DASHBOARD_ORIGINS = [
    "https://phonerakshak-1.onrender.com",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=DASHBOARD_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


EVENTS = deque(maxlen=200)
DEVICE_STATUS = {
    "connected": False,
    "notification_access": False,
    "call_screening": False,
    "sms_protection": False,
    "app_checks": False,
    "privacy_monitoring": False,
    "last_seen": None,
}


class SecurityEventRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    event_type: Literal["call", "sms", "app", "permission", "notification", "link"]
    title: str = Field(min_length=2, max_length=120)
    details: str = Field(default="", max_length=1000)
    source: str = Field(default="android", min_length=1, max_length=60)


class DeviceStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connected: bool = True
    notification_access: bool = False
    call_screening: bool = False
    sms_protection: bool = False
    app_checks: bool = False
    privacy_monitoring: bool = False


SCAM_WORDS = [
    "verify your account", "account blocked", "account suspended",
    "kyc expired", "update kyc", "kyc update", "claim your prize",
    "won lottery", "lottery winner", "free gift", "urgent payment",
    "send otp", "share otp", "tell me otp", "otp required",
    "bank account suspended", "receive money", "remote access",
    "screen sharing", "install anydesk", "install rustdesk",
    "install quicksupport", "electricity disconnected",
    "electricity bill pending", "parcel held", "customs fee",
    "police case", "digital arrest", "pay immediately",
    "refund pending", "upi pin", "collect request",
    "cashback claim", "account will be closed",
]

EVENT_RULES = {
    "call": [
        ("otp", 35, "OTP-related risk indicator reported."),
        ("bank", 15, "Banking-related risk indicator reported."),
        ("remote access", 35, "Remote-access request indicator reported."),
        ("digital arrest", 50, "Possible digital-arrest scam indicator."),
        ("police", 10, "Caller authority-claim indicator reported."),
        ("urgent payment", 25, "Urgent payment request indicator reported."),
    ],
    "sms": [
        ("otp", 30, "OTP-related message indicator."),
        ("kyc", 25, "KYC-related message indicator."),
        ("prize", 20, "Prize or reward scam indicator."),
        ("payment", 20, "Payment request indicator."),
        ("http", 15, "Website link indicator."),
        ("digital arrest", 45, "Possible digital-arrest scam indicator."),
    ],
    "notification": [
        ("otp", 30, "OTP-related notification indicator."),
        ("payment", 20, "Payment-related notification indicator."),
        ("remote access", 30, "Remote-access indicator."),
        ("kyc", 25, "KYC-related notification indicator."),
        ("digital arrest", 45, "Possible digital-arrest scam indicator."),
    ],
    "app": [
        ("unknown source", 25, "Unverified installation source needs review."),
        ("sideload", 25, "App may have been installed outside an official store."),
        ("remote access", 35, "Remote-access app indicator."),
        ("accessibility", 20, "Accessibility access should be reviewed."),
    ],
    "permission": [
        ("accessibility", 20, "Accessibility permission event reported."),
        ("microphone", 15, "Microphone permission event reported."),
        ("camera", 15, "Camera permission event reported."),
        ("sms", 20, "SMS permission event reported."),
        ("contacts", 10, "Contacts permission event reported."),
    ],
    "link": [
        ("short link", 20, "Shortened link indicator."),
        ("login", 15, "Login-related link indicator."),
        ("kyc", 20, "KYC-related link indicator."),
        ("payment", 20, "Payment-related link indicator."),
    ],
}


def now():
    return datetime.now(timezone.utc).isoformat()


def result(score, warnings, **extra):
    score = min(max(int(score), 0), 100)
    if score >= 50:
        status = "HIGH RISK"
    elif score >= 20:
        status = "CAUTION"
    else:
        status = "LOW RISK SIGNAL"

    return {
        "status": status,
        "risk_score": score,
        "warnings": warnings,
        "checked_at": now(),
        "disclaimer": (
            "Automated risk estimate only. This is not a verified fraud verdict "
            "and cannot guarantee safety."
        ),
        **extra,
    }


def analyze_event(event):
    combined = (event.title + " " + event.details).lower()
    score = 0
    warnings = []

    for term, points, warning in EVENT_RULES.get(event.event_type, []):
        if term in combined:
            score += points
            warnings.append(warning)

    if event.event_type in ("sms", "notification"):
        matched = [phrase for phrase in SCAM_WORDS if phrase in combined]
        if matched:
            score += min(len(matched) * 12, 36)
            warnings.extend(
                "Suspicious phrase detected: " + phrase for phrase in matched[:5]
            )

        if re.search(
            r"(share|send|tell|provide|enter|give).{0,35}(otp|one.time.password)",
            combined,
        ):
            score += 25
            warnings.append("Possible request to share or enter an OTP.")

        if re.search(r"(https?://|www\.)", combined):
            score += 10
            warnings.append("Notification or message contains a website link.")

    if not warnings:
        warnings.append(
            "No matching risk rule found. This does not prove the event is safe."
        )

    return result(
        score,
        warnings,
        event_type=event.event_type,
        title=event.title,
        source=event.source,
    )


def add_event(event_data):
    stored = {"id": secrets.token_hex(12), **event_data}
    EVENTS.append(stored)
    return stored


class LinkCheckRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    url: str = Field(min_length=5, max_length=2048)


def analyze_link_url(raw_url: str):
    value = raw_url.strip()
    if not re.match(r"^https?://", value, re.IGNORECASE):
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in ("http", "https") or not host:
            raise ValueError()
        if parsed.username or parsed.password:
            raise ValueError()
    except Exception:
        raise HTTPException(status_code=400, detail="Enter a valid HTTP or HTTPS website address.")

    score, warnings = 0, []
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at"}
    suspicious_terms = ("login", "verify", "kyc", "wallet", "payment", "claim", "refund",
                        "update-account", "secure-account", "banking", "otp")
    if host in shorteners or any(host.endswith("." + d) for d in shorteners):
        score += 25
        warnings.append("Shortened link hides the final destination.")
    try:
        ipaddress.ip_address(host.strip("[]"))
        score += 25
        warnings.append("Website uses a raw IP address instead of a normal domain.")
    except ValueError:
        pass
    if "xn--" in host:
        score += 25
        warnings.append("Internationalized/punycode domain needs extra verification.")
    if len(host) > 45 or host.count("-") >= 3:
        score += 10
        warnings.append("Unusual domain structure.")
    if parsed.scheme == "http":
        score += 10
        warnings.append("Connection does not use HTTPS.")
    full = (host + parsed.path + "?" + parsed.query).lower()
    matches = [term for term in suspicious_terms if term in full]
    if matches:
        score += min(10 * len(matches), 30)
        warnings.append("URL contains potentially deceptive words: " + ", ".join(matches[:4]) + ".")
    if not warnings:
        warnings.append("No obvious URL-pattern warning was found. Domain reputation was not checked.")
    verdict = result(score, warnings, check_type="link", url=value,
                     scan_method="local_url_pattern_analysis_only",
                     reputation_database="not_connected")
    verdict["status"] = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 20 else "NO OBVIOUS URL WARNING"
    verdict["disclaimer"] = "Local pattern check only. No live phishing database or website content was checked. This is not proof that the link is safe."
    return verdict


@app.post("/api/check-link")
async def check_link(data: LinkCheckRequest):
    return analyze_link_url(data.url)


@app.post("/api/check-apk")
async def check_apk(request: Request):
    # Raw application/octet-stream body; no APK is saved or executed.
    content = await request.body()
    if not content:
        raise HTTPException(status_code=400, detail="Select an APK file first.")
    if len(content) > 30 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="APK is larger than the 30 MB check limit.")
    digest = hashlib.sha256(content).hexdigest()
    warnings = []
    score = 0
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            names = set(archive.namelist())
            if "AndroidManifest.xml" not in names:
                warnings.append("AndroidManifest.xml is missing; this may not be a valid APK.")
                score += 45
            if not any(name.startswith("classes") and name.endswith(".dex") for name in names):
                warnings.append("No Android DEX code file was found.")
                score += 20
            # Android APK v2/v3 signatures live outside META-INF; this lightweight
            # ZIP inspection deliberately does not claim to verify APK signatures.
            # Binary Android XML is not fully decoded; inspect printable strings only.
            manifest_text = ""
            if "AndroidManifest.xml" in names:
                raw = archive.read("AndroidManifest.xml")[:2 * 1024 * 1024]
                manifest_text = (raw.decode("utf-8", errors="ignore") + " " +
                                 raw.decode("utf-16le", errors="ignore")).lower()
            indicators = {
                "REQUEST_INSTALL_PACKAGES": "Requests ability to install other packages.",
                "BIND_ACCESSIBILITY_SERVICE": "Accessibility service indicator; review why it is needed.",
                "SYSTEM_ALERT_WINDOW": "Overlay permission indicator; can be abused by deceptive apps.",
                "READ_SMS": "SMS-reading permission indicator.",
                "RECEIVE_SMS": "SMS-receiving permission indicator.",
                "READ_CALL_LOG": "Call-log access indicator.",
                "RECORD_AUDIO": "Microphone access indicator.",
                "REQUEST_DELETE_PACKAGES": "Requests ability to ask to delete packages.",
            }
            for key, explanation in indicators.items():
                if key.lower() in manifest_text:
                    warnings.append(explanation)
                    score += 8 if key not in ("READ_SMS", "RECEIVE_SMS") else 15
            if not warnings:
                warnings.append("Basic APK archive structure looks plausible. Manifest permissions and signer were not fully decoded or reputation-checked.")
    except (zipfile.BadZipFile, OSError):
        warnings.append("File is not a readable APK/ZIP archive.")
        score = 70

    score = min(score, 100)
    status = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 20 else "NO OBVIOUS STRUCTURE WARNING"
    return {
        "check_type": "apk", "status": status, "risk_score": score,
        "file_size": len(content), "sha256": digest,
        "warnings": warnings,
        "scan_method": "static_archive_structure_and_printable_manifest_indicators",
        "disclaimer": "This limited static check does not execute or install the APK, fully decode its manifest, verify its signing certificate, or query a malware database. No warning does not mean the APK is safe."
    }


@app.get("/")
async def home():
    # Backend root intentionally returns API information only.
    # The user-facing dashboard is hosted separately on the Render Static Site.
    return {
        "service": "Phone Rakshak Backend",
        "status": "ok",
        "message": "Backend API is running. Open the frontend dashboard to use the app.",
        "frontend": "https://phonerakshak-1.onrender.com/",
        "health": "/api/health",
        "api_docs": "/api/docs",
    }


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "service": "Phone Rakshak",
        "version": "4.3.0",
        "android_connected": DEVICE_STATUS["connected"],
        "automatic_device_monitoring": "limited_to_enabled_native_android_features",
    }


@app.get("/api/device/status")
async def device_status():
    return DEVICE_STATUS


@app.post("/api/device/status")
async def update_device_status(data: DeviceStatusRequest):
    DEVICE_STATUS.update(data.model_dump())
    DEVICE_STATUS["last_seen"] = now()
    return {"status": "received", "device": DEVICE_STATUS}


@app.post("/api/security-event")
async def security_event(data: SecurityEventRequest):
    analyzed = analyze_event(data)
    stored = add_event(analyzed)
    DEVICE_STATUS["connected"] = True
    DEVICE_STATUS["last_seen"] = now()
    return stored


@app.get("/api/events")
async def get_events(limit: int = 30):
    limit = min(max(limit, 1), 100)
    return {"events": list(EVENTS)[-limit:], "count": len(EVENTS)}


@app.get("/api")
async def api_info():
    return {
        "service": "Phone Rakshak",
        "status": "ok",
        "endpoints": [
            "/api/health",
            "/api/device/status",
            "/api/security-event",
            "/api/events",
            "/api/check-link",
            "/api/check-apk",
        ],
    }
