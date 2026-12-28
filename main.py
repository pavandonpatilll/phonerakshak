
import os
import re
import secrets
import ipaddress
from collections import deque
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, ConfigDict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_FILE = os.path.join(BASE_DIR, "index.html")

app = FastAPI(
    title="Phone Rakshak",
    description="Digital Fraud Risk Detection Platform",
    version="4.0.0",
    docs_url="/api/docs",
    redoc_url=None
)

allowed_origins = [
    item.strip()
    for item in os.getenv("PHONE_RAKSHAK_ALLOWED_ORIGINS", "").split(",")
    if item.strip()
]

if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Device-Key"]
    )

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    return response

EVENT_KEY = os.getenv("PHONE_RAKSHAK_DEVICE_KEY", "").strip()

# In-memory event history. This resets when the server restarts.
# Use a database for durable multi-instance production storage.
EVENTS = deque(maxlen=200)
DEVICE_STATUS = {
    "connected": False,
    "notification_access": False,
    "call_screening": False,
    "sms_protection": False,
    "app_checks": False,
    "privacy_monitoring": False,
    "last_seen": None
}

class SecurityEventRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    event_type: Literal[
        "call", "sms", "app", "permission", "notification", "link"
    ]
    title: str = Field(min_length=2, max_length=120)
    details: str = Field(default="", max_length=1000)
    source: str = Field(default="android", min_length=1, max_length=60)

class DeviceStatusRequest(BaseModel):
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
    "cashback claim", "account will be closed"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".work", ".buzz",
    ".gq", ".tk", ".ml", ".cf", ".rest"
}

SUSPICIOUS_TERMS = [
    "login", "verify", "secure", "bank", "kyc",
    "wallet", "reward", "claim", "free", "update",
    "payment", "refund"
]

EVENT_RULES = {
    "call": [
        ("otp", 35, "OTP-related risk indicator reported."),
        ("bank", 15, "Banking-related risk indicator reported."),
        ("remote access", 35, "Remote-access request indicator reported."),
        ("digital arrest", 50, "Possible digital-arrest scam indicator."),
        ("police", 10, "Caller authority-claim indicator reported."),
        ("urgent payment", 25, "Urgent payment request indicator reported.")
    ],
    "sms": [
        ("otp", 30, "OTP-related message indicator."),
        ("kyc", 25, "KYC-related message indicator."),
        ("prize", 20, "Prize or reward scam indicator."),
        ("payment", 20, "Payment request indicator."),
        ("http", 15, "Website link indicator."),
        ("digital arrest", 45, "Possible digital-arrest scam indicator.")
    ],
    "notification": [
        ("otp", 30, "OTP-related notification indicator."),
        ("payment", 20, "Payment-related notification indicator."),
        ("remote access", 30, "Remote-access indicator."),
        ("kyc", 25, "KYC-related notification indicator."),
        ("digital arrest", 45, "Possible digital-arrest scam indicator.")
    ],
    "app": [
        ("unknown source", 25, "Unverified installation source needs review."),
        ("sideload", 25, "App may have been installed outside an official store."),
        ("remote access", 35, "Remote-access app indicator."),
        ("accessibility", 20, "Accessibility access should be reviewed.")
    ],
    "permission": [
        ("accessibility", 20, "Accessibility permission event reported."),
        ("microphone", 15, "Microphone permission event reported."),
        ("camera", 15, "Camera permission event reported."),
        ("sms", 20, "SMS permission event reported."),
        ("contacts", 10, "Contacts permission event reported.")
    ],
    "link": [
        ("short link", 20, "Shortened link indicator."),
        ("login", 15, "Login-related link indicator."),
        ("kyc", 20, "KYC-related link indicator."),
        ("payment", 20, "Payment-related link indicator.")
    ]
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
        **extra
    }

def analyze_event(event):
    text = (event.title + " " + event.details).lower()
    score = 0
    warnings = []

    for term, points, warning in EVENT_RULES.get(event.event_type, []):
        if term in text:
            score += points
            warnings.append(warning)

    # Also check common scam phrases in notification and SMS text.
    if event.event_type in ("sms", "notification"):
        matched = [phrase for phrase in SCAM_WORDS if phrase in text]
        if matched:
            score += min(len(matched) * 12, 36)
            warnings.extend(
                ["Suspicious phrase detected: " + phrase for phrase in matched[:5]]
            )

        if re.search(
            r"(share|send|tell|provide|enter|give).{0,35}(otp|one.time.password)",
            text
        ):
            score += 25
            warnings.append("Possible request to share or enter an OTP.")

        if re.search(r"(https?://|www\.)", text):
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
        source=event.source
    )

def require_device_key(provided_key):
    # Configure PHONE_RAKSHAK_DEVICE_KEY in Render before connecting Android.
    if not EVENT_KEY:
        raise HTTPException(
            status_code=503,
            detail="Device event API is not configured. Set PHONE_RAKSHAK_DEVICE_KEY."
        )

    if not provided_key or not secrets.compare_digest(provided_key, EVENT_KEY):
        raise HTTPException(status_code=401, detail="Invalid device key.")

def add_event(event_data):
    stored = {
        "id": secrets.token_hex(12),
        **event_data
    }
    EVENTS.append(stored)
    return stored

@app.get("/")
async def home():
    if not os.path.isfile(INDEX_FILE):
        raise HTTPException(status_code=500, detail="index.html not found.")
    return FileResponse(INDEX_FILE)

@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "service": "Phone Rakshak",
        "version": "4.0.0",
        "event_api": "available_when_device_key_configured",
        "android_connected": DEVICE_STATUS["connected"],
        "automatic_device_monitoring": "requires_native_android_integration"
    }

@app.get("/api/device/status")
async def device_status():
    return DEVICE_STATUS

@app.post("/api/device/status")
async def update_device_status(
    data: DeviceStatusRequest,
    x_device_key: str = Header(default="")
):
    require_device_key(x_device_key)

    DEVICE_STATUS.update(data.model_dump())
    DEVICE_STATUS["last_seen"] = now()

    return {
        "status": "received",
        "device": DEVICE_STATUS
    }

@app.post("/api/security-event")
async def security_event(
    data: SecurityEventRequest,
    x_device_key: str = Header(default="")
):
    require_device_key(x_device_key)

    analyzed = analyze_event(data)
    stored = add_event(analyzed)

    DEVICE_STATUS["connected"] = True
    DEVICE_STATUS["last_seen"] = now()

    return stored

@app.get("/api/events")
async def get_events(limit: int = 30):
    limit = min(max(limit, 1), 100)
    return {
        "events": list(EVENTS)[-limit:],
        "count": len(EVENTS)
    }

@app.get("/api")
async def api_info():
    return {
        "service": "Phone Rakshak",
        "status": "ok",
        "endpoints": [
            "/api/health",
            "/api/device/status",
            "/api/security-event",
            "/api/events"
        ]
    }
