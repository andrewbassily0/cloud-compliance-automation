import json
import os
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException

app = FastAPI(title="HIS Mock")

EVIDENCE_DIR = os.getenv("EVIDENCE_DIR", "/evidence/runtime")
AUDIT_ENABLED = os.getenv("AUDIT_ENABLED", "true").lower() == "true"
RBAC_ENABLED = os.getenv("RBAC_ENABLED", "true").lower() == "true"
SESSION_TIMEOUT_MINUTES = int(os.getenv("SESSION_TIMEOUT_MINUTES", "15"))

USERS = {
    "admin1": {"password": "adminpass", "role": "admin"},
    "doctor1": {"password": "doctorpass", "role": "doctor"},
    "nurse1": {"password": "nursepass", "role": "nurse"},
}

TOKENS = {}  # token -> {user, role}

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def ensure_dir():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)

def write_json(path: str, data: dict):
    ensure_dir()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def append_audit(entry: dict):
    if not AUDIT_ENABLED:
        return
    ensure_dir()
    audit_path = os.path.join(EVIDENCE_DIR, "audit.jsonl")
    with open(audit_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

@app.on_event("startup")
def startup():
    write_json(
        os.path.join(EVIDENCE_DIR, "config_snapshot.json"),
        {
            "ts": now_iso(),
            "mfa_required": False,  # mock flag
            "session_timeout_minutes": SESSION_TIMEOUT_MINUTES,
            "rbac_enabled": RBAC_ENABLED,
            "audit_logging_enabled": AUDIT_ENABLED,
        },
    )

@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    response = await call_next(request)
    user = request.headers.get("x-user", "anonymous")
    role = request.headers.get("x-role", "unknown")
    append_audit(
        {
            "ts": now_iso(),
            "user": user,
            "role": role,
            "method": request.method,
            "path": request.url.path,
            "client_ip": request.client.host if request.client else None,
            "status": response.status_code,
        }
    )
    return response

@app.get("/health")
def health():
    return {"status": "ok", "ts": now_iso()}

@app.post("/login")
async def login(payload: dict):
    username = payload.get("username")
    password = payload.get("password")
    if not username or not password or username not in USERS:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if USERS[username]["password"] != password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    role = USERS[username]["role"]
    token = f"tok_{username}"
    TOKENS[token] = {"user": username, "role": role}
    return {"token": token, "role": role}

def auth(headers):
    token = headers.get("authorization", "").replace("Bearer ", "")
    if token not in TOKENS:
        raise HTTPException(status_code=401, detail="Missing/invalid token")
    return TOKENS[token]

@app.get("/patients")
def list_patients(request: Request):
    identity = auth(request.headers)
    return {
        "user": identity["user"],
        "patients": [
            {"id": "P001", "name": "Dummy Patient 1"},
            {"id": "P002", "name": "Dummy Patient 2"},
        ],
    }

@app.post("/patients")
async def create_patient(request: Request, payload: dict):
    identity = auth(request.headers)
    if RBAC_ENABLED and identity["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    name = payload.get("name", "Unnamed")
    return {"created": True, "id": "P999", "name": name, "by": identity["user"]}
