"""
Enhanced HIS Mock Application with SeHE Technical Safeguards
Implements: REQ-001, REQ-002, REQ-005, REQ-006, REQ-007, REQ-010, REQ-011, REQ-028, REQ-030, 
           REQ-032, REQ-036, REQ-038, REQ-040, REQ-041, REQ-042, REQ-045, REQ-048
"""

import json
import os
import hashlib
import secrets
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
from fastapi import FastAPI, Request, HTTPException, Header
from pydantic import BaseModel
from app.encryption import get_encryption_service, get_sensitive_fields

# Initialize encryption service
encryption_service = get_encryption_service()

app = FastAPI(title="HIS Mock - SeHE Enhanced")

# Configuration
EVIDENCE_DIR = os.getenv("EVIDENCE_DIR", "/evidence/runtime")
AUDIT_ENABLED = os.getenv("AUDIT_ENABLED", "true").lower() == "true"
RBAC_ENABLED = os.getenv("RBAC_ENABLED", "true").lower() == "true"
SESSION_TIMEOUT_MINUTES = int(os.getenv("SESSION_TIMEOUT_MINUTES", "30"))  # REQ-030
MFA_ENABLED = os.getenv("MFA_ENABLED", "true").lower() == "true"  # REQ-032

# In-memory storage (في الواقع ستكون قاعدة بيانات)
USERS = {
    "admin1": {
        "password": "adminpass",
        "role": "admin",
        "mfa_enabled": True,
        "mfa_secret": "JBSWY3DPEHPK3PXP",  # Mock secret
        "certificate_verified": False,
    },
    "doctor1": {
        "password": "doctorpass",
        "role": "doctor",
        "mfa_enabled": True,
        "mfa_secret": "JBSWY3DPEHPK3PXQ",
        "certificate_verified": False,
    },
    "nurse1": {
        "password": "nursepass",
        "role": "nurse",
        "mfa_enabled": False,
        "mfa_secret": None,
        "certificate_verified": False,
    },
}

# REQ-042: Role-based permissions (RBAC)
ROLE_PERMISSIONS = {
    "admin": ["read_phi", "write_phi", "delete_phi", "manage_users", "access_audit_logs"],
    "doctor": ["read_phi", "write_phi"],
    "nurse": ["read_phi"],
}

# Sessions storage: token -> session_info
SESSIONS = {}  # token -> {user, role, created_at, last_activity, is_break_glass}

# PHI storage with soft delete and versioning
PHI_RECORDS = {}  # id -> {patient_id, data, hash, sensitivity_level, deleted_at, version, history, created_at, created_by}

# Pydantic models
class LoginRequest(BaseModel):
    username: str
    password: str

class MFAVerifyRequest(BaseModel):
    username: str
    mfa_code: str
    temp_token: str

class CreatePHIRequest(BaseModel):
    patient_id: str
    data: Dict[str, Any]
    sensitivity_level: str = "NORMAL"  # REQ-040: NORMAL, SENSITIVE, HIGHLY_SENSITIVE

class UpdatePHIRequest(BaseModel):
    data: Dict[str, Any]
    reason: str

class BreakGlassRequest(BaseModel):
    reason: str

# ===== UTILITY FUNCTIONS =====

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def ensure_dir():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)

def write_json(path: str, data: dict):
    ensure_dir()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def append_audit(entry: dict):
    """REQ-045, REQ-048: Comprehensive audit logging"""
    if not AUDIT_ENABLED:
        return
    ensure_dir()
    audit_path = os.path.join(EVIDENCE_DIR, "audit.jsonl")
    with open(audit_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

def calculate_hash(data: Any) -> str:
    """REQ-005: Data integrity verification using SHA-256"""
    data_str = json.dumps(data, sort_keys=True)
    return hashlib.sha256(data_str.encode()).hexdigest()

def verify_hash(data: Any, expected_hash: str) -> bool:
    """REQ-005: Verify data integrity"""
    return calculate_hash(data) == expected_hash

def is_remote_ip(client_ip: str) -> bool:
    """REQ-032: Determine if IP is remote (external)"""
    # Check for private IP ranges: 10.x, 192.168.x, 172.16-31.x, 127.x
    if client_ip.startswith("10.") or client_ip.startswith("192.168.") or client_ip.startswith("127."):
        return False
    if client_ip.startswith("172."):
        # Check 172.16.0.0 to 172.31.255.255
        parts = client_ip.split(".")
        if len(parts) >= 2:
            second_octet = int(parts[1])
            if 16 <= second_octet <= 31:
                return False
    return True

def generate_token() -> str:
    """Generate secure random token"""
    return secrets.token_urlsafe(32)

def check_permission(role: str, action: str) -> bool:
    """REQ-001: RBAC permission check"""
    if not RBAC_ENABLED:
        return True
    return action in ROLE_PERMISSIONS.get(role, [])

def check_sensitive_data_access(role: str, sensitivity_level: str) -> bool:
    """REQ-041: ABAC for sensitive data"""
    # HIGHLY_SENSITIVE can only be accessed by doctors and admins
    if sensitivity_level == "HIGHLY_SENSITIVE":
        return role in ["doctor", "admin"]
    # SENSITIVE can be accessed by doctors, nurses, and admins
    elif sensitivity_level == "SENSITIVE":
        return role in ["doctor", "nurse", "admin"]
    # NORMAL can be accessed by all
    return True

def get_session(token: str) -> Optional[Dict]:
    """Get session and check timeout (REQ-030)"""
    if token not in SESSIONS:
        return None
    
    session = SESSIONS[token]
    now = datetime.now(timezone.utc)
    last_activity = datetime.fromisoformat(session["last_activity"])
    
    # REQ-030: Check if session has timed out (30 minutes of inactivity)
    timeout_delta = timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    if now - last_activity > timeout_delta:
        # Session expired
        del SESSIONS[token]
        return None
    
    # Update last activity (rolling session)
    session["last_activity"] = now.isoformat()
    return session

# ===== STARTUP =====

@app.on_event("startup")
def startup():
    write_json(
        os.path.join(EVIDENCE_DIR, "config_snapshot.json"),
        {
            "ts": now_iso(),
            "mfa_required": MFA_ENABLED,
            "session_timeout_minutes": SESSION_TIMEOUT_MINUTES,
            "rbac_enabled": RBAC_ENABLED,
            "audit_logging_enabled": AUDIT_ENABLED,
            "certificate_verification_enabled": True,  # REQ-036
            "soft_delete_enabled": True,  # REQ-010
            "data_integrity_enabled": True,  # REQ-005
            "encryption_enabled": True,  # REQ-007
        },
    )

# ===== MIDDLEWARE =====

@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    """REQ-045, REQ-048: Audit all requests"""
    start_time = datetime.now(timezone.utc)
    
    # Extract session info
    auth_header = request.headers.get("authorization", "")
    token = auth_header.replace("Bearer ", "") if auth_header else None
    session = get_session(token) if token else None
    
    user = session["user"] if session else "anonymous"
    role = session["role"] if session else "unknown"
    is_break_glass = session.get("is_break_glass", False) if session else False
    
    # Process request
    response = await call_next(request)
    
    # REQ-048: Comprehensive audit log entry
    audit_entry = {
        "timestamp": start_time.isoformat(),  # REQ-048: تاريخ ووقت الطلب
        "actorId": user,  # REQ-048: معرف الشخص/النظام
        "actorType": "USER",
        "action": f"{request.method}_{request.url.path}",  # REQ-048: نوع الإجراء
        "resourceType": "API",
        "resourceId": request.url.path,  # REQ-048: معرف المورد
        "outcome": "SUCCESS" if response.status_code < 400 else "FAILURE",  # REQ-048: نتيجة الإجراء
        "isBreakGlass": is_break_glass,  # REQ-048: هل كان break-glass
        "isSensitive": False,  # Will be updated by specific endpoints
        "sourceIp": request.client.host if request.client else None,
        "userAgent": request.headers.get("user-agent"),
        "method": request.method,
        "path": request.url.path,
        "status": response.status_code,
    }
    
    append_audit(audit_entry)
    return response

# ===== AUTHENTICATION ENDPOINTS =====

@app.get("/health")
def health():
    return {"status": "ok", "ts": now_iso()}

@app.post("/login")
async def login(request: Request, payload: LoginRequest):
    """REQ-006: User authentication with optional MFA (REQ-032)"""
    username = payload.username
    password = payload.password
    
    # Validate credentials
    if username not in USERS or USERS[username]["password"] != password:
        append_audit({
            "timestamp": now_iso(),
            "actorId": username,
            "action": "LOGIN_FAILED",
            "outcome": "FAILURE",
            "reason": "Invalid credentials",
            "sourceIp": request.client.host if request.client else None,
        })
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    user_info = USERS[username]
    client_ip = request.client.host if request.client else "unknown"
    
    # REQ-036: Check for client certificate (mock)
    client_cert = request.headers.get("x-client-cert")
    if not client_cert:
        append_audit({
            "timestamp": now_iso(),
            "actorId": username,
            "action": "LOGIN_FAILED",
            "outcome": "FAILURE",
            "reason": "Missing client certificate",
            "sourceIp": client_ip,
        })
        raise HTTPException(status_code=401, detail="Client certificate required")
    
    # REQ-032: Check if MFA is required (for remote access)
    if MFA_ENABLED and is_remote_ip(client_ip) and user_info["mfa_enabled"]:
        # Generate temporary token for MFA flow
        temp_token = generate_token()
        SESSIONS[temp_token] = {
            "user": username,
            "role": user_info["role"],
            "mfa_pending": True,
            "created_at": now_iso(),
            "last_activity": now_iso(),
        }
        
        append_audit({
            "timestamp": now_iso(),
            "actorId": username,
            "action": "LOGIN_MFA_REQUIRED",
            "outcome": "SUCCESS",
            "sourceIp": client_ip,
        })
        
        return {
            "requires_mfa": True,
            "temp_token": temp_token,
            "message": "MFA verification required for remote access"
        }
    
    # Create session
    token = generate_token()
    SESSIONS[token] = {
        "user": username,
        "role": user_info["role"],
        "created_at": now_iso(),
        "last_activity": now_iso(),
        "is_break_glass": False,
    }
    
    append_audit({
        "timestamp": now_iso(),
        "actorId": username,
        "action": "LOGIN_SUCCESS",
        "outcome": "SUCCESS",
        "sourceIp": client_ip,
    })
    
    return {"token": token, "user": username, "role": user_info["role"]}

@app.post("/mfa/verify")
async def verify_mfa(request: Request, payload: MFAVerifyRequest):
    """REQ-032: Verify MFA code"""
    temp_token = payload.temp_token
    
    if temp_token not in SESSIONS:
        raise HTTPException(status_code=401, detail="Invalid temporary token")
    
    session = SESSIONS[temp_token]
    
    if not session.get("mfa_pending"):
        raise HTTPException(status_code=400, detail="MFA not pending for this session")
    
    username = session["user"]
    user_info = USERS[username]
    
    # Mock MFA verification (in reality, use TOTP library)
    # For testing, accept "123456" as valid code
    if payload.mfa_code != "123456":
        append_audit({
            "timestamp": now_iso(),
            "actorId": username,
            "action": "MFA_VERIFICATION_FAILED",
            "outcome": "FAILURE",
            "sourceIp": request.client.host if request.client else None,
        })
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    
    # MFA successful - convert temp token to full session
    del SESSIONS[temp_token]
    
    # Create new session token
    token = generate_token()
    SESSIONS[token] = {
        "user": username,
        "role": user_info["role"],
        "created_at": now_iso(),
        "last_activity": now_iso(),
        "is_break_glass": False,
    }
    
    append_audit({
        "timestamp": now_iso(),
        "actorId": username,
        "action": "MFA_VERIFICATION_SUCCESS",
        "outcome": "SUCCESS",
        "sourceIp": request.client.host if request.client else None,
    })
    
    return {"token": token, "user": username, "role": user_info["role"]}

@app.post("/break-glass")
async def break_glass_access(request: Request, payload: BreakGlassRequest, authorization: str = Header(None)):
    """REQ-028: Emergency break-glass access"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # Enable break-glass mode for this session
    session["is_break_glass"] = True
    session["break_glass_reason"] = payload.reason
    session["break_glass_activated_at"] = now_iso()
    
    # REQ-028: Log break-glass activation
    append_audit({
        "timestamp": now_iso(),
        "actorId": session["user"],
        "action": "BREAK_GLASS_ACTIVATED",
        "outcome": "SUCCESS",
        "isBreakGlass": True,
        "reason": payload.reason,
        "sourceIp": request.client.host if request.client else None,
    })
    
    return {
        "break_glass_enabled": True,
        "reason": payload.reason,
        "warning": "All actions will be logged as break-glass access"
    }

# ===== PHI ENDPOINTS =====

@app.post("/phi")
async def create_phi(
    request: Request,
    payload: CreatePHIRequest,
    authorization: str = Header(None)
):
    """REQ-007, REQ-040: Create new PHI record with encryption"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # REQ-001: Check permission
    if not check_permission(session["role"], "write_phi"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # REQ-041: Check ABAC for sensitive data
    if not check_sensitive_data_access(session["role"], payload.sensitivity_level):
        append_audit({
            "timestamp": now_iso(),
            "actorId": session["user"],
            "action": "PHI_CREATE_DENIED",
            "outcome": "FAILURE",
            "isSensitive": True,
            "reason": f"Insufficient permissions for {payload.sensitivity_level} data",
            "sourceIp": request.client.host if request.client else None,
        })
        raise HTTPException(status_code=403, detail=f"Insufficient permissions for {payload.sensitivity_level} data")
    
    # REQ-007: Encrypt sensitive fields based on sensitivity level
    fields_to_encrypt = get_sensitive_fields(payload.sensitivity_level)
    if fields_to_encrypt:
        encrypted_data = encryption_service.encrypt_dict(payload.data, fields_to_encrypt)
    else:
        encrypted_data = payload.data
    
    # REQ-005: Calculate integrity hash
    data_hash = calculate_hash(encrypted_data)
    
    # Generate PHI ID
    phi_id = f"PHI_{len(PHI_RECORDS) + 1:04d}"
    
    # Store record with proper structure
    PHI_RECORDS[phi_id] = {
        "phi_id": phi_id,
        "patient_id": payload.patient_id,
        "data": encrypted_data,  # Encrypted data
        "hash": data_hash,
        "sensitivity_level": payload.sensitivity_level,
        "deleted_at": None,
        "version": 1,
        "history": [],  # Initialize history
        "created_at": now_iso(),
        "created_by": session["user"],
    }
    
    # Audit log
    append_audit({
        "timestamp": now_iso(),
        "actorId": session["user"],
        "action": "PHI_CREATED",
        "resourceType": "PHI",
        "resourceId": phi_id,
        "outcome": "SUCCESS",
        "isSensitive": payload.sensitivity_level != "NORMAL",
        "sourceIp": request.client.host if request.client else None,
        "requestDetails": {"encrypted_fields": fields_to_encrypt, "sensitivity": payload.sensitivity_level},
    })
    
    return {
        "created": True,
        "phi_id": phi_id,
        "hash": data_hash,
        "encrypted_fields": fields_to_encrypt,
        "sensitivity_level": payload.sensitivity_level
    }

@app.get("/phi/{phi_id}")
async def get_phi(
    request: Request,
    phi_id: str,
    authorization: str = Header(None)
):
    """REQ-007, REQ-040: Retrieve PHI record with decryption"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # Check if PHI exists
    if phi_id not in PHI_RECORDS:
        raise HTTPException(status_code=404, detail="PHI not found")
    
    record = PHI_RECORDS[phi_id]
    
    # REQ-010: Check if deleted
    if record.get("deleted_at"):
        raise HTTPException(status_code=404, detail="PHI has been deleted")
    
    # REQ-001: Check permission
    if not check_permission(session["role"], "read_phi"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # REQ-041: Check ABAC for sensitive data (allow break-glass)
    if not check_sensitive_data_access(session["role"], record["sensitivity_level"]) and not session.get("is_break_glass"):
        append_audit({
            "timestamp": now_iso(),
            "actorId": session["user"],
            "action": "PHI_READ_DENIED",
            "resourceId": phi_id,
            "outcome": "FAILURE",
            "isSensitive": True,
            "reason": f"Insufficient permissions for {record['sensitivity_level']} data",
            "sourceIp": request.client.host if request.client else None,
        })
        raise HTTPException(status_code=403, detail=f"Insufficient permissions for {record['sensitivity_level']} data")
    
    # REQ-005: Verify data integrity
    if not verify_hash(record["data"], record["hash"]):
        append_audit({
            "timestamp": now_iso(),
            "actorId": session["user"],
            "action": "PHI_INTEGRITY_VIOLATION",
            "resourceId": phi_id,
            "outcome": "FAILURE",
            "isSensitive": True,
            "reason": "Data integrity check failed",
            "sourceIp": request.client.host if request.client else None,
        })
        raise HTTPException(status_code=500, detail="Data integrity check failed")
    
    # REQ-007: Decrypt sensitive fields
    fields_to_decrypt = get_sensitive_fields(record["sensitivity_level"])
    if fields_to_decrypt:
        decrypted_data = encryption_service.decrypt_dict(record["data"], fields_to_decrypt)
    else:
        decrypted_data = record["data"]
    
    # Audit log
    append_audit({
        "timestamp": now_iso(),
        "actorId": session["user"],
        "action": "PHI_READ",
        "resourceType": "PHI",
        "resourceId": phi_id,
        "outcome": "SUCCESS",
        "isSensitive": record["sensitivity_level"] != "NORMAL",
        "isBreakGlass": session.get("is_break_glass", False),
        "sourceIp": request.client.host if request.client else None,
    })
    
    return {
        "phi_id": record["phi_id"],
        "patient_id": record["patient_id"],
        "data": decrypted_data,  # Decrypted data
        "sensitivity_level": record["sensitivity_level"],
        "version": record["version"],
        "created_at": record["created_at"],
        "created_by": record["created_by"]
    }

@app.get("/phi")
def list_phi(request: Request, authorization: str = Header(None)):
    """REQ-001: List PHI with RBAC"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # REQ-001: Check permission
    if not check_permission(session["role"], "read_phi"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # Return only non-deleted records
    active_records = {
        phi_id: {
            "phi_id": phi_id,
            "patient_id": record["patient_id"],
            "sensitivity_level": record["sensitivity_level"],
            "version": record["version"],
        }
        for phi_id, record in PHI_RECORDS.items()
        if record.get("deleted_at") is None
    }
    
    return {"user": session["user"], "phi_records": list(active_records.values())}

@app.put("/phi/{phi_id}")
async def update_phi(
    request: Request,
    phi_id: str,
    payload: UpdatePHIRequest,
    authorization: str = Header(None)
):
    """REQ-011: Update PHI with versioning"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # Check if PHI exists
    if phi_id not in PHI_RECORDS:
        raise HTTPException(status_code=404, detail="PHI not found")
    
    record = PHI_RECORDS[phi_id]
    
    if record.get("deleted_at"):
        raise HTTPException(status_code=400, detail="Cannot update deleted record")
    
    # REQ-001: Check permission
    if not check_permission(session["role"], "write_phi"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # REQ-011: Save current version to history
    record["history"].append({
        "version": record["version"],
        "data": record["data"],
        "hash": record["hash"],
        "updated_at": now_iso(),
        "updated_by": session["user"],
        "reason": payload.reason,
    })
    
    # Update data
    updated_data = {**record["data"], **payload.data}
    new_hash = calculate_hash(updated_data)
    
    record["data"] = updated_data
    record["hash"] = new_hash
    record["version"] += 1
    
    # Audit log
    append_audit({
        "timestamp": now_iso(),
        "actorId": session["user"],
        "action": "PHI_UPDATED",
        "resourceType": "PHI",
        "resourceId": phi_id,
        "outcome": "SUCCESS",
        "isSensitive": record["sensitivity_level"] != "NORMAL",
        "reason": payload.reason,
        "sourceIp": request.client.host if request.client else None,
        "requestDetails": {"previous_version": record["version"] - 1, "new_version": record["version"]},
    })
    
    return {"updated": True, "phi_id": phi_id, "new_version": record["version"]}

@app.delete("/phi/{phi_id}")
async def delete_phi(
    request: Request,
    phi_id: str,
    authorization: str = Header(None)
):
    """REQ-010: Soft delete PHI (no permanent deletion)"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # Check if PHI exists
    if phi_id not in PHI_RECORDS:
        raise HTTPException(status_code=404, detail="PHI not found")
    
    record = PHI_RECORDS[phi_id]
    
    if record.get("deleted_at"):
        raise HTTPException(status_code=400, detail="PHI already deleted")
    
    # REQ-001: Check permission
    if not check_permission(session["role"], "delete_phi"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # REQ-010: Soft delete only
    record["deleted_at"] = now_iso()
    record["deleted_by"] = session["user"]
    
    # Audit log
    append_audit({
        "timestamp": now_iso(),
        "actorId": session["user"],
        "action": "PHI_SOFT_DELETED",
        "resourceType": "PHI",
        "resourceId": phi_id,
        "outcome": "SUCCESS",
        "isSensitive": record["sensitivity_level"] != "NORMAL",
        "sourceIp": request.client.host if request.client else None,
    })
    
    return {"deleted": True, "phi_id": phi_id, "note": "Soft delete - data retained"}

# ===== AUDIT ENDPOINTS =====

@app.get("/audit")
def get_audit_logs(request: Request, authorization: str = Header(None)):
    """REQ-045: Retrieve audit logs (admin only)"""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    token = authorization.replace("Bearer ", "")
    session = get_session(token)
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    
    # REQ-001: Check permission (admin only)
    if not check_permission(session["role"], "access_audit_logs"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    
    # Read audit log
    audit_path = os.path.join(EVIDENCE_DIR, "audit.jsonl")
    if not os.path.exists(audit_path):
        return {"audit_logs": []}
    
    with open(audit_path, "r", encoding="utf-8") as f:
        logs = [json.loads(line) for line in f]
    
    return {"audit_logs": logs}
