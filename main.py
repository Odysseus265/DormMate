from flask import Flask, render_template, request, redirect, url_for, session, jsonify, abort, g
from werkzeug.utils import secure_filename
import json
import os
import uuid
from datetime import datetime, timedelta
import random
import bcrypt
import re
import secrets
import base64
import hashlib
try:
    import pyotp
    TOTP_AVAILABLE = True
except ImportError:
    TOTP_AVAILABLE = False
import html
from functools import wraps
import time
import logging
from urllib.parse import urlparse, urljoin

from matcher import MatchingAlgorithm


app = Flask(__name__)

# Use a fixed secret key so sessions persist across server restarts
# In production, use environment variable: os.environ.get("SECRET_KEY")
FIXED_SECRET_KEY = "dormmate_dev_secret_key_2024_secure_session_persistence_xyz123"
app.secret_key = os.environ.get("SECRET_KEY", FIXED_SECRET_KEY)

# Security configurations
app.config['SESSION_COOKIE_SECURE'] = False  # Set True in production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevent JavaScript access to session cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)  # Sessions last 7 days
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024  # 25MB max request size

# Setup security logging
logging.basicConfig(
    filename='security.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
security_logger = logging.getLogger('security')

# Setup audit logging for authentication events
audit_logger = logging.getLogger('audit')
audit_handler = logging.FileHandler('audit.log')
audit_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
audit_logger.addHandler(audit_handler)
audit_logger.setLevel(logging.INFO)


# ===== ACCOUNT LOCKOUT SYSTEM =====
# Prevents brute force attacks by locking accounts after failed attempts
# NOTE: Relaxed for testing - restore to 5/900/300 for production

failed_login_attempts = {}  # {email: {"count": int, "first_attempt": timestamp, "locked_until": timestamp}}
MAX_LOGIN_ATTEMPTS = 100  # Relaxed for testing (was 5)
LOCKOUT_DURATION = 60  # 1 minute for testing (was 900 = 15 min)
ATTEMPT_WINDOW = 60  # 1 minute for testing (was 300 = 5 min)


def check_account_lockout(email):
    """Check if an account is currently locked out.
    
    Returns:
        tuple: (is_locked: bool, remaining_seconds: int)
    """
    if email not in failed_login_attempts:
        return False, 0
    
    attempt_data = failed_login_attempts[email]
    current_time = time.time()
    
    # Check if currently locked
    if attempt_data.get("locked_until"):
        if current_time < attempt_data["locked_until"]:
            remaining = int(attempt_data["locked_until"] - current_time)
            return True, remaining
        else:
            # Lockout expired, reset
            del failed_login_attempts[email]
            return False, 0
    
    return False, 0


def record_failed_login(email, ip):
    """Record a failed login attempt and potentially lock the account.
    
    Returns:
        tuple: (is_now_locked: bool, attempts_remaining: int)
    """
    current_time = time.time()
    
    if email not in failed_login_attempts:
        failed_login_attempts[email] = {
            "count": 0,
            "first_attempt": current_time,
            "ips": []
        }
    
    attempt_data = failed_login_attempts[email]
    
    # Reset if outside the attempt window
    if current_time - attempt_data["first_attempt"] > ATTEMPT_WINDOW:
        attempt_data = {
            "count": 0,
            "first_attempt": current_time,
            "ips": []
        }
        failed_login_attempts[email] = attempt_data
    
    attempt_data["count"] += 1
    attempt_data["ips"].append(ip)
    
    # Log the failed attempt
    audit_logger.warning(f"FAILED_LOGIN: email={email}, ip={ip}, attempt={attempt_data['count']}/{MAX_LOGIN_ATTEMPTS}")
    
    # Check if we should lock the account
    if attempt_data["count"] >= MAX_LOGIN_ATTEMPTS:
        attempt_data["locked_until"] = current_time + LOCKOUT_DURATION
        audit_logger.warning(f"ACCOUNT_LOCKED: email={email}, duration={LOCKOUT_DURATION}s, ips={attempt_data['ips']}")
        return True, 0
    
    return False, MAX_LOGIN_ATTEMPTS - attempt_data["count"]


def clear_failed_login(email):
    """Clear failed login attempts after successful login."""
    if email in failed_login_attempts:
        del failed_login_attempts[email]


# ===== PASSWORD STRENGTH VALIDATION =====
# NIST SP 800-63B compliant password requirements

COMMON_PASSWORDS = {
    'password', '123456', '12345678', 'qwerty', 'abc123', 'monkey', 'letmein',
    'dragon', '111111', 'baseball', 'iloveyou', 'trustno1', 'sunshine', 'master',
    'welcome', 'shadow', 'ashley', 'football', 'jesus', 'michael', 'ninja',
    'mustang', 'password1', '123456789', 'adobe123', 'admin', 'login', 'passw0rd',
    'hello', 'charlie', 'donald', 'password123', 'qwerty123', '1234567890'
}


def validate_password_strength(password, email=None, name=None):
    """Validate password strength according to NIST SP 800-63B guidelines.
    
    Requirements:
    - Minimum 8 characters (NIST recommends 8+)
    - Maximum 128 characters (prevent DoS)
    - Not in common password list
    - Not similar to email/username
    - Contains variety (not all same character)
    
    Returns:
        tuple: (is_valid: bool, error_message: str, strength_score: int 0-100)
    """
    if not password:
        return False, "Password is required.", 0
    
    # Length checks
    if len(password) < 8:
        return False, "Password must be at least 8 characters long.", 10
    
    if len(password) > 128:
        return False, "Password must be less than 128 characters.", 0
    
    # Check against common passwords
    if password.lower() in COMMON_PASSWORDS:
        return False, "This password is too common. Please choose a stronger password.", 15
    
    # Check if password contains email or name
    if email:
        email_local = email.split('@')[0].lower()
        if len(email_local) > 3 and email_local in password.lower():
            return False, "Password should not contain your email address.", 20
    
    if name:
        name_lower = name.lower().replace(' ', '')
        if len(name_lower) > 3 and name_lower in password.lower():
            return False, "Password should not contain your name.", 20
    
    # Check for all same character
    if len(set(password)) == 1:
        return False, "Password cannot be all the same character.", 5
    
    # Check for simple sequences
    sequences = ['123456789', '987654321', 'abcdefgh', 'qwertyui', 'asdfghjk']
    for seq in sequences:
        if seq in password.lower():
            return False, "Password contains a simple sequence. Please choose something more complex.", 15
    
    # Calculate strength score
    score = 0
    
    # Length bonus (up to 30 points)
    score += min(30, len(password) * 2)
    
    # Character variety bonus
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
    
    variety_count = sum([has_lower, has_upper, has_digit, has_special])
    score += variety_count * 15  # Up to 60 points
    
    # Uniqueness bonus (unique characters ratio)
    uniqueness = len(set(password)) / len(password)
    score += int(uniqueness * 10)  # Up to 10 points
    
    score = min(100, score)
    
    return True, "Password meets requirements.", score


# ===== SESSION SECURITY =====
# Session fingerprinting and concurrent session management

active_sessions = {}  # {user_id: [{"session_id": str, "fingerprint": str, "created": timestamp, "last_active": timestamp, "ip": str}]}
MAX_CONCURRENT_SESSIONS = 3


def generate_session_fingerprint():
    """Generate a fingerprint for the current session based on client characteristics.
    
    This helps detect session hijacking attempts.
    """
    components = [
        request.headers.get('User-Agent', ''),
        request.headers.get('Accept-Language', ''),
        request.headers.get('Accept-Encoding', ''),
    ]
    fingerprint_str = '|'.join(components)
    return hashlib.sha256(fingerprint_str.encode()).hexdigest()[:32]


def create_user_session(user_id):
    """Create a new authenticated session for a user.
    
    Manages concurrent sessions and generates session tokens.
    """
    session_id = secrets.token_urlsafe(32)
    fingerprint = generate_session_fingerprint()
    current_time = time.time()
    ip = request.remote_addr or "unknown"
    
    session_data = {
        "session_id": session_id,
        "fingerprint": fingerprint,
        "created": current_time,
        "last_active": current_time,
        "ip": ip
    }
    
    if user_id not in active_sessions:
        active_sessions[user_id] = []
    
    # Clean up expired sessions (older than 7 days)
    active_sessions[user_id] = [
        s for s in active_sessions[user_id]
        if current_time - s["created"] < 604800  # 7 days
    ]
    
    # Enforce max concurrent sessions (remove oldest if exceeded)
    while len(active_sessions[user_id]) >= MAX_CONCURRENT_SESSIONS:
        oldest = min(active_sessions[user_id], key=lambda x: x["last_active"])
        active_sessions[user_id].remove(oldest)
        audit_logger.info(f"SESSION_REVOKED: user_id={user_id}, reason=max_sessions_exceeded")
    
    active_sessions[user_id].append(session_data)
    
    audit_logger.info(f"SESSION_CREATED: user_id={user_id}, ip={ip}, session_id={session_id[:8]}...")
    
    return session_id, fingerprint


def validate_session(user_id, session_id, check_fingerprint=True):
    """Validate that a session is legitimate and active.
    
    Returns:
        tuple: (is_valid: bool, reason: str)
    """
    if user_id not in active_sessions:
        return False, "No active sessions"
    
    current_fingerprint = generate_session_fingerprint()
    
    for session_data in active_sessions[user_id]:
        if session_data["session_id"] == session_id:
            # Check fingerprint to detect session hijacking
            if check_fingerprint and session_data["fingerprint"] != current_fingerprint:
                audit_logger.warning(
                    f"SESSION_FINGERPRINT_MISMATCH: user_id={user_id}, "
                    f"expected={session_data['fingerprint'][:8]}..., got={current_fingerprint[:8]}..."
                )
                return False, "Session fingerprint mismatch - possible hijacking attempt"
            
            # Update last active time
            session_data["last_active"] = time.time()
            return True, "Valid"
    
    return False, "Session not found"


def revoke_session(user_id, session_id=None):
    """Revoke a specific session or all sessions for a user."""
    if user_id not in active_sessions:
        return
    
    if session_id:
        active_sessions[user_id] = [
            s for s in active_sessions[user_id]
            if s["session_id"] != session_id
        ]
        audit_logger.info(f"SESSION_REVOKED: user_id={user_id}, session_id={session_id[:8]}...")
    else:
        count = len(active_sessions[user_id])
        active_sessions[user_id] = []
        audit_logger.info(f"ALL_SESSIONS_REVOKED: user_id={user_id}, count={count}")


def get_user_sessions(user_id):
    """Get all active sessions for a user (for security settings page)."""
    if user_id not in active_sessions:
        return []
    
    current_time = time.time()
    sessions = []
    
    for s in active_sessions[user_id]:
        sessions.append({
            "session_id": s["session_id"][:8] + "...",  # Truncate for display
            "ip": s["ip"],
            "created": datetime.fromtimestamp(s["created"]).strftime("%Y-%m-%d %H:%M"),
            "last_active": datetime.fromtimestamp(s["last_active"]).strftime("%Y-%m-%d %H:%M"),
            "is_current": s["session_id"] == session.get("session_token")
        })
    
    return sessions


# ===== TWO-FACTOR AUTHENTICATION (2FA) =====
# TOTP-based 2FA compatible with Google Authenticator, Authy, etc.

def generate_2fa_secret():
    """Generate a new TOTP secret for 2FA setup."""
    if not TOTP_AVAILABLE:
        return None
    return pyotp.random_base32()


def get_2fa_qr_uri(secret, email, issuer="DormMate"):
    """Generate the provisioning URI for QR code generation."""
    if not TOTP_AVAILABLE:
        return None
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name=issuer)


def verify_2fa_code(secret, code):
    """Verify a TOTP code against the secret.
    
    Allows for clock drift of ±1 interval (30 seconds).
    """
    if not TOTP_AVAILABLE or not secret:
        return False
    
    try:
        totp = pyotp.TOTP(secret)
        # valid_window=1 allows codes from 30 seconds ago/ahead
        return totp.verify(code, valid_window=1)
    except Exception:
        return False


def generate_backup_codes(count=10):
    """Generate backup codes for 2FA recovery.
    
    Each code is 8 characters, alphanumeric, single-use.
    """
    codes = []
    for _ in range(count):
        code = secrets.token_hex(4).upper()  # 8 character hex string
        codes.append(code)
    return codes


# ===== SECURITY AUDIT LOGGING =====
# Comprehensive logging for security-relevant events

def log_security_event(event_type, user_id=None, details=None, severity="INFO"):
    """Log a security-relevant event to the audit log.
    
    Event types:
    - LOGIN_SUCCESS, LOGIN_FAILED, LOGOUT
    - PASSWORD_CHANGED, PASSWORD_RESET_REQUESTED
    - 2FA_ENABLED, 2FA_DISABLED, 2FA_VERIFIED, 2FA_FAILED
    - SESSION_CREATED, SESSION_REVOKED, SESSION_HIJACK_ATTEMPT
    - ACCOUNT_LOCKED, ACCOUNT_UNLOCKED
    - PROFILE_UPDATED, EMAIL_CHANGED
    - ADMIN_ACTION, SUSPICIOUS_ACTIVITY
    """
    ip = request.remote_addr if request else "system"
    user_agent = request.headers.get('User-Agent', 'unknown')[:100] if request else "system"
    
    log_entry = {
        "event": event_type,
        "user_id": user_id,
        "ip": ip,
        "user_agent": user_agent,
        "details": details,
        "timestamp": datetime.now().isoformat()
    }
    
    log_message = f"{event_type}: user_id={user_id}, ip={ip}, details={details}"
    
    if severity == "WARNING":
        audit_logger.warning(log_message)
    elif severity == "ERROR":
        audit_logger.error(log_message)
    else:
        audit_logger.info(log_message)
    
    return log_entry


# ===== SECURITY FUNCTIONS =====

# Rate limiting storage (in production, use Redis)
rate_limit_storage = {}

# IP blocking storage (in production, use Redis)
blocked_ips = {}
ip_violation_count = {}

# Scanner/Attack detection patterns
SUSPICIOUS_USER_AGENTS = [
    'nmap', 'nikto', 'sqlmap', 'masscan', 'zmap', 'dirbuster', 'gobuster',
    'wfuzz', 'ffuf', 'hydra', 'medusa', 'burpsuite', 'zaproxy', 'acunetix',
    'nessus', 'openvas', 'qualys', 'w3af', 'arachni', 'skipfish', 'wpscan',
    'nuclei', 'httpx', 'subfinder', 'amass', 'fierce', 'recon-ng'
]

SUSPICIOUS_PATHS = [
    # Common scanner/attack paths
    '/.env', '/.git', '/.svn', '/.htaccess', '/.htpasswd', '/wp-admin',
    '/wp-login', '/phpmyadmin', '/admin.php', '/administrator', '/wp-content',
    '/wp-includes', '/xmlrpc.php', '/config.php', '/setup.php', '/install.php',
    '/backup', '/.aws', '/.ssh', '/etc/passwd', '/proc/self', '/.bash_history',
    '/server-status', '/server-info', '/.well-known/security.txt', '/cgi-bin',
    '/shell', '/cmd', '/command', '/exec', '/system', '/passwd', '/shadow',
    '/wp-config', '/configuration.php', '/LocalSettings.php', '/settings.py',
    '/database.yml', '/secrets.yml', '/credentials', '/.docker', '/docker-compose',
    '/Dockerfile', '/kubernetes', '/k8s', '/.kube', '/api/v1', '/graphql',
    '/debug', '/trace', '/actuator', '/health', '/metrics', '/info',
    '/console', '/shell.php', '/c99.php', '/r57.php', '/webshell'
]

SUSPICIOUS_PATTERNS = [
    # SQL Injection patterns
    r"('|\")?\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
    r"union\s+(all\s+)?select",
    r"select\s+.*\s+from\s+",
    r"insert\s+into\s+",
    r"delete\s+from\s+",
    r"drop\s+(table|database)",
    r"update\s+.*\s+set\s+",
    r"(--|#|/\*).*",
    r"benchmark\s*\(",
    r"sleep\s*\(",
    r"waitfor\s+delay",
    r"load_file\s*\(",
    r"into\s+(out|dump)file",
    
    # NoSQL Injection
    r"\$where",
    r"\$gt|\$lt|\$ne|\$regex",
    r"\{\s*['\"]?\$",
    
    # Command Injection
    r";\s*(ls|cat|pwd|whoami|id|uname|wget|curl|nc|netcat|bash|sh|python|perl|php|ruby)",
    r"\|\s*(ls|cat|pwd|whoami|id|uname|wget|curl|nc|netcat|bash|sh|python|perl|php|ruby)",
    r"`[^`]+`",
    r"\$\([^)]+\)",
    r"\$\{[^}]+\}",
    
    # Path Traversal
    r"\.\.[\\/]",
    r"\.\.%2[fF]",
    r"%2e%2e[\\/]",
    r"\.\.%c0%af",
    r"\.\.%c1%9c",
    
    # XSS patterns (additional to existing)
    r"<iframe[^>]*>",
    r"<object[^>]*>",
    r"<embed[^>]*>",
    r"<svg[^>]*onload",
    r"<img[^>]*onerror",
    r"<body[^>]*onload",
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"\bdocument\s*\.",
    r"\bwindow\s*\.",
    
    # Server-Side Template Injection (SSTI) - More targeted to avoid false positives
    # Only match SSTI with dangerous content, not simple curly braces
    r"\{\{[^}]*(__class__|__mro__|__subclasses__|__globals__|config|request|self).*\}\}",
    r"\{%[^%]*(import|exec|eval|system|popen).*%\}",
    r"\$\{[^}]*(Runtime|ProcessBuilder|getClass).*\}",
    r"<%[^%]*(Runtime|Process|exec).*%>",
    
    # LDAP Injection
    r"\)\s*\(\|",
    r"\*\)\s*\(",
    
    # XML/XXE Injection
    r"<!DOCTYPE[^>]*\[",
    r"<!ENTITY",
    r"SYSTEM\s+['\"][^'\"]+['\"]\s*>",
    
    # Python specific injections (for exec/eval)
    r"__import__",
    r"__builtins__",
    r"__class__",
    r"__mro__",
    r"__subclasses__",
    r"__globals__",
    r"__code__",
    r"os\.system",
    r"os\.popen",
    r"subprocess",
    r"pickle\.loads",
    r"yaml\.load",
]

# Compiled patterns for performance
COMPILED_SUSPICIOUS_PATTERNS = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_PATTERNS]


def is_ip_blocked(ip):
    """Check if an IP is currently blocked."""
    if ip in blocked_ips:
        block_time, duration = blocked_ips[ip]
        if time.time() - block_time < duration:
            return True
        else:
            # Unblock expired IPs
            del blocked_ips[ip]
    return False


def block_ip(ip, duration=3600, reason="Suspicious activity"):
    """Block an IP for a specified duration (default 1 hour)."""
    blocked_ips[ip] = (time.time(), duration)
    security_logger.warning(f"BLOCKED IP: {ip} for {duration}s - Reason: {reason}")


def record_violation(ip, violation_type):
    """Record a security violation for an IP. Auto-block after threshold."""
    if ip not in ip_violation_count:
        ip_violation_count[ip] = {"count": 0, "first_seen": time.time()}
    
    ip_violation_count[ip]["count"] += 1
    ip_violation_count[ip]["last_violation"] = violation_type
    
    # Reset count if first seen was more than 1 hour ago
    if time.time() - ip_violation_count[ip]["first_seen"] > 3600:
        ip_violation_count[ip] = {"count": 1, "first_seen": time.time()}
    
    # Auto-block after 10 violations in an hour
    if ip_violation_count[ip]["count"] >= 10:
        block_ip(ip, duration=7200, reason=f"Multiple violations: {violation_type}")
        return True
    
    return False


def detect_scanner(user_agent, path, ip):
    """Detect if the request appears to be from a scanner/attack tool."""
    if not user_agent:
        user_agent = ""
    
    user_agent_lower = user_agent.lower()
    path_lower = path.lower()
    
    # Check for suspicious user agents (scanners)
    for scanner in SUSPICIOUS_USER_AGENTS:
        if scanner in user_agent_lower:
            security_logger.warning(f"SCANNER DETECTED: {ip} - User-Agent contains '{scanner}'")
            return True, f"Scanner detected: {scanner}"
    
    # Check for suspicious paths (common attack vectors)
    for sus_path in SUSPICIOUS_PATHS:
        if sus_path.lower() in path_lower:
            security_logger.warning(f"SUSPICIOUS PATH: {ip} requested {path}")
            return True, f"Suspicious path: {sus_path}"
    
    return False, None


def detect_injection(data, ip):
    """Detect injection attempts in request data."""
    if not data:
        return False, None
    
    data_str = str(data) if not isinstance(data, str) else data
    
    for pattern in COMPILED_SUSPICIOUS_PATTERNS:
        if pattern.search(data_str):
            security_logger.warning(f"INJECTION ATTEMPT: {ip} - Pattern matched in data")
            return True, f"Injection pattern detected"
    
    return False, None


def check_request_security():
    """Comprehensive security check for incoming requests."""
    ip = request.remote_addr or "unknown"
    user_agent = request.headers.get('User-Agent', '')
    path = request.path
    
    # Check if IP is blocked
    if is_ip_blocked(ip):
        return False, "Your IP has been temporarily blocked due to suspicious activity."
    
    # Detect scanners
    is_scanner, scanner_reason = detect_scanner(user_agent, path, ip)
    if is_scanner:
        if record_violation(ip, scanner_reason):
            return False, "Access denied."
        # Return 404 for scanner paths to appear as if resource doesn't exist
        return False, "not_found"
    
    # Check for empty/missing user agent (often scanners)
    if not user_agent or len(user_agent) < 10:
        record_violation(ip, "Missing or short User-Agent")
    
    # Check URL parameters for injection
    for key, value in request.args.items():
        is_injection, inj_reason = detect_injection(value, ip)
        if is_injection:
            record_violation(ip, f"URL param injection: {key}")
            return False, "Invalid request."
    
    # Check form data for injection (on POST/PUT)
    if request.method in ['POST', 'PUT', 'PATCH']:
        for key, value in request.form.items():
            # Skip password fields from injection detection (they can contain special chars)
            if 'password' in key.lower():
                continue
            is_injection, inj_reason = detect_injection(value, ip)
            if is_injection:
                record_violation(ip, f"Form injection: {key}")
                return False, "Invalid request."
        
        # Check JSON data if present
        if request.is_json:
            try:
                json_data = request.get_json(silent=True)
                if json_data:
                    is_injection, inj_reason = detect_injection(str(json_data), ip)
                    if is_injection:
                        record_violation(ip, "JSON injection")
                        return False, "Invalid request."
            except:
                pass
    
    return True, None


# Security middleware - runs before every request
@app.before_request
def security_middleware():
    """Security middleware to check all incoming requests."""
    # Skip security checks for static files
    if request.path.startswith('/static/'):
        return None
    
    # TESTING MODE: Skip all security checks
    # TODO: Remove this bypass for production!
    # is_safe, error_msg = check_request_security()
    # 
    # if not is_safe:
    #     if error_msg == "not_found":
    #         abort(404)
    #     return jsonify({"error": error_msg}), 403
    
    # Store request start time for logging
    g.request_start_time = time.time()
    return None


def rate_limit(max_requests=100, window_seconds=60, auth_multiplier=5):
    """Rate limiting decorator to prevent brute force attacks.
    NOTE: Relaxed for testing - restore to max_requests=10, auth_multiplier=3 for production
    
    Args:
        max_requests: Max requests allowed in window for unauthenticated users
        window_seconds: Time window in seconds
        auth_multiplier: Multiply max_requests by this for authenticated users (they're less risky)
    """
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            # Get client identifier (IP + endpoint)
            client_ip = request.remote_addr or "unknown"
            endpoint = request.endpoint or "unknown"
            
            # Check if user is authenticated - give them more leeway
            # Also consider admin impersonation as authenticated
            is_authenticated = session.get("user_id") is not None or (session.get("is_admin") and session.get("impersonate_id"))
            effective_max = max_requests * auth_multiplier if is_authenticated else max_requests
            
            key = f"{client_ip}:{endpoint}"
            
            current_time = time.time()
            
            # Clean old entries
            if key in rate_limit_storage:
                rate_limit_storage[key] = [t for t in rate_limit_storage[key] if current_time - t < window_seconds]
            else:
                rate_limit_storage[key] = []
            
            # Check rate limit
            if len(rate_limit_storage[key]) >= effective_max:
                return jsonify({"error": "Too many requests. Please slow down."}), 429
            
            # Record this request
            rate_limit_storage[key].append(current_time)
            
            return f(*args, **kwargs)
        return wrapped
    return decorator


def sanitize_input(text, max_length=500, allow_newlines=False):
    """
    Sanitize user input to prevent XSS, injection attacks, and malicious content.
    - Escapes HTML entities
    - Removes potentially dangerous patterns
    - Limits length
    """
    if text is None:
        return ""
    
    # Convert to string if not already
    text = str(text)
    
    # Limit length first
    text = text[:max_length]
    
    # Remove null bytes and other dangerous characters
    text = text.replace('\x00', '').replace('\r', '')
    
    # Remove/escape potentially dangerous patterns
    dangerous_patterns = [
        (r'<script[^>]*>.*?</script>', '', re.IGNORECASE | re.DOTALL),  # Script tags
        (r'javascript:', '', re.IGNORECASE),  # JavaScript protocol
        (r'on\w+\s*=', '', re.IGNORECASE),  # Event handlers (onclick, onerror, etc.)
        (r'data:', '', re.IGNORECASE),  # Data URLs
        (r'vbscript:', '', re.IGNORECASE),  # VBScript
        (r'expression\s*\(', '', re.IGNORECASE),  # CSS expressions
        (r'<!--.*?-->', '', re.DOTALL),  # HTML comments
        (r'<!\[CDATA\[.*?\]\]>', '', re.DOTALL),  # CDATA sections
    ]
    
    for pattern, replacement, flags in dangerous_patterns:
        text = re.sub(pattern, replacement, text, flags=flags)
    
    # Escape HTML entities
    text = html.escape(text, quote=True)
    
    # Handle newlines
    if not allow_newlines:
        text = text.replace('\n', ' ')
    
    # Strip leading/trailing whitespace
    text = text.strip()
    
    return text


def sanitize_email(email):
    """Validate and sanitize email addresses."""
    if not email:
        return ""
    
    email = str(email).strip().lower()
    
    # Basic email validation pattern
    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    
    if not re.match(email_pattern, email):
        return ""
    
    # Additional checks
    if len(email) > 254:  # Max email length per RFC
        return ""
    
    # Check for dangerous characters
    if any(c in email for c in ['<', '>', '"', "'", ';', '(', ')', '\\', '/']):
        return ""
    
    return email


def sanitize_integer(value, min_val=None, max_val=None, default=0):
    """Safely convert to integer with bounds checking."""
    try:
        result = int(value)
        if min_val is not None and result < min_val:
            return min_val
        if max_val is not None and result > max_val:
            return max_val
        return result
    except (ValueError, TypeError):
        return default


def sanitize_id(id_value):
    """Sanitize ID values (alphanumeric only)."""
    if not id_value:
        return ""
    
    id_str = str(id_value)
    
    # Only allow alphanumeric characters and hyphens
    if not re.match(r'^[a-zA-Z0-9\-_]+$', id_str):
        return ""
    
    # Reasonable length limit for IDs
    if len(id_str) > 50:
        return ""
    
    return id_str


def sanitize_filename_strict(filename):
    """Extra strict filename sanitization."""
    if not filename:
        return ""
    
    # Use werkzeug's secure_filename first
    filename = secure_filename(filename)
    
    # Additional sanitization
    # Remove any remaining dots except the last one (extension)
    parts = filename.rsplit('.', 1)
    if len(parts) == 2:
        name, ext = parts
        name = name.replace('.', '_')
        filename = f"{name}.{ext}"
    
    # Limit filename length
    if len(filename) > 100:
        ext = filename.rsplit('.', 1)[1] if '.' in filename else ''
        filename = filename[:95] + ('.' + ext if ext else '')
    
    return filename


def validate_json_input(data, required_fields=None, max_depth=5):
    """Validate JSON input to prevent injection through nested structures."""
    if required_fields is None:
        required_fields = []
    
    def check_depth(obj, current_depth=0):
        if current_depth > max_depth:
            return False
        if isinstance(obj, dict):
            return all(check_depth(v, current_depth + 1) for v in obj.values())
        if isinstance(obj, list):
            return all(check_depth(item, current_depth + 1) for item in obj)
        return True
    
    if not check_depth(data):
        return False, "Input too deeply nested"
    
    for field in required_fields:
        if field not in data:
            return False, f"Missing required field: {field}"
    
    return True, "Valid"


def is_safe_redirect_url(target):
    """Check if a redirect URL is safe (prevents open redirect attacks)."""
    if not target:
        return False
    
    # Only allow relative URLs or URLs to our domain
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc


# Security headers middleware
@app.after_request
def add_security_headers(response):
    """Add comprehensive security headers to all responses."""
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'DENY'
    
    # XSS Protection (legacy but still useful)
    response.headers['X-XSS-Protection'] = '1; mode=block'
    
    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    
    # Referrer policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    # Content Security Policy (adjust as needed for your app)
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://instant.page; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' https://fonts.gstatic.com; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self';"
    )
    
    # Permissions Policy (formerly Feature-Policy)
    response.headers['Permissions-Policy'] = (
        "geolocation=(), "
        "microphone=(), "
        "camera=(), "
        "payment=(), "
        "usb=(), "
        "magnetometer=(), "
        "gyroscope=(), "
        "accelerometer=()"
    )
    
    # Prevent caching of sensitive pages, but enable caching for static content
    if request.endpoint and any(s in str(request.endpoint) for s in ['login', 'signup', 'admin', 'profile', 'settings', 'messages', 'chat']):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    elif request.path.startswith('/static/'):
        # Cache static files for faster page loads
        response.headers['Cache-Control'] = 'public, max-age=31536000'  # 1 year for static
    else:
        # Allow browser to cache non-sensitive pages briefly for back/forward navigation
        response.headers['Cache-Control'] = 'private, max-age=0, must-revalidate'
    
    # Remove server identification headers
    response.headers.pop('Server', None)
    response.headers['X-Powered-By'] = 'DormMate'  # Generic, doesn't reveal technology
    
    # Cross-Origin policies
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    
    return response


# Error handlers to prevent information disclosure
@app.errorhandler(400)
def bad_request(e):
    return render_template('layout.html', error_code=400, error_message="Bad Request"), 400


@app.errorhandler(403)
def forbidden(e):
    return render_template('layout.html', error_code=403, error_message="Access Denied"), 403


@app.errorhandler(404)
def not_found(e):
    # Don't reveal what was being looked for
    return render_template('layout.html', error_code=404, error_message="Page Not Found"), 404


@app.errorhandler(500)
def internal_error(e):
    # Never reveal internal error details
    security_logger.error(f"Internal error: {str(e)}")
    return render_template('layout.html', error_code=500, error_message="Something went wrong"), 500


# CSRF token generation and validation
def generate_csrf_token():
    """Generate a CSRF token for forms."""
    if 'csrf_token' not in session:
        session['csrf_token'] = uuid.uuid4().hex
    return session['csrf_token']


def validate_csrf_token():
    """Validate CSRF token from form submission."""
    token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
    if not token or token != session.get('csrf_token'):
        return False
    return True


# Make CSRF token available in all templates
app.jinja_env.globals['csrf_token'] = generate_csrf_token

# File upload config for profile photos and message attachments
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'uploads')
ALLOWED_IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
ALLOWED_VIDEO_EXTENSIONS = {'mp4', 'webm', 'mov'}
ALLOWED_DOC_EXTENSIONS = {'pdf', 'doc', 'docx', 'txt'}
ALLOWED_EXTENSIONS = ALLOWED_IMAGE_EXTENSIONS | ALLOWED_VIDEO_EXTENSIONS | ALLOWED_DOC_EXTENSIONS
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024  # 25MB max for videos

def allowed_file(filename, allowed_types=None):
    if allowed_types is None:
        allowed_types = ALLOWED_EXTENSIONS
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed_types

def get_file_type(filename):
    """Get the type of file based on extension."""
    if not '.' in filename:
        return 'unknown'
    ext = filename.rsplit('.', 1)[1].lower()
    if ext in ALLOWED_IMAGE_EXTENSIONS:
        return 'image'
    elif ext in ALLOWED_VIDEO_EXTENSIONS:
        return 'video'
    elif ext in ALLOWED_DOC_EXTENSIONS:
        return 'document'
    return 'unknown'

# US States for location dropdown
US_STATES = [
    "Alabama", "Alaska", "Arizona", "Arkansas", "California", "Colorado", "Connecticut",
    "Delaware", "Florida", "Georgia", "Hawaii", "Idaho", "Illinois", "Indiana", "Iowa",
    "Kansas", "Kentucky", "Louisiana", "Maine", "Maryland", "Massachusetts", "Michigan",
    "Minnesota", "Mississippi", "Missouri", "Montana", "Nebraska", "Nevada", "New Hampshire",
    "New Jersey", "New Mexico", "New York", "North Carolina", "North Dakota", "Ohio",
    "Oklahoma", "Oregon", "Pennsylvania", "Rhode Island", "South Carolina", "South Dakota",
    "Tennessee", "Texas", "Utah", "Vermont", "Virginia", "Washington", "West Virginia",
    "Wisconsin", "Wyoming"
]


def get_file_path(filename):
    """Get the full path to a data file."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(script_dir, filename)


# ===== ACTIVITY & SOCIAL DATA =====

def load_activity():
    """Load activity data (likes, connections, notifications)."""
    try:
        with open(get_file_path("activity.json"), "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"activities": [], "likes": [], "connections": [], "notifications": []}


def save_activity(data):
    """Save activity data."""
    with open(get_file_path("activity.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def add_notification(user_id, notif_type, message, from_user_id=None, link=None):
    """Add a notification for a user."""
    data = load_activity()
    notif = {
        "id": len(data["notifications"]) + 1,
        "user_id": user_id,
        "type": notif_type,
        "message": message,
        "from_user_id": from_user_id,
        "link": link,
        "read": False,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    data["notifications"].append(notif)
    save_activity(data)
    return notif


def format_time_ago(time_str):
    """Format a timestamp as relative time (e.g., '2 hours ago')."""
    try:
        notif_time = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
        now = datetime.now()
        diff = now - notif_time
        
        seconds = diff.total_seconds()
        if seconds < 60:
            return "Just now"
        elif seconds < 3600:
            mins = int(seconds / 60)
            return f"{mins} minute{'s' if mins != 1 else ''} ago"
        elif seconds < 86400:
            hours = int(seconds / 3600)
            return f"{hours} hour{'s' if hours != 1 else ''} ago"
        elif seconds < 604800:
            days = int(seconds / 86400)
            return f"{days} day{'s' if days != 1 else ''} ago"
        else:
            return notif_time.strftime("%b %d, %Y at %I:%M %p")
    except:
        return time_str


def get_notifications(user_id, limit=20):
    """Get notifications for a user with enriched data."""
    data = load_activity()
    notifs = [n for n in data["notifications"] if n["user_id"] == user_id]
    notifs.sort(key=lambda x: x["time"], reverse=True)
    
    # Enrich notifications with sender info and formatted time
    enriched = []
    for n in notifs[:limit]:
        notif = n.copy()
        notif["time_ago"] = format_time_ago(n["time"])
        notif["time_full"] = datetime.strptime(n["time"], "%Y-%m-%d %H:%M:%S").strftime("%B %d, %Y at %I:%M %p") if n.get("time") else ""
        
        # Get sender info if available
        if n.get("from_user_id"):
            from_user = get_student_by_id(n["from_user_id"])
            if from_user:
                notif["from_user"] = {
                    "id": from_user["id"],
                    "name": from_user["name"],
                    "avatar": from_user.get("avatar", from_user["name"][0]),
                    "major": from_user.get("major", ""),
                    "year": from_user.get("year", "")
                }
                # Update link to user profile for connection requests
                if n["type"] in ["connection_request", "connection_accepted", "like"]:
                    notif["link"] = f"/user/{from_user['id']}"
        
        enriched.append(notif)
    
    return enriched


def get_unread_count(user_id):
    """Get count of unread notifications."""
    data = load_activity()
    return sum(1 for n in data["notifications"] if n["user_id"] == user_id and not n["read"])


def mark_notifications_read(user_id):
    """Mark all notifications as read for a user."""
    data = load_activity()
    for n in data["notifications"]:
        if n["user_id"] == user_id:
            n["read"] = True
    save_activity(data)


def mark_notification_read(notif_id):
    """Mark a single notification as read."""
    data = load_activity()
    for n in data["notifications"]:
        if n["id"] == notif_id:
            n["read"] = True
            save_activity(data)
            return True
    return False


def has_liked(user_id, target_id):
    """Check if user has liked a profile."""
    data = load_activity()
    return any(l["user_id"] == user_id and l["target_id"] == target_id for l in data["likes"])


def toggle_like(user_id, target_id):
    """Toggle like on a profile. Returns True if now liked, False if unliked."""
    data = load_activity()
    existing = None
    for i, l in enumerate(data["likes"]):
        if l["user_id"] == user_id and l["target_id"] == target_id:
            existing = i
            break
    
    if existing is not None:
        data["likes"].pop(existing)
        save_activity(data)
        return False
    else:
        data["likes"].append({
            "user_id": user_id,
            "target_id": target_id,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        })
        save_activity(data)
        
        # Notify the target user
        user = get_user_by_id(user_id)
        if user:
            add_notification(target_id, "like", f"{user['name']} saved your profile!", user_id, f"/user/{user_id}")
        return True


def get_likes_for_user(user_id):
    """Get list of profile IDs this user has liked."""
    data = load_activity()
    return [l["target_id"] for l in data["likes"] if l["user_id"] == user_id]


def get_who_liked_user(user_id):
    """Get list of user IDs who liked this profile."""
    data = load_activity()
    return [l["user_id"] for l in data["likes"] if l["target_id"] == user_id]


def send_connection_request(from_id, to_id):
    """Send a connection request."""
    data = load_activity()
    
    # Check if already connected or pending
    for c in data["connections"]:
        if (c["user1"] == from_id and c["user2"] == to_id) or \
           (c["user1"] == to_id and c["user2"] == from_id):
            return False, "Already connected or request pending"
    
    data["connections"].append({
        "user1": from_id,
        "user2": to_id,
        "status": "pending",
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })
    save_activity(data)
    
    # Notify
    user = get_user_by_id(from_id)
    if user:
        add_notification(to_id, "connection_request", f"{user['name']} wants to connect!", from_id, "/notifications")
    
    return True, "Request sent!"


def respond_connection(user_id, other_id, accept):
    """Accept or decline a connection request."""
    data = load_activity()
    
    for c in data["connections"]:
        if c["user1"] == other_id and c["user2"] == user_id and c["status"] == "pending":
            if accept:
                c["status"] = "connected"
                # Notify the requester
                user = get_user_by_id(user_id)
                if user:
                    add_notification(other_id, "connection_accepted", f"{user['name']} accepted your connection!", user_id, f"/user/{user_id}")
            else:
                data["connections"].remove(c)
            save_activity(data)
            return True
    return False


def get_connection_status(user1_id, user2_id):
    """Get connection status between two users."""
    data = load_activity()
    for c in data["connections"]:
        if (c["user1"] == user1_id and c["user2"] == user2_id):
            return c["status"], "sent"
        if (c["user1"] == user2_id and c["user2"] == user1_id):
            return c["status"], "received"
    return None, None


def get_connections(user_id):
    """Get all connected users for a user."""
    data = load_activity()
    connected = []
    for c in data["connections"]:
        if c["status"] == "connected":
            if c["user1"] == user_id:
                connected.append(c["user2"])
            elif c["user2"] == user_id:
                connected.append(c["user1"])
    return connected


def are_users_connected(user1_id, user2_id):
    """Check if two users have an accepted connection."""
    status, _ = get_connection_status(user1_id, user2_id)
    return status == "connected"


def get_pending_requests(user_id):
    """Get pending connection requests for a user."""
    data = load_activity()
    pending = []
    for c in data["connections"]:
        if c["user2"] == user_id and c["status"] == "pending":
            pending.append(c["user1"])
    return pending


def add_activity(user_id, action, target_id=None, details=None):
    """Add an activity to the feed."""
    data = load_activity()
    activity = {
        "id": len(data["activities"]) + 1,
        "user_id": user_id,
        "action": action,
        "target_id": target_id,
        "details": details,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    data["activities"].append(activity)
    save_activity(data)


def get_activity_feed(user_id=None, limit=30):
    """Get activity feed. If user_id provided, prioritize their connections."""
    data = load_activity()
    activities = data.get("activities", [])
    activities.sort(key=lambda x: x["time"], reverse=True)
    return activities[:limit]


# ===== LISTINGS DATA (Hotels, Dorms, etc.) =====

def load_listings():
    """Load all property listings."""
    try:
        with open(get_file_path("listings.json"), "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"listings": [], "next_id": 1}


def save_listings(data):
    """Save property listings."""
    with open(get_file_path("listings.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_listing_by_id(listing_id):
    """Get a specific listing by ID."""
    data = load_listings()
    for listing in data["listings"]:
        if listing["id"] == listing_id:
            return listing
    return None


def create_listing(owner_id, listing_data):
    """Create a new property listing."""
    data = load_listings()
    listing = {
        "id": data["next_id"],
        "owner_id": owner_id,
        "name": listing_data["name"],
        "type": listing_data["type"],  # hotel, inn, dorm, apartment, house
        "description": listing_data["description"],
        "address": listing_data["address"],
        "city": listing_data["city"],
        "state": listing_data["state"],
        "zip_code": listing_data["zip_code"],
        "price_range": listing_data["price_range"],
        "rooms_available": listing_data["rooms_available"],
        "amenities": listing_data.get("amenities", []),
        "roommate_friendly": listing_data.get("roommate_friendly", True),
        "contact_email": listing_data.get("contact_email", ""),
        "contact_phone": listing_data.get("contact_phone", ""),
        "images": listing_data.get("images", []),
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": "active"
    }
    data["listings"].append(listing)
    data["next_id"] += 1
    save_listings(data)
    return listing


def get_listings_by_location(state=None, city=None, zip_code=None):
    """Get listings filtered by location."""
    data = load_listings()
    listings = data.get("listings", [])
    
    if state:
        listings = [l for l in listings if l.get("state", "").lower() == state.lower()]
    if city:
        listings = [l for l in listings if city.lower() in l.get("city", "").lower()]
    if zip_code:
        listings = [l for l in listings if l.get("zip_code", "") == zip_code]
    
    return [l for l in listings if l.get("status") == "active"]


def get_listings_by_owner(owner_id):
    """Get all listings owned by a user."""
    data = load_listings()
    return [l for l in data["listings"] if l["owner_id"] == owner_id]


def get_activity_feed(user_id=None, limit=30):
    """Get activity feed. If user_id provided, prioritize their connections."""
    data = load_activity()
    activities = data.get("activities", [])
    activities.sort(key=lambda x: x["time"], reverse=True)
    return activities[:limit]


# ===== USER AUTHENTICATION =====

def hash_password(password):
    """Secure password hashing using bcrypt with automatic salting.
    
    bcrypt automatically:
    - Generates a random salt
    - Uses adaptive cost factor (12 rounds = ~250ms to hash)
    - Is resistant to rainbow table and brute-force attacks
    """
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')


def verify_password(password, hashed):
    """Verify a password against its bcrypt hash.
    
    Uses constant-time comparison to prevent timing attacks.
    Also handles legacy SHA256 hashes for migration.
    """
    try:
        # Try bcrypt verification first
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except (ValueError, AttributeError):
        # Handle legacy SHA256 hashes (64 char hex string)
        if hashed and len(hashed) == 64:
            import hashlib
            return hashlib.sha256(password.encode()).hexdigest() == hashed
        return False


def load_users():
    """Load all users from users.json."""
    try:
        # Use utf-8-sig to handle BOM that may be added by Windows editors
        with open(get_file_path("users.json"), "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"users": [], "next_id": 11}


def save_users(data):
    """Save users to users.json."""
    with open(get_file_path("users.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_user_by_email(email):
    """Find a user by email."""
    data = load_users()
    for user in data["users"]:
        if user.get("email", "").lower() == email.lower():
            return user
    return None


def get_user_by_id(user_id):
    """Find a user by ID."""
    data = load_users()
    for user in data["users"]:
        if user.get("id") == user_id:
            return user
    return None


def get_current_user():
    """Get the currently logged-in user."""
    # Check if admin is impersonating a user (testing mode)
    if session.get("is_admin") and session.get("impersonate_id"):
        impersonate_id = session.get("impersonate_id")
        # Try users.json first, then fall back to students.json
        user = get_user_by_id(impersonate_id)
        if not user:
            user = get_student_by_id(impersonate_id)
        if user:
            # Return the impersonated user but mark as admin testing
            user_copy = user.copy()
            user_copy["_admin_testing"] = True
            return user_copy
    
    # Check if admin (not impersonating)
    if session.get("is_admin"):
        return {"id": 0, "name": "Admin", "email": "0000", "is_admin": True}
    
    user_id = session.get("user_id")
    session_token = session.get("session_token")
    
    if user_id:
        # Try users.json first, then fall back to students.json
        user = get_user_by_id(user_id)
        if not user:
            user = get_student_by_id(user_id)
        
        # If user not found in files but we have cached user data in session, use that
        # This prevents logout when files are briefly unavailable (OneDrive sync, etc.)
        if not user and session.get("_cached_user_name"):
            print(f"DEBUG: User {user_id} not in files, using cached session data")
            return {
                "id": user_id,
                "name": session.get("_cached_user_name"),
                "email": session.get("_cached_user_email", ""),
                "major": session.get("_cached_user_major", ""),
                "year": session.get("_cached_user_year", ""),
                "_from_cache": True
            }
        
        return user
    return None


def is_admin():
    """Check if current user is admin."""
    return session.get("is_admin", False)


def is_pure_admin(current_user):
    """Check if user is a pure admin (not impersonating/testing as another user)."""
    if not current_user:
        return False
    # Admin who is testing as a user should NOT be treated as pure admin
    if current_user.get("_admin_testing"):
        return False
    return current_user.get("is_admin", False)


def add_user_to_students(user):
    """Add a new user to the students.json file for matching."""
    try:
        with open(get_file_path("students.json"), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {"students": []}
    
    # Create student profile from user data
    student_profile = {
        "id": user["id"],
        "name": user["name"],
        "age": 20,
        "major": user["major"],
        "year": user["year"],
        "bio": user.get("bio", ""),
        "avatar": "👤",
        "sleep_schedule": user.get("sleep_schedule", "Normal"),
        "cleanliness": user.get("cleanliness", 3),
        "noise_tolerance": user.get("noise_tolerance", 3),
        "hobbies": user.get("hobbies", []),
        "gaming_preferences": user.get("gaming_preferences", []),
        "study_habits": user.get("study_habits", "Flexible"),
        "looking_for": user.get("looking_for", []),
        "state": user.get("state", ""),
        "city": user.get("city", ""),
        "zip_code": user.get("zip_code", "")
    }
    
    # Check if already exists, update if so
    found = False
    for i, s in enumerate(data["students"]):
        if s["id"] == user["id"]:
            data["students"][i] = student_profile
            found = True
            break
    
    if not found:
        data["students"].append(student_profile)
    
    with open(get_file_path("students.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


# DEBUG: Temporary route to check session state
@app.route("/test-session")
def test_session():
    """Debug route to check session state."""
    current_user = get_current_user()
    return jsonify({
        "session_is_admin": session.get("is_admin"),
        "session_impersonate_id": session.get("impersonate_id"),
        "session_user_id": session.get("user_id"),
        "current_user": current_user,
        "is_pure_admin_result": is_pure_admin(current_user) if current_user else None
    })


def load_student_profiles():
    """Load all student profiles from students.json for the web app."""
    try:
        with open(get_file_path("students.json"), "r", encoding="utf-8-sig") as f:
            data = json.load(f)
            return data.get("students", [])
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def get_student_by_id(student_id):
    """Find a student by their ID."""
    students = load_student_profiles()
    for student in students:
        if student.get("id") == student_id:
            return student
    return None


def load_messages():
    """Load all messages from messages.json."""
    try:
        with open(get_file_path("messages.json"), "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"messages": [], "conversations": []}


def save_messages(data):
    """Save messages to messages.json."""
    with open(get_file_path("messages.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_conversations_for_user(user_id):
    """Get all conversations for a specific user."""
    data = load_messages()
    conversations = []
    seen_partners = set()
    
    # Go through all messages to find conversation partners
    for msg in reversed(data.get("messages", [])):
        if msg["sender_id"] == user_id:
            partner_id = msg["recipient_id"]
        elif msg["recipient_id"] == user_id:
            partner_id = msg["sender_id"]
        else:
            continue
        
        if partner_id not in seen_partners:
            seen_partners.add(partner_id)
            partner = get_student_by_id(partner_id)
            if partner:
                # Count unread messages
                unread = sum(1 for m in data["messages"] 
                           if m["recipient_id"] == user_id 
                           and m["sender_id"] == partner_id 
                           and not m.get("read", False))
                
                # Get last message preview (handle attachments)
                last_msg_preview = msg.get("text", "")
                if not last_msg_preview and msg.get("attachment"):
                    last_msg_preview = "📎 Sent an attachment"
                
                conversations.append({
                    "other_id": partner_id,
                    "other_name": partner["name"],
                    "other_photo": partner.get("profile_photo", ""),
                    "other_online": is_user_online(partner_id),
                    "last_message": last_msg_preview,
                    "unread": unread
                })
    
    return conversations


def get_total_unread_messages(user_id):
    """Get total count of unread messages for a user."""
    data = load_messages()
    return sum(1 for m in data.get("messages", []) 
               if m["recipient_id"] == user_id and not m.get("read", False))


# ===== USER PRESENCE (ONLINE STATUS) =====

def update_user_online_status(user_id):
    """Update user's last seen time (call this on user activity)."""
    users = load_users()
    for user in users.get("users", []):
        if user["id"] == user_id:
            user["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            break
    save_users(users)


def is_user_online(user_id, threshold_minutes=5):
    """Check if a user is online (active within threshold)."""
    users = load_users()
    for user in users.get("users", []):
        if user["id"] == user_id:
            # Check if user has disabled online status
            if not user.get("show_online_status", True):
                return None  # None means "status hidden"
            
            last_seen = user.get("last_seen")
            if not last_seen:
                return False
            
            try:
                last_seen_dt = datetime.strptime(last_seen, "%Y-%m-%d %H:%M:%S")
                diff = datetime.now() - last_seen_dt
                return diff.total_seconds() < threshold_minutes * 60
            except:
                return False
    return False


def get_user_last_seen(user_id):
    """Get formatted last seen time for a user."""
    users = load_users()
    for user in users.get("users", []):
        if user["id"] == user_id:
            if not user.get("show_online_status", True):
                return None
            
            last_seen = user.get("last_seen")
            if not last_seen:
                return "Never"
            
            try:
                last_seen_dt = datetime.strptime(last_seen, "%Y-%m-%d %H:%M:%S")
                diff = datetime.now() - last_seen_dt
                
                if diff.total_seconds() < 60:
                    return "Just now"
                elif diff.total_seconds() < 3600:
                    mins = int(diff.total_seconds() / 60)
                    return f"{mins}m ago"
                elif diff.total_seconds() < 86400:
                    hours = int(diff.total_seconds() / 3600)
                    return f"{hours}h ago"
                else:
                    days = int(diff.total_seconds() / 86400)
                    return f"{days}d ago"
            except:
                return "Unknown"
    return "Unknown"


def get_chat_messages(user_id, other_id):
    """Get all messages between two users."""
    data = load_messages()
    messages = []
    
    # Build a quick lookup dict for reply references
    all_messages = {msg.get("id"): msg for msg in data.get("messages", []) if msg.get("id")}
    
    for msg in data.get("messages", []):
        if (msg["sender_id"] == user_id and msg["recipient_id"] == other_id) or \
           (msg["sender_id"] == other_id and msg["recipient_id"] == user_id):
            # Add reply_to_message data if this is a reply
            if msg.get("reply_to") and msg["reply_to"] in all_messages:
                reply_msg = all_messages[msg["reply_to"]]
                sender = get_student_by_id(reply_msg["sender_id"])
                msg["reply_to_message"] = {
                    "id": reply_msg.get("id"),
                    "text": reply_msg.get("text", ""),
                    "sender_name": sender.get("name", "Unknown").split()[0] if sender else "Unknown",
                    "attachment_type": reply_msg.get("attachment_type")
                }
            messages.append(msg)
    
    # Mark messages as read
    for msg in data.get("messages", []):
        if msg["sender_id"] == other_id and msg["recipient_id"] == user_id:
            msg["read"] = True
    save_messages(data)
    
    return messages


# ===== CONTEXT PROCESSOR =====
@app.context_processor
def inject_globals():
    """Inject global variables into all templates."""
    current_user = get_current_user()
    unread_messages = 0
    
    if current_user and not current_user.get("is_admin"):
        unread_messages = get_total_unread_messages(current_user["id"])
        # Update online status on every page load
        update_user_online_status(current_user["id"])
    
    return {
        'unread_message_count': unread_messages
    }


@app.route("/")
def home():
    current_user = get_current_user()
    
    # Get data for feed
    students = load_student_profiles()
    recent_students = students[-5:] if len(students) > 5 else students
    random.shuffle(recent_students)
    
    # Get suggested matches if logged in
    suggested_matches = []
    if current_user and not current_user.get("is_admin"):
        user_profile = get_student_by_id(current_user["id"])
        if user_profile:
            for student in students:
                if student["id"] != current_user["id"]:
                    score, traits, _ = MatchingAlgorithm.calculate_compatibility(user_profile, student)
                    suggested_matches.append({
                        "profile": student,
                        "score": score,
                        "traits": traits[:2]
                    })
            suggested_matches.sort(key=lambda x: x["score"], reverse=True)
            suggested_matches = suggested_matches[:6]
    
    # Get stats
    stats = {
        "total_users": len(load_users().get("users", [])),
        "total_students": len(students),
        "total_messages": len(load_messages().get("messages", []))
    }
    
    # Get notifications count
    notif_count = 0
    if current_user and not current_user.get("is_admin"):
        notif_count = get_unread_count(current_user["id"])
    
    return render_template(
        "home.html", 
        active_page="home", 
        current_user=current_user,
        recent_students=recent_students,
        suggested_matches=suggested_matches,
        stats=stats,
        notif_count=notif_count
    )


@app.route("/match", methods=["GET", "POST"])
def match():
    current_user = get_current_user()
    student_profiles = load_student_profiles()
    selected_student_index = None
    match_results = []

    # If logged in, auto-select their profile
    if current_user and request.method == "GET":
        for i, s in enumerate(student_profiles):
            if s.get("id") == current_user.get("id"):
                selected_student_index = i
                break

    if request.method == "POST" and student_profiles:
        try:
            selected_student_index = int(request.form.get("user_index", -1))
        except (TypeError, ValueError):
            selected_student_index = -1

        if 0 <= selected_student_index < len(student_profiles):
            selected_student_profile = student_profiles[selected_student_index]
            # Build compatibility scores against all other profiles
            for index, other_student_profile in enumerate(student_profiles):
                if index == selected_student_index:
                    continue
                score, traits, conflicts = MatchingAlgorithm.calculate_compatibility(
                    selected_student_profile, other_student_profile
                )
                emoji_text = MatchingAlgorithm.get_compatibility_emoji(score)
                match_results.append(
                    {
                        "profile": other_student_profile,
                        "score": score,
                        "emoji": emoji_text,
                        "traits": traits,
                        "conflicts": conflicts,
                    }
                )

            # Sort best matches first
            match_results.sort(key=lambda match: match["score"], reverse=True)
            # Only show top 10 for clarity
            match_results = match_results[:10]

    return render_template(
        "matches.html",
        student_profiles=student_profiles,
        selected_student_index=selected_student_index,
        match_results=match_results,
        active_page="match",
        current_user=current_user,
    )


@app.route("/settings", methods=["GET", "POST"])
def settings():
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    saved = request.args.get("saved") == "1"
    
    if request.method == "POST":
        # Handle settings updates
        users = load_users()
        for user in users.get("users", []):
            if user["id"] == current_user["id"]:
                # Match Preferences
                user["looking_for"] = request.form.get("looking_for", "roommate")
                user["preferred_noise"] = request.form.get("preferred_noise", "moderate")
                user["high_matches_only"] = request.form.get("high_matches_only") == "on"
                
                # Notification Settings
                user["notify_matches"] = request.form.get("notify_matches") == "on"
                user["notify_messages"] = request.form.get("notify_messages") == "on"
                user["notify_connections"] = request.form.get("notify_connections") == "on"
                
                # Privacy Settings
                user["show_in_discover"] = request.form.get("show_in_discover") == "on"
                user["show_online_status"] = request.form.get("show_online_status") == "on"
                
                # Chat Theme
                chat_theme = request.form.get("chat_theme", "default")
                allowed_themes = ["default", "gradient-purple", "gradient-ocean", "gradient-sunset", "gradient-forest", "dark", "pattern-dots", "pattern-waves"]
                if chat_theme in allowed_themes:
                    user["chat_theme"] = chat_theme
                break
        save_users(users)
        return redirect(url_for("settings", saved=1))
    
    return render_template("settings.html", active_page="settings", current_user=current_user, saved=saved)


@app.route("/api/toggle-online-status", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60)
def toggle_online_status():
    """API endpoint to toggle online status visibility."""
    current_user = get_current_user()
    if not current_user:
        return jsonify({"error": "Not logged in"}), 401
    
    users = load_users()
    for user in users.get("users", []):
        if user["id"] == current_user["id"]:
            current_status = user.get("show_online_status", True)
            user["show_online_status"] = not current_status
            save_users(users)
            return jsonify({"success": True, "show_online_status": not current_status})
    
    return jsonify({"error": "User not found"}), 404


# ===== TWO-FACTOR AUTHENTICATION ROUTES =====

@app.route("/security/2fa/setup", methods=["GET", "POST"])
@rate_limit(max_requests=10, window_seconds=60)
def setup_2fa():
    """Setup two-factor authentication for the user's account."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    if not TOTP_AVAILABLE:
        return jsonify({"error": "2FA is not available. Please install pyotp."}), 500
    
    error = None
    success = None
    qr_uri = None
    secret = None
    backup_codes = None
    
    # Check if 2FA is already enabled
    users = load_users()
    user_data = None
    for u in users.get("users", []):
        if u["id"] == current_user["id"]:
            user_data = u
            break
    
    if not user_data:
        return redirect(url_for("login"))
    
    if user_data.get("totp_enabled"):
        return render_template("settings.html", active_page="settings", current_user=current_user,
                             twofa_enabled=True, message="2FA is already enabled on your account.")
    
    if request.method == "POST":
        # Verify the TOTP code to confirm setup
        totp_code = sanitize_input(request.form.get("totp_code", ""), max_length=6)
        secret = request.form.get("secret", "")
        
        if not secret or not totp_code:
            error = "Please scan the QR code and enter the verification code."
        elif verify_2fa_code(secret, totp_code):
            # Generate backup codes
            backup_codes = generate_backup_codes(10)
            hashed_backup_codes = [hashlib.sha256(code.encode()).hexdigest() for code in backup_codes]
            
            # Enable 2FA
            for u in users.get("users", []):
                if u["id"] == current_user["id"]:
                    u["totp_secret"] = secret
                    u["totp_enabled"] = True
                    u["backup_codes"] = hashed_backup_codes
                    u["totp_enabled_at"] = datetime.now().isoformat()
                    break
            save_users(users)
            
            log_security_event("2FA_ENABLED", current_user["id"])
            
            return render_template("settings.html", active_page="settings", current_user=current_user,
                                 twofa_enabled=True, backup_codes=backup_codes,
                                 message="Two-factor authentication has been enabled! Save your backup codes.")
        else:
            error = "Invalid verification code. Please try again."
            # Regenerate for retry
            qr_uri = get_2fa_qr_uri(secret, current_user.get("email", "user"))
    else:
        # Generate new secret for setup
        secret = generate_2fa_secret()
        qr_uri = get_2fa_qr_uri(secret, current_user.get("email", "user"))
    
    return render_template("settings.html", active_page="settings", current_user=current_user,
                         setup_2fa=True, qr_uri=qr_uri, secret=secret, error=error)


@app.route("/security/2fa/disable", methods=["POST"])
@rate_limit(max_requests=5, window_seconds=60)
def disable_2fa():
    """Disable two-factor authentication."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    password = request.form.get("password", "")
    
    users = load_users()
    for u in users.get("users", []):
        if u["id"] == current_user["id"]:
            # Verify password before disabling 2FA
            if not verify_password(password, u.get("password", "")):
                return render_template("settings.html", active_page="settings", current_user=current_user,
                                     twofa_enabled=True, error="Incorrect password.")
            
            u["totp_secret"] = None
            u["totp_enabled"] = False
            u["backup_codes"] = []
            break
    
    save_users(users)
    log_security_event("2FA_DISABLED", current_user["id"], severity="WARNING")
    
    return redirect(url_for("settings", saved=1))


@app.route("/api/security/sessions", methods=["GET"])
@rate_limit(max_requests=20, window_seconds=60)
def get_active_sessions():
    """Get all active sessions for the current user."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    sessions = get_user_sessions(current_user["id"])
    return jsonify({"success": True, "sessions": sessions})


@app.route("/api/security/sessions/revoke", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60)
def revoke_other_sessions():
    """Revoke all other sessions (logout everywhere else)."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    current_session = session.get("session_token")
    user_id = current_user["id"]
    
    # Keep only the current session
    if user_id in active_sessions:
        active_sessions[user_id] = [
            s for s in active_sessions[user_id]
            if s["session_id"] == current_session
        ]
    
    log_security_event("OTHER_SESSIONS_REVOKED", user_id)
    
    return jsonify({"success": True, "message": "All other sessions have been logged out."})


@app.route("/api/security/password-strength", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60)
def check_password_strength():
    """API endpoint to check password strength in real-time."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400
    
    password = data.get("password", "")
    email = data.get("email", "")
    name = data.get("name", "")
    
    is_valid, message, score = validate_password_strength(password, email=email, name=name)
    
    # Determine strength label
    if score >= 80:
        strength_label = "Strong"
        strength_color = "green"
    elif score >= 60:
        strength_label = "Good"
        strength_color = "blue"
    elif score >= 40:
        strength_label = "Fair"
        strength_color = "yellow"
    else:
        strength_label = "Weak"
        strength_color = "red"
    
    return jsonify({
        "is_valid": is_valid,
        "message": message,
        "score": score,
        "strength_label": strength_label,
        "strength_color": strength_color
    })


@app.route("/api/message/react", methods=["POST"])
@rate_limit(max_requests=60, window_seconds=60)
def react_to_message():
    """API endpoint to add or remove a reaction from a message."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    data_json = request.get_json()
    if not data_json:
        return jsonify({"error": "Invalid JSON"}), 400
    
    # Sanitize inputs
    message_id = sanitize_id(data_json.get("message_id"))
    emoji = data_json.get("emoji", "")
    
    if not message_id or not emoji:
        return jsonify({"error": "Missing message_id or emoji"}), 400
    
    # Allowed reactions (whitelist approach - very secure)
    allowed_emojis = ["👍", "❤️", "😂", "😮", "😢", "🔥"]
    if emoji not in allowed_emojis:
        return jsonify({"error": "Invalid emoji"}), 400
    
    data = load_messages()
    user_id = current_user["id"]
    
    for msg in data.get("messages", []):
        if msg.get("id") == message_id:
            # Verify user is part of this conversation
            if msg["sender_id"] != user_id and msg["recipient_id"] != user_id:
                return jsonify({"error": "Access denied"}), 403
            
            # Initialize reactions if not present
            if "reactions" not in msg:
                msg["reactions"] = []
            
            # Check if user already reacted with this emoji
            existing_reaction = None
            for r in msg["reactions"]:
                if r["user_id"] == user_id and r["emoji"] == emoji:
                    existing_reaction = r
                    break
            
            if existing_reaction:
                # Remove the reaction (toggle off)
                msg["reactions"].remove(existing_reaction)
            else:
                # Add the reaction
                msg["reactions"].append({"user_id": user_id, "emoji": emoji})
            
            save_messages(data)
            return jsonify({"success": True, "reactions": msg["reactions"]})
    
    return jsonify({"error": "Message not found"}), 404


@app.route("/api/message/<message_id>", methods=["GET"])
def get_message(message_id):
    """API endpoint to get a single message by ID (for reply preview)."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    data = load_messages()
    user_id = current_user["id"]
    
    for msg in data.get("messages", []):
        if msg.get("id") == message_id:
            # Only return if user is part of this conversation
            if msg["sender_id"] == user_id or msg["recipient_id"] == user_id:
                sender = get_student_by_id(msg["sender_id"])
                return jsonify({
                    "success": True,
                    "message": {
                        "id": msg.get("id"),
                        "text": msg.get("text", ""),
                        "sender_id": msg["sender_id"],
                        "sender_name": sender.get("name", "Unknown") if sender else "Unknown",
                        "attachment": msg.get("attachment"),
                        "attachment_type": msg.get("attachment_type")
                    }
                })
    
    return jsonify({"error": "Message not found"}), 404


@app.route("/api/messages/<int:other_id>", methods=["GET"])
def get_messages_api(other_id):
    """API endpoint to fetch messages between two users (for real-time updates)."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    user_id = current_user["id"]
    
    # Get the last message ID the client has (to only send new ones)
    last_id = request.args.get("last_id", "")
    
    data = load_messages()
    messages = []
    found_last = not last_id  # If no last_id, get all messages
    
    # Build lookup for reply messages
    all_messages = {msg.get("id"): msg for msg in data.get("messages", []) if msg.get("id")}
    
    for msg in data.get("messages", []):
        if (msg["sender_id"] == user_id and msg["recipient_id"] == other_id) or \
           (msg["sender_id"] == other_id and msg["recipient_id"] == user_id):
            
            if found_last:
                msg_data = {
                    "id": msg.get("id"),
                    "sender_id": msg["sender_id"],
                    "recipient_id": msg["recipient_id"],
                    "text": msg.get("text", ""),
                    "time": msg.get("time", ""),
                    "date": msg.get("date", ""),
                    "attachment": msg.get("attachment"),
                    "attachment_type": msg.get("attachment_type"),
                    "attachment_name": msg.get("attachment_name"),
                    "reactions": msg.get("reactions", []),
                    "reply_to": msg.get("reply_to")
                }
                
                # Add reply context if present
                if msg.get("reply_to") and msg["reply_to"] in all_messages:
                    reply_msg = all_messages[msg["reply_to"]]
                    sender = get_student_by_id(reply_msg["sender_id"])
                    msg_data["reply_to_message"] = {
                        "text": reply_msg.get("text", ""),
                        "sender_name": sender.get("name", "Unknown") if sender else "Unknown",
                        "attachment_type": reply_msg.get("attachment_type")
                    }
                
                messages.append(msg_data)
            
            if msg.get("id") == last_id:
                found_last = True
    
    # Mark messages as read
    for msg in data.get("messages", []):
        if msg["sender_id"] == other_id and msg["recipient_id"] == user_id:
            msg["read"] = True
    save_messages(data)
    
    return jsonify({"success": True, "messages": messages})


@app.route("/login", methods=["GET", "POST"])
@rate_limit(max_requests=15, window_seconds=60)  # Prevent brute force
def login():
    if get_current_user():
        return redirect(url_for("profile"))
    
    error = None
    show_2fa = False
    pending_user_id = session.get("pending_2fa_user_id")
    
    if request.method == "POST":
        # Check if this is a 2FA verification submission
        if pending_user_id and request.form.get("totp_code"):
            totp_code = sanitize_input(request.form.get("totp_code", ""), max_length=6)
            user = get_user_by_id(pending_user_id)
            
            if user and user.get("totp_secret"):
                if verify_2fa_code(user["totp_secret"], totp_code):
                    # 2FA successful - complete login
                    session.pop("pending_2fa_user_id", None)
                    session["user_id"] = user["id"]
                    session_id, fingerprint = create_user_session(user["id"])
                    session["session_token"] = session_id
                    session["session_fingerprint"] = fingerprint
                    session.permanent = True
                    
                    clear_failed_login(user["email"])
                    log_security_event("LOGIN_SUCCESS", user["id"], "2FA verified")
                    log_security_event("2FA_VERIFIED", user["id"])
                    
                    return redirect(url_for("profile"))
                else:
                    log_security_event("2FA_FAILED", pending_user_id, severity="WARNING")
                    error = "Invalid verification code. Please try again."
                    show_2fa = True
                    return render_template("login.html", active_page="login", error=error, 
                                         current_user=None, show_2fa=show_2fa)
            else:
                session.pop("pending_2fa_user_id", None)
                error = "Session expired. Please login again."
                return render_template("login.html", active_page="login", error=error, current_user=None)
        
        # Regular login flow
        raw_email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"
        
        # Validate password length (prevent extremely long passwords for DoS)
        if len(password) > 128:
            error = "Invalid credentials."
            return render_template("login.html", active_page="login", error=error, current_user=None)
        
        # Admin login check (before email sanitization)
        if raw_email == "0000" and password == "0000":
            session["is_admin"] = True
            session.pop("user_id", None)
            session.permanent = True
            log_security_event("ADMIN_LOGIN", 0, f"ip={ip}")
            return redirect(url_for("admin_dashboard"))
        
        # Sanitize email for regular user login
        email = sanitize_email(raw_email)
        
        # Check account lockout BEFORE attempting login
        is_locked, remaining = check_account_lockout(email)
        if is_locked:
            minutes = (remaining // 60) + 1
            error = f"Account temporarily locked due to too many failed attempts. Please try again in {minutes} minute(s)."
            log_security_event("LOGIN_BLOCKED", None, f"email={email}, locked", severity="WARNING")
            return render_template("login.html", active_page="login", error=error, current_user=None)
        
        user = get_user_by_email(email)
        
        if user and verify_password(password, user.get("password", "")):
            # Upgrade legacy SHA256 hash to bcrypt on successful login
            if user.get("password") and len(user.get("password", "")) == 64:
                users_data = load_users()
                for u in users_data["users"]:
                    if u["id"] == user["id"]:
                        u["password"] = hash_password(password)
                        save_users(users_data)
                        log_security_event("PASSWORD_HASH_UPGRADED", user["id"])
                        break
            
            # Check if 2FA is enabled
            if user.get("totp_secret") and user.get("totp_enabled"):
                # Store user ID in session for 2FA verification
                session["pending_2fa_user_id"] = user["id"]
                show_2fa = True
                return render_template("login.html", active_page="login", error=None,
                                     current_user=None, show_2fa=show_2fa)
            
            # No 2FA - complete login
            session["user_id"] = user["id"]
            session.pop("is_admin", None)
            session_id, fingerprint = create_user_session(user["id"])
            session["session_token"] = session_id
            session["session_fingerprint"] = fingerprint
            session.permanent = True
            
            # Cache user data in session to survive file sync issues
            session["_cached_user_name"] = user.get("name", "")
            session["_cached_user_email"] = user.get("email", "")
            session["_cached_user_major"] = user.get("major", "")
            session["_cached_user_year"] = user.get("year", "")
            
            clear_failed_login(email)
            log_security_event("LOGIN_SUCCESS", user["id"])
            
            # DEBUG: Log successful login
            print(f"DEBUG LOGIN SUCCESS: user_id={user['id']}, name={user['name']}, email={user['email']}")
            print(f"DEBUG SESSION AFTER LOGIN: user_id={session.get('user_id')}, session_token={session.get('session_token')[:8] if session.get('session_token') else None}...")
            
            return redirect(url_for("profile"))
        else:
            # Record failed attempt
            is_now_locked, attempts_remaining = record_failed_login(email, ip)
            
            if is_now_locked:
                error = "Account temporarily locked due to too many failed attempts. Please try again in 15 minutes."
            elif attempts_remaining <= 2:
                error = f"Invalid email or password. {attempts_remaining} attempt(s) remaining before lockout."
            else:
                error = "Invalid email or password."
            
            log_security_event("LOGIN_FAILED", None, f"email={email}", severity="WARNING")
    
    return render_template("login.html", active_page="login", error=error, current_user=None, show_2fa=show_2fa)


@app.route("/signup", methods=["GET", "POST"])
@rate_limit(max_requests=8, window_seconds=60)  # Prevent spam signups
def signup():
    if get_current_user():
        return redirect(url_for("profile"))
    
    error = None
    # Store form data to repopulate on error
    form_data = {
        'name': '',
        'email': '',
        'major': '',
        'year': '',
        'bio': '',
        'sleep_schedule': 'Normal',
        'cleanliness': 3,
        'noise_tolerance': 3,
        'hobbies': [],
        'looking_for': [],
        'state': '',
        'city': '',
        'zip_code': ''
    }
    
    if request.method == "POST":
        # Sanitize all inputs
        name = sanitize_input(request.form.get("name", ""), max_length=100)
        email = sanitize_email(request.form.get("email", ""))
        raw_email = request.form.get("email", "")  # Keep original for form repopulation
        password = request.form.get("password", "")
        major = sanitize_input(request.form.get("major", ""), max_length=100)
        year = sanitize_input(request.form.get("year", ""), max_length=20)
        bio = sanitize_input(request.form.get("bio", ""), max_length=500, allow_newlines=True)
        sleep_schedule = sanitize_input(request.form.get("sleep_schedule", "Normal"), max_length=50)
        cleanliness = sanitize_integer(request.form.get("cleanliness", 3), min_val=1, max_val=5, default=3)
        noise_tolerance = sanitize_integer(request.form.get("noise_tolerance", 3), min_val=1, max_val=5, default=3)
        hobbies = [sanitize_input(h, max_length=50) for h in request.form.getlist("hobbies")][:20]  # Limit number of hobbies
        looking_for = [sanitize_input(l, max_length=50) for l in request.form.getlist("looking_for")][:10]
        # Location fields
        state = sanitize_input(request.form.get("state", ""), max_length=50)
        city = sanitize_input(request.form.get("city", ""), max_length=100)
        zip_code = sanitize_input(request.form.get("zip_code", ""), max_length=10)
        
        # Store form data for repopulation on error
        form_data = {
            'name': name,
            'email': raw_email,  # Use raw email so user can see what they typed
            'major': major,
            'year': year,
            'bio': bio,
            'sleep_schedule': sleep_schedule,
            'cleanliness': cleanliness,
            'noise_tolerance': noise_tolerance,
            'hobbies': hobbies,
            'looking_for': looking_for,
            'state': state,
            'city': city,
            'zip_code': zip_code
        }
        
        # Validation
        if not name or not raw_email or not password or not major or not year:
            error = "Please fill in all required fields."
        elif not email:  # sanitize_email returns "" for invalid emails
            error = "Please enter a valid email address."
        elif get_user_by_email(email):
            error = "An account with this email already exists."
        else:
            # Validate password strength (NIST SP 800-63B compliant)
            is_valid, pwd_error, strength_score = validate_password_strength(password, email=email, name=name)
            if not is_valid:
                error = pwd_error
            else:
                # Create new user
                data = load_users()
                new_user = {
                    "id": data["next_id"],
                    "name": name,
                    "email": email,
                    "password": hash_password(password),
                    "password_strength": strength_score,
                    "major": major,
                    "year": year,
                    "bio": bio,
                    "sleep_schedule": sleep_schedule,
                    "cleanliness": cleanliness,
                    "noise_tolerance": noise_tolerance,
                    "hobbies": hobbies,
                    "looking_for": looking_for,
                    "gaming_preferences": [],
                    "study_habits": "Flexible",
                    "state": state,
                    "city": city,
                    "zip_code": zip_code,
                    "joined": datetime.now().strftime("%B %Y"),
                    "totp_secret": None,
                    "totp_enabled": False,
                    "backup_codes": []
                }
                data["users"].append(new_user)
                data["next_id"] += 1
                save_users(data)
                
                # Add to students for matching
                add_user_to_students(new_user)
                
                # Log security event
                log_security_event("ACCOUNT_CREATED", new_user["id"], f"email={email}")
                
                # Log them in with session management
                session["user_id"] = new_user["id"]
                session_id, fingerprint = create_user_session(new_user["id"])
                session["session_token"] = session_id
                session["session_fingerprint"] = fingerprint
                
                return redirect(url_for("profile"))
    
    return render_template("signup.html", active_page="signup", error=error, current_user=None, us_states=US_STATES, form_data=form_data)


@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    session_token = session.get("session_token")
    
    # Revoke the current session
    if user_id and session_token:
        revoke_session(user_id, session_token)
        log_security_event("LOGOUT", user_id)
    
    # Clear all session data
    session.pop("user_id", None)
    session.pop("is_admin", None)
    session.pop("impersonate_id", None)
    session.pop("session_token", None)
    session.pop("session_fingerprint", None)
    session.pop("pending_2fa_user_id", None)
    
    return redirect(url_for("home"))


# ===== ADMIN ROUTES =====

@app.route("/admin")
def admin_dashboard():
    """Admin dashboard - manage all users and students."""
    if not is_admin():
        return redirect(url_for("login"))
    
    users = load_users().get("users", [])
    students = load_student_profiles()
    messages_data = load_messages()
    
    stats = {
        "total_users": len(users),
        "total_students": len(students),
        "total_messages": len(messages_data.get("messages", []))
    }
    
    # Get current impersonation status
    impersonate_id = session.get("impersonate_id")
    impersonating_user = None
    if impersonate_id:
        impersonating_user = get_user_by_id(impersonate_id)
        if not impersonating_user:
            impersonating_user = get_student_by_id(impersonate_id)
    
    return render_template(
        "admin.html",
        active_page="admin",
        current_user=get_current_user(),
        users=users,
        students=students,
        stats=stats,
        impersonating_user=impersonating_user
    )


@app.route("/admin/impersonate/<int:user_id>", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60)
def admin_impersonate(user_id):
    """Admin: Start impersonating a user for testing."""
    if not is_admin():
        security_logger.warning(f"Unauthorized admin impersonate attempt from {request.remote_addr}")
        return redirect(url_for("login"))
    
    # Validate CSRF
    if not validate_csrf_token():
        return jsonify({"error": "Invalid request"}), 403
    
    # Validate user_id
    if user_id <= 0:
        return redirect(url_for("admin_dashboard"))
    
    # Try users.json first, then fall back to students.json
    user = get_user_by_id(user_id)
    if not user:
        user = get_student_by_id(user_id)
    
    if user:
        session["impersonate_id"] = user_id
        session.modified = True  # Force session to save
        security_logger.info(f"Admin impersonating user {user_id} - session impersonate_id set to {session.get('impersonate_id')}")
        print(f"DEBUG: Set impersonate_id to {user_id}, session now has: is_admin={session.get('is_admin')}, impersonate_id={session.get('impersonate_id')}")
    else:
        print(f"DEBUG: User {user_id} not found in users.json or students.json!")
    
    return redirect(url_for("profile"))


@app.route("/admin/stop-impersonate", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60)
def admin_stop_impersonate():
    """Admin: Stop impersonating and return to admin mode."""
    if not is_admin():
        return redirect(url_for("login"))
    
    session.pop("impersonate_id", None)
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60)
def admin_delete_user(user_id):
    """Delete a user (admin only)."""
    if not is_admin():
        security_logger.warning(f"Unauthorized admin delete attempt from {request.remote_addr}")
        return redirect(url_for("login"))
    
    # Validate CSRF
    if not validate_csrf_token():
        return jsonify({"error": "Invalid request"}), 403
    
    # Validate user_id
    if user_id <= 0:
        return redirect(url_for("admin_dashboard"))
    
    security_logger.info(f"Admin deleting user {user_id}")
    
    # Delete from users.json
    data = load_users()
    data["users"] = [u for u in data["users"] if u["id"] != user_id]
    save_users(data)
    
    # Delete from students.json
    try:
        with open(get_file_path("students.json"), "r", encoding="utf-8") as f:
            students_data = json.load(f)
        students_data["students"] = [s for s in students_data["students"] if s["id"] != user_id]
        with open(get_file_path("students.json"), "w", encoding="utf-8") as f:
            json.dump(students_data, f, indent=2)
    except:
        pass
    
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/view-user/<int:user_id>")
def admin_view_user(user_id):
    """View a user's full details (admin only)."""
    if not is_admin():
        return redirect(url_for("login"))
    
    user = get_user_by_id(user_id)
    student = get_student_by_id(user_id)
    
    return render_template(
        "admin_user.html",
        active_page="admin",
        current_user=get_current_user(),
        user=user,
        student=student
    )


@app.route("/profile/edit", methods=["GET", "POST"])
def edit_profile():
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    error = None
    
    if request.method == "POST":
        # Sanitize all inputs
        name = sanitize_input(request.form.get("name", ""), max_length=100)
        major = sanitize_input(request.form.get("major", ""), max_length=100)
        year = sanitize_input(request.form.get("year", ""), max_length=20)
        bio = sanitize_input(request.form.get("bio", ""), max_length=500, allow_newlines=True)
        sleep_schedule = sanitize_input(request.form.get("sleep_schedule", "Normal"), max_length=50)
        cleanliness = sanitize_integer(request.form.get("cleanliness", 3), min_val=1, max_val=5, default=3)
        noise_tolerance = sanitize_integer(request.form.get("noise_tolerance", 3), min_val=1, max_val=5, default=3)
        hobbies = [sanitize_input(h, max_length=50) for h in request.form.getlist("hobbies")][:20]
        looking_for = [sanitize_input(l, max_length=50) for l in request.form.getlist("looking_for")][:10]
        
        if not name or not major or not year:
            error = "Please fill in all required fields."
        else:
            # Handle profile photo upload
            profile_photo = current_user.get("profile_photo", "")
            if 'profile_photo' in request.files:
                file = request.files['profile_photo']
                if file and file.filename and allowed_file(file.filename):
                    # Delete old photo if exists
                    if profile_photo:
                        old_path = os.path.join(app.config['UPLOAD_FOLDER'], profile_photo)
                        if os.path.exists(old_path):
                            os.remove(old_path)
                    # Save new photo with unique name
                    ext = file.filename.rsplit('.', 1)[1].lower()
                    filename = f"{current_user['id']}_{uuid.uuid4().hex[:8]}.{ext}"
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                    profile_photo = filename
            
            # Update user
            data = load_users()
            for user in data["users"]:
                if user["id"] == current_user["id"]:
                    user["name"] = name
                    user["major"] = major
                    user["year"] = year
                    user["bio"] = bio
                    user["sleep_schedule"] = sleep_schedule
                    user["cleanliness"] = cleanliness
                    user["noise_tolerance"] = noise_tolerance
                    user["hobbies"] = hobbies
                    user["looking_for"] = looking_for
                    user["profile_photo"] = profile_photo
                    save_users(data)
                    
                    # Update students.json too
                    add_user_to_students(user)
                    break
            
            return redirect(url_for("profile"))
    
    return render_template("edit_profile.html", active_page="profile", current_user=current_user, error=error)


@app.route("/messages")
def messages():
    """Show the messages/conversations page."""
    current_user = get_current_user()
    
    # DEBUG: Log session state for troubleshooting
    print(f"DEBUG /messages: session.user_id={session.get('user_id')}, current_user={current_user.get('name') if current_user else None}, is_admin={session.get('is_admin')}, impersonate_id={session.get('impersonate_id')}")
    
    # Require login - block pure admins but allow admin testing mode
    if not current_user or is_pure_admin(current_user):
        print(f"DEBUG /messages: Redirecting to login - current_user={current_user}, is_pure_admin={is_pure_admin(current_user) if current_user else 'N/A'}")
        return redirect(url_for("login"))
    
    user_id = current_user["id"]
    
    # Update online status
    update_user_online_status(user_id)
    
    conversations = get_conversations_for_user(user_id)
    
    return render_template(
        "messages.html",
        conversations=conversations,
        active_chat=False,
        current_user_id=user_id,
        active_chat_id=None,
        active_page="messages",
        current_user=current_user,
        chat_partner=None,
        partner_online=None,
        partner_last_seen=None,
        messages=[],
        match_score=0
    )


@app.route("/chat/<int:other_id>", methods=["GET", "POST"])
@rate_limit(max_requests=60, window_seconds=60)  # Allow frequent messaging but prevent spam
def chat(other_id):
    """Show chat with a specific person or send a message."""
    current_user = get_current_user()
    
    # Require login - like Instagram/Tinder
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    user_id = current_user["id"]
    
    # Validate other_id
    if other_id <= 0 or other_id == user_id:
        return redirect(url_for("messages", user_id=user_id))
    
    # Update online status
    update_user_online_status(user_id)
    
    chat_partner = get_student_by_id(other_id)
    user_profile = get_student_by_id(user_id)
    
    if not chat_partner or not user_profile:
        return redirect(url_for("messages", user_id=user_id))
    
    # Check if users are connected - must accept connection before messaging
    if not are_users_connected(user_id, other_id):
        # Get connection status to show appropriate message
        status, direction = get_connection_status(user_id, other_id)
        return render_template("chat_blocked.html",
            active_page="messages",
            current_user=current_user,
            chat_partner=chat_partner,
            connection_status=status,
            connection_direction=direction
        )
    
    # Handle sending a new message (with optional attachment)
    if request.method == "POST":
        # Sanitize message text
        message_text = sanitize_input(request.form.get("message", ""), max_length=2000, allow_newlines=True)
        attachment = None
        attachment_type = None
        attachment_name = None
        
        # Handle file upload securely
        if 'attachment' in request.files:
            file = request.files['attachment']
            if file and file.filename and allowed_file(file.filename):
                # Extra filename sanitization
                original_filename = sanitize_filename_strict(file.filename)
                if original_filename:
                    ext = original_filename.rsplit('.', 1)[1].lower() if '.' in original_filename else ''
                    if ext in ALLOWED_EXTENSIONS:
                        attachment_type = get_file_type(original_filename)
                        attachment_name = original_filename
                        filename = f"msg_{user_id}_{other_id}_{uuid.uuid4().hex[:8]}.{ext}"
                        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                        attachment = filename
        
        # Get and sanitize reply_to_id if replying to a message
        reply_to_id = sanitize_id(request.form.get("reply_to_id", ""))
        
        # Only save if there's text or attachment
        if message_text or attachment:
            data = load_messages()
            new_message = {
                "id": uuid.uuid4().hex[:12],
                "sender_id": user_id,
                "recipient_id": other_id,
                "text": message_text,
                "time": datetime.now().strftime("%I:%M %p"),
                "date": datetime.now().strftime("%Y-%m-%d"),
                "read": False,
                "reactions": []
            }
            
            if attachment:
                new_message["attachment"] = attachment
                new_message["attachment_type"] = attachment_type
                new_message["attachment_name"] = attachment_name
            
            if reply_to_id:
                # Verify reply_to message exists and user has access
                valid_reply = False
                for msg in data.get("messages", []):
                    if msg.get("id") == reply_to_id:
                        if (msg["sender_id"] == user_id or msg["recipient_id"] == user_id):
                            valid_reply = True
                            break
                if valid_reply:
                    new_message["reply_to"] = reply_to_id
            
            data["messages"].append(new_message)
            save_messages(data)
        
        # Check if AJAX request
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({
                "success": True,
                "message": {
                    "id": new_message["id"],
                    "sender_id": new_message["sender_id"],
                    "text": new_message["text"],
                    "time": new_message["time"],
                    "attachment": new_message.get("attachment"),
                    "attachment_type": new_message.get("attachment_type"),
                    "attachment_name": new_message.get("attachment_name"),
                    "reply_to": new_message.get("reply_to")
                }
            })
        
        return redirect(url_for("chat", other_id=other_id, user_id=user_id))
    
    # Get messages and conversations
    chat_messages = get_chat_messages(user_id, other_id)
    conversations = get_conversations_for_user(user_id)
    
    # Calculate match score between these two
    score, _, _ = MatchingAlgorithm.calculate_compatibility(user_profile, chat_partner)
    
    # Get partner's online status
    partner_online = is_user_online(other_id)
    partner_last_seen = get_user_last_seen(other_id)
    
    return render_template(
        "messages.html",
        conversations=conversations,
        active_chat=True,
        active_chat_id=other_id,
        current_user_id=user_id,
        chat_partner=chat_partner,
        partner_online=partner_online,
        partner_last_seen=partner_last_seen,
        messages=chat_messages,
        match_score=score,
        active_page="messages",
        current_user=current_user
    )


# ===== SOCIAL FEATURES =====

@app.route("/discover")
def discover():
    """Discover/explore page with filters."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    students = load_student_profiles()
    
    # Get and sanitize filter params
    major_filter = sanitize_input(request.args.get("major", ""), max_length=100)
    year_filter = sanitize_input(request.args.get("year", ""), max_length=20)
    sleep_filter = sanitize_input(request.args.get("sleep", ""), max_length=50)
    hobby_filter = sanitize_input(request.args.get("hobby", ""), max_length=50)
    
    # Apply filters
    filtered = []
    for s in students:
        if s["id"] == current_user["id"]:
            continue
        if major_filter and s.get("major", "").lower() != major_filter.lower():
            continue
        if year_filter and s.get("year", "") != year_filter:
            continue
        if sleep_filter and s.get("sleep_schedule", "") != sleep_filter:
            continue
        if hobby_filter and hobby_filter not in s.get("hobbies", []):
            continue
        filtered.append(s)
    
    # Calculate match scores
    user_profile = get_student_by_id(current_user["id"])
    results = []
    for s in filtered:
        score, traits, _ = MatchingAlgorithm.calculate_compatibility(user_profile, s)
        results.append({
            "profile": s,
            "score": score,
            "traits": traits[:3],
            "liked": has_liked(current_user["id"], s["id"])
        })
    
    # Sort by score
    results.sort(key=lambda x: x["score"], reverse=True)
    
    # Get unique values for filters
    all_majors = list(set(s.get("major", "") for s in students if s.get("major")))
    all_hobbies = list(set(h for s in students for h in s.get("hobbies", [])))
    
    return render_template(
        "discover.html",
        active_page="discover",
        current_user=current_user,
        results=results,
        all_majors=sorted(all_majors),
        all_hobbies=sorted(all_hobbies),
        filters={
            "major": major_filter,
            "year": year_filter,
            "sleep": sleep_filter,
            "hobby": hobby_filter
        }
    )


@app.route("/user/<int:user_id>")
def view_user(user_id):
    """View another user's profile."""
    current_user = get_current_user()
    
    # Require login to view profiles - like Instagram/Tinder
    if not current_user:
        return redirect(url_for("login"))
    
    student = get_student_by_id(user_id)
    user = get_user_by_id(user_id)
    
    if not student:
        return redirect(url_for("discover"))
    
    # Calculate match score if logged in
    match_score = None
    is_liked = False
    connection_status = None
    connection_direction = None
    
    if current_user and not current_user.get("is_admin") and current_user["id"] != user_id:
        user_profile = get_student_by_id(current_user["id"])
        if user_profile:
            match_score, traits, conflicts = MatchingAlgorithm.calculate_compatibility(user_profile, student)
        is_liked = has_liked(current_user["id"], user_id)
        connection_status, connection_direction = get_connection_status(current_user["id"], user_id)
    
    # Get who liked this profile
    liked_by_count = len(get_who_liked_user(user_id))
    connections_count = len(get_connections(user_id))
    
    return render_template(
        "view_user.html",
        active_page="discover",
        current_user=current_user,
        profile=student,
        user=user,
        match_score=match_score,
        is_liked=is_liked,
        connection_status=connection_status,
        connection_direction=connection_direction,
        liked_by_count=liked_by_count,
        connections_count=connections_count
    )


@app.route("/like/<int:target_id>", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60)
def like_user(target_id):
    """Toggle like on a user profile."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return jsonify({"error": "Not logged in"}), 401
    
    # Validate target_id
    if target_id <= 0 or target_id == current_user["id"]:
        return jsonify({"error": "Invalid target"}), 400
    
    # Verify target user exists
    target = get_user_by_id(target_id)
    if not target:
        return jsonify({"error": "User not found"}), 404
    
    is_liked = toggle_like(current_user["id"], target_id)
    return jsonify({"liked": is_liked})


@app.route("/connect/<int:target_id>", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60)
def connect_user(target_id):
    """Send a connection request."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    # Validate target_id
    if target_id <= 0 or target_id == current_user["id"]:
        return redirect(url_for("discover"))
    
    # Verify target user exists
    target = get_user_by_id(target_id)
    if not target:
        return redirect(url_for("discover"))
    
    success, message = send_connection_request(current_user["id"], target_id)
    return redirect(url_for("view_user", user_id=target_id))


@app.route("/respond-connection/<int:other_id>/<action>", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60)
def respond_to_connection(other_id, action):
    """Accept or decline a connection request."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    # Validate other_id
    if other_id <= 0 or other_id == current_user["id"]:
        return redirect(url_for("notifications_page"))
    
    # Validate action (whitelist)
    if action not in ["accept", "decline"]:
        return redirect(url_for("notifications_page"))
    
    accept = action == "accept"
    respond_connection(current_user["id"], other_id, accept)
    return redirect(url_for("notifications_page"))


@app.route("/notification/read/<int:notif_id>", methods=["POST"])
@rate_limit(max_requests=60, window_seconds=60)
def mark_single_notification_read(notif_id):
    """Mark a single notification as read via AJAX."""
    current_user = get_current_user()
    if not current_user:
        return jsonify({"error": "Unauthorized"}), 401
    
    success = mark_notification_read(notif_id)
    return jsonify({"success": success})


@app.route("/notifications")
def notifications_page():
    """View all notifications."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    notifs = get_notifications(current_user["id"])
    pending = get_pending_requests(current_user["id"])
    
    # Get student info for pending requests with timestamp
    pending_requests = []
    data = load_activity()
    for pid in pending:
        student = get_student_by_id(pid)
        if student:
            # Find the connection request time
            request_time = None
            for c in data["connections"]:
                if c["user1"] == pid and c["user2"] == current_user["id"] and c["status"] == "pending":
                    request_time = c.get("time")
                    break
            
            student_data = student.copy()
            if request_time:
                student_data["request_time"] = request_time
                student_data["request_time_ago"] = format_time_ago(request_time)
                student_data["request_time_full"] = datetime.strptime(request_time, "%Y-%m-%d %H:%M:%S").strftime("%B %d, %Y at %I:%M %p")
            pending_requests.append(student_data)
    
    # Don't auto-mark as read, let user interact
    # mark_notifications_read(current_user["id"])
    
    return render_template(
        "notifications.html",
        active_page="notifications",
        current_user=current_user,
        notifications=notifs,
        pending_requests=pending_requests
    )


@app.route("/saved")
def saved_profiles():
    """View saved/liked profiles."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    liked_ids = get_likes_for_user(current_user["id"])
    saved = []
    user_profile = get_student_by_id(current_user["id"])
    
    for lid in liked_ids:
        student = get_student_by_id(lid)
        if student and user_profile:
            score, traits, _ = MatchingAlgorithm.calculate_compatibility(user_profile, student)
            saved.append({
                "profile": student,
                "score": score,
                "traits": traits[:2]
            })
    
    return render_template(
        "saved.html",
        active_page="saved",
        current_user=current_user,
        saved=saved
    )


@app.route("/connections")
def connections_page():
    """View all connections."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    connection_ids = get_connections(current_user["id"])
    connections = []
    
    for cid in connection_ids:
        student = get_student_by_id(cid)
        if student:
            connections.append(student)
    
    return render_template(
        "connections.html",
        active_page="connections",
        current_user=current_user,
        connections=connections
    )


# Update profile route to include more data
@app.route("/profile")
def profile():
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    if is_pure_admin(current_user):
        return redirect(url_for("admin_dashboard"))
    
    # Get stats
    liked_count = len(get_likes_for_user(current_user["id"]))
    liked_by_count = len(get_who_liked_user(current_user["id"]))
    connections_count = len(get_connections(current_user["id"]))
    
    student = get_student_by_id(current_user["id"])
    
    return render_template(
        "profile.html", 
        active_page="profile", 
        current_user=current_user,
        student=student,
        liked_count=liked_count,
        liked_by_count=liked_by_count,
        connections_count=connections_count
    )


# ===== LISTINGS ROUTES (Hotels, Dorms, Properties) =====

@app.route("/listings")
def listings_page():
    """Browse all property listings with location filters."""
    current_user = get_current_user()
    
    # Get and sanitize filter params
    state_filter = sanitize_input(request.args.get("state", ""), max_length=50)
    city_filter = sanitize_input(request.args.get("city", ""), max_length=100)
    zip_filter = sanitize_input(request.args.get("zip", ""), max_length=10)
    type_filter = sanitize_input(request.args.get("type", ""), max_length=50)
    
    # Get listings
    if state_filter or city_filter or zip_filter:
        listings = get_listings_by_location(state_filter, city_filter, zip_filter)
    else:
        data = load_listings()
        listings = [l for l in data.get("listings", []) if l.get("status") == "active"]
    
    # Apply type filter
    if type_filter:
        listings = [l for l in listings if l.get("type") == type_filter]
    
    # Get unique values for filters
    all_listings = load_listings().get("listings", [])
    all_states = sorted(list(set(l.get("state", "") for l in all_listings if l.get("state"))))
    all_cities = sorted(list(set(l.get("city", "") for l in all_listings if l.get("city"))))
    
    return render_template(
        "listings.html",
        active_page="listings",
        current_user=current_user,
        listings=listings,
        all_states=all_states if all_states else US_STATES,
        all_cities=all_cities,
        filters={
            "state": state_filter,
            "city": city_filter,
            "zip": zip_filter,
            "type": type_filter
        }
    )


@app.route("/listing/<int:listing_id>")
def view_listing(listing_id):
    """View a single listing detail."""
    current_user = get_current_user()
    listing = get_listing_by_id(listing_id)
    
    if not listing:
        return redirect(url_for("listings_page"))
    
    # Get owner info
    owner = get_user_by_id(listing["owner_id"])
    
    # Get roommates looking in this area
    potential_roommates = []
    if current_user and not current_user.get("is_admin"):
        students = load_student_profiles()
        user_profile = get_student_by_id(current_user["id"])
        for s in students:
            if s["id"] != current_user["id"]:
                # Check if student is in same location
                user = get_user_by_id(s["id"])
                if user and (user.get("state") == listing.get("state") or user.get("city", "").lower() == listing.get("city", "").lower()):
                    if user_profile:
                        score, traits, _ = MatchingAlgorithm.calculate_compatibility(user_profile, s)
                        potential_roommates.append({
                            "profile": s,
                            "score": score,
                            "location": f"{user.get('city', '')}, {user.get('state', '')}"
                        })
        potential_roommates.sort(key=lambda x: x["score"], reverse=True)
        potential_roommates = potential_roommates[:6]
    
    return render_template(
        "listing_detail.html",
        active_page="listings",
        current_user=current_user,
        listing=listing,
        owner=owner,
        potential_roommates=potential_roommates
    )


@app.route("/listings/create", methods=["GET", "POST"])
@rate_limit(max_requests=10, window_seconds=60)
def create_listing_page():
    """Create a new property listing."""
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    error = None
    success = None
    
    if request.method == "POST":
        # Sanitize all inputs
        name = sanitize_input(request.form.get("name", ""), max_length=200)
        listing_type = sanitize_input(request.form.get("type", ""), max_length=50)
        description = sanitize_input(request.form.get("description", ""), max_length=2000, allow_newlines=True)
        address = sanitize_input(request.form.get("address", ""), max_length=300)
        city = sanitize_input(request.form.get("city", ""), max_length=100)
        state = sanitize_input(request.form.get("state", ""), max_length=50)
        zip_code = sanitize_input(request.form.get("zip_code", ""), max_length=10)
        price_range = sanitize_input(request.form.get("price_range", ""), max_length=50)
        rooms_available = request.form.get("rooms_available", "1")
        amenities = [sanitize_input(a, max_length=50) for a in request.form.getlist("amenities")][:20]
        contact_email = sanitize_email(request.form.get("contact_email", ""))
        contact_phone = sanitize_input(request.form.get("contact_phone", ""), max_length=20)
        
        # Validate listing type (whitelist approach)
        allowed_types = ['hotel', 'inn', 'dorm', 'apartment', 'house', 'room', 'studio']
        if listing_type not in allowed_types:
            listing_type = 'room'
        
        if not name or not listing_type or not city or not state:
            error = "Please fill in all required fields."
        else:
            listing_data = {
                "name": name,
                "type": listing_type,
                "description": description,
                "address": address,
                "city": city,
                "state": state,
                "zip_code": zip_code,
                "price_range": price_range,
                "rooms_available": sanitize_integer(rooms_available, min_val=1, max_val=100, default=1),
                "amenities": amenities,
                "contact_email": contact_email or current_user.get("email", ""),
                "contact_phone": contact_phone
            }
            listing = create_listing(current_user["id"], listing_data)
            success = f"Listing '{name}' created successfully!"
            return redirect(url_for("view_listing", listing_id=listing["id"]))
    
    return render_template(
        "create_listing.html",
        active_page="listings",
        current_user=current_user,
        us_states=US_STATES,
        error=error,
        success=success
    )


@app.route("/my-listings")
def my_listings():
    """View user's own listings."""
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    listings = get_listings_by_owner(current_user["id"])
    
    return render_template(
        "my_listings.html",
        active_page="listings",
        current_user=current_user,
        listings=listings
    )


@app.route("/listing/<int:listing_id>/delete", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60)
def delete_listing(listing_id):
    """Delete a listing (owner only)."""
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))
    
    # Validate listing_id
    if listing_id <= 0:
        return redirect(url_for("my_listings"))
    
    listing = get_listing_by_id(listing_id)
    if listing and (listing["owner_id"] == current_user["id"] or is_admin()):
        data = load_listings()
        data["listings"] = [l for l in data["listings"] if l["id"] != listing_id]
        save_listings(data)
    
    return redirect(url_for("my_listings"))


@app.route("/find-roommates")
def find_roommates_by_location():
    """Find potential roommates by location."""
    current_user = get_current_user()
    if not current_user or is_pure_admin(current_user):
        return redirect(url_for("login"))
    
    # Get and sanitize filter params
    state_filter = sanitize_input(request.args.get("state", ""), max_length=50)
    city_filter = sanitize_input(request.args.get("city", ""), max_length=100)
    zip_filter = sanitize_input(request.args.get("zip", ""), max_length=10)
    
    students = load_student_profiles()
    user_profile = get_student_by_id(current_user["id"])
    
    results = []
    for s in students:
        if s["id"] == current_user["id"]:
            continue
        
        user = get_user_by_id(s["id"])
        if not user:
            continue
        
        # Apply location filters
        if state_filter and user.get("state", "").lower() != state_filter.lower():
            continue
        if city_filter and city_filter.lower() not in user.get("city", "").lower():
            continue
        if zip_filter and user.get("zip_code", "") != zip_filter:
            continue
        
        if user_profile:
            score, traits, _ = MatchingAlgorithm.calculate_compatibility(user_profile, s)
            results.append({
                "profile": s,
                "user": user,
                "score": score,
                "traits": traits[:3],
                "location": f"{user.get('city', 'Unknown')}, {user.get('state', '')}"
            })
    
    results.sort(key=lambda x: x["score"], reverse=True)
    
    # Get all unique locations from users
    all_users = load_users().get("users", [])
    all_states = sorted(list(set(u.get("state", "") for u in all_users if u.get("state"))))
    all_cities = sorted(list(set(u.get("city", "") for u in all_users if u.get("city"))))
    
    return render_template(
        "find_roommates.html",
        active_page="find",
        current_user=current_user,
        results=results,
        all_states=all_states if all_states else US_STATES,
        all_cities=all_cities,
        filters={
            "state": state_filter,
            "city": city_filter,
            "zip": zip_filter
        }
    )


# ===== LEGAL & INFO PAGES =====

@app.route("/privacy")
def privacy_page():
    """Privacy Policy page."""
    return render_template("privacy.html", active_page="privacy")


@app.route("/terms")
def terms_page():
    """Terms of Service page."""
    return render_template("terms.html", active_page="terms")


@app.route("/contact")
def contact_page():
    """Contact page."""
    return render_template("contact.html", active_page="contact")


@app.route("/offline")
def offline_page():
    """Offline page for PWA."""
    return render_template("offline.html", active_page="offline")


if __name__ == "__main__":
    # Run the web app - host='0.0.0.0' allows access from other devices on the network
    # Your friend can access via http://YOUR_COMPUTER_IP:5000
    import socket
    
    # Get local IP address
    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except:
        local_ip = "127.0.0.1"
    
    port = 5000
    print("\n" + "="*50)
    print("🏠 DormMate Server Starting!")
    print("="*50)
    print(f"📍 Local:   http://localhost:{port}")
    print(f"📍 Network: http://{local_ip}:{port}")
    print("="*50 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=port)
