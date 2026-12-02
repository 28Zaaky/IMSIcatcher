"""Authentication module with Argon2, JWT, rate limiting, 2FA TOTP"""

import os
import sqlite3
import secrets
import hashlib
import hmac
import time
import json
import logging
from datetime import datetime, timedelta
from functools import wraps
from typing import Optional, Dict, Tuple
from dataclasses import dataclass
from pathlib import Path

import jwt
from argon2 import PasswordHasher, exceptions as argon2_exceptions
from flask import request, jsonify, g

# Logging config
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger('api.auth')

# Minimum response time to prevent timing attacks (seconds)
MIN_AUTH_RESPONSE_TIME = 0.3


# Use IMSI_SECRET_KEY env var in production
SECRET_KEY = os.environ.get('IMSI_SECRET_KEY', 'imsi-catcher-dev-key-change-in-production-abc123xyz789')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRY_HOURS = 8
REFRESH_TOKEN_DAYS = 7
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 30
RATE_LIMIT_REQUESTS = 100
RATE_LIMIT_WINDOW = 60  # seconds

# Argon2id params per OWASP 2024
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64MB RAM per hash
    parallelism=4,
    hash_len=32,
    salt_len=16
)


AUTH_DB_PATH = os.environ.get('AUTH_DB_PATH', 'auth.db')

def get_auth_db():
    """Get auth database connection"""
    Path(AUTH_DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(AUTH_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_auth_db():
    """Initialize auth database"""
    conn = get_auth_db()
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'operator',
            unit TEXT,
            badge_number TEXT,
            email TEXT,
            totp_secret TEXT,
            totp_enabled INTEGER DEFAULT 0,
            active INTEGER DEFAULT 1,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TEXT,
            last_login TEXT,
            last_ip TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            refresh_token_hash TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            expires_at TEXT NOT NULL,
            revoked INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT (datetime('now')),
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            resource TEXT,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            success INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
            ip_address TEXT PRIMARY KEY,
            request_count INTEGER DEFAULT 0,
            window_start TEXT DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
        CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
    ''')
    conn.commit()
    conn.close()
    logger.info("Auth database initialized")

# Initialize on import
init_auth_db()


def constant_time_delay(start_time: float, min_duration: float = MIN_AUTH_RESPONSE_TIME):
    """Ensure minimum response time to prevent timing attacks"""
    elapsed = time.time() - start_time
    if elapsed < min_duration:
        time.sleep(min_duration - elapsed)

def secure_compare(a: str, b: str) -> bool:
    """Constant-time string comparison"""
    return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))

def log_security_event(event_type: str, username: str = None, ip: str = None,
                       success: bool = False, details: str = None):
    """Log security events in SIEM-compatible format"""
    event = {
        'timestamp': datetime.utcnow().isoformat(),
        'event_type': event_type,
        'username': username or 'anonymous',
        'ip_address': ip or (request.remote_addr if request else 'unknown'),
        'success': success,
        'user_agent': request.headers.get('User-Agent', 'unknown')[:100] if request else 'unknown',
        'details': details
    }

    if success:
        logger.info(f"SECURITY: {json.dumps(event)}")
    else:
        logger.warning(f"SECURITY: {json.dumps(event)}")


@dataclass
class User:
    id: int
    username: str
    role: str
    unit: str
    badge_number: str
    totp_enabled: bool
    active: bool

def create_user(username: str, password: str, role: str = 'operator',
                unit: str = None, badge_number: str = None) -> Optional[int]:
    """Create new user with hashed password"""

    # Validate password strength
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError("Password must contain lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain digit")
    if not any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password):
        raise ValueError("Password must contain special character")

    password_hash = ph.hash(password)

    conn = get_auth_db()
    try:
        cursor = conn.execute('''
            INSERT INTO users (username, password_hash, role, unit, badge_number)
            VALUES (?, ?, ?, ?, ?)
        ''', (username, password_hash, role, unit, badge_number))
        conn.commit()
        user_id = cursor.lastrowid

        audit_log(None, username, 'USER_CREATED', f'user:{username}',
                  f'role={role}, unit={unit}')

        return user_id
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()

def verify_password(username: str, password: str) -> Tuple[bool, Optional[User]]:
    """Verify username/password, handle lockout"""
    conn = get_auth_db()

    cursor = conn.execute(
        'SELECT * FROM users WHERE username = ? AND active = 1',
        (username,)
    )
    row = cursor.fetchone()

    if not row:
        conn.close()
        return False, None

    # Check lockout
    if row['locked_until']:
        locked = datetime.fromisoformat(row['locked_until'])
        if datetime.utcnow() < locked:
            conn.close()
            audit_log(row['id'], username, 'LOGIN_BLOCKED', None,
                      'Account locked', request.remote_addr if request else None, False)
            return False, None
        else:
            # Clear lockout
            conn.execute('UPDATE users SET locked_until = NULL, failed_attempts = 0 WHERE id = ?',
                        (row['id'],))
            conn.commit()

    # Verify password
    try:
        ph.verify(row['password_hash'], password)

        # Rehash if Argon2 params changed
        if ph.check_needs_rehash(row['password_hash']):
            new_hash = ph.hash(password)
            conn.execute('UPDATE users SET password_hash = ? WHERE id = ?',
                        (new_hash, row['id']))

        # Reset failed attempts
        conn.execute('''
            UPDATE users SET failed_attempts = 0, last_login = datetime('now')
            WHERE id = ?
        ''', (row['id'],))
        conn.commit()

        user = User(
            id=row['id'],
            username=row['username'],
            role=row['role'],
            unit=row['unit'],
            badge_number=row['badge_number'],
            totp_enabled=bool(row['totp_enabled']),
            active=bool(row['active'])
        )

        conn.close()
        return True, user

    except argon2_exceptions.VerifyMismatchError:
        # Increment failed attempts
        failed = row['failed_attempts'] + 1

        if failed >= MAX_LOGIN_ATTEMPTS:
            locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            conn.execute('''
                UPDATE users SET failed_attempts = ?, locked_until = ?
                WHERE id = ?
            ''', (failed, locked_until.isoformat(), row['id']))
            audit_log(row['id'], username, 'ACCOUNT_LOCKED', None,
                      f'Too many failed attempts ({failed})')
        else:
            conn.execute('UPDATE users SET failed_attempts = ? WHERE id = ?',
                        (failed, row['id']))

        conn.commit()
        conn.close()

        audit_log(row['id'], username, 'LOGIN_FAILED', None,
                  f'Attempt {failed}/{MAX_LOGIN_ATTEMPTS}',
                  request.remote_addr if request else None, False)

        return False, None

def change_password(user_id: int, old_password: str, new_password: str) -> bool:
    """Change user password"""
    conn = get_auth_db()

    cursor = conn.execute('SELECT password_hash, username FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        return False

    try:
        ph.verify(row['password_hash'], old_password)
    except argon2_exceptions.VerifyMismatchError:
        conn.close()
        return False

    new_hash = ph.hash(new_password)
    conn.execute('UPDATE users SET password_hash = ?, updated_at = datetime("now") WHERE id = ?',
                (new_hash, user_id))
    conn.commit()

    # Revoke all sessions
    conn.execute('UPDATE sessions SET revoked = 1 WHERE user_id = ?', (user_id,))
    conn.commit()

    audit_log(user_id, row['username'], 'PASSWORD_CHANGED', f'user:{user_id}')

    conn.close()
    return True


def generate_tokens(user: User, ip_address: str = None, user_agent: str = None) -> Dict:
    """Generate JWT access and refresh tokens"""
    now = datetime.utcnow()

    # Access token
    access_payload = {
        'sub': str(user.id),
        'username': user.username,
        'role': user.role,
        'type': 'access',
        'iat': now,
        'exp': now + timedelta(hours=JWT_EXPIRY_HOURS),
        'jti': secrets.token_hex(16)
    }
    access_token = jwt.encode(access_payload, SECRET_KEY, algorithm=JWT_ALGORITHM)

    # Refresh token
    refresh_payload = {
        'sub': str(user.id),
        'type': 'refresh',
        'iat': now,
        'exp': now + timedelta(days=REFRESH_TOKEN_DAYS),
        'jti': secrets.token_hex(16)
    }
    refresh_token = jwt.encode(refresh_payload, SECRET_KEY, algorithm=JWT_ALGORITHM)

    # Store hashed tokens in DB
    conn = get_auth_db()
    conn.execute('''
        INSERT INTO sessions (user_id, token_hash, refresh_token_hash, ip_address,
                             user_agent, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (
        user.id,
        hashlib.sha256(access_token.encode()).hexdigest(),
        hashlib.sha256(refresh_token.encode()).hexdigest(),
        ip_address,
        user_agent,
        (now + timedelta(days=REFRESH_TOKEN_DAYS)).isoformat()
    ))
    conn.commit()
    conn.close()

    return {
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'expires_in': JWT_EXPIRY_HOURS * 3600
    }

def verify_token(token: str) -> Optional[Dict]:
    """Verify JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])

        # Check if session revoked (only for access tokens stored in sessions)
        if payload.get('type') == 'access':
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            conn = get_auth_db()
            cursor = conn.execute(
                'SELECT revoked FROM sessions WHERE token_hash = ?',
                (token_hash,)
            )
            row = cursor.fetchone()
            conn.close()

            if row and row['revoked']:
                return None

        return payload

    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def refresh_access_token(refresh_token: str) -> Optional[Dict]:
    """Get new access token using refresh token"""
    payload = verify_token(refresh_token)

    if not payload or payload.get('type') != 'refresh':
        return None

    conn = get_auth_db()
    cursor = conn.execute(
        'SELECT * FROM users WHERE id = ? AND active = 1',
        (payload['sub'],)
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        return None

    user = User(
        id=row['id'],
        username=row['username'],
        role=row['role'],
        unit=row['unit'],
        badge_number=row['badge_number'],
        totp_enabled=bool(row['totp_enabled']),
        active=True
    )

    return generate_tokens(user)

def revoke_token(token: str):
    """Revoke a token"""
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = get_auth_db()
    conn.execute('UPDATE sessions SET revoked = 1 WHERE token_hash = ?', (token_hash,))
    conn.commit()
    conn.close()

def revoke_all_user_sessions(user_id: int):
    """Revoke all sessions for a user"""
    conn = get_auth_db()
    conn.execute('UPDATE sessions SET revoked = 1 WHERE user_id = ?', (user_id,))
    conn.commit()
    conn.close()

def generate_totp_secret() -> str:
    """Generate TOTP secret"""
    return secrets.token_hex(20)

def get_totp_code(secret: str, timestamp: int = None) -> str:
    """Generate TOTP code (RFC 6238)"""
    if timestamp is None:
        timestamp = int(time.time())

    # 30-sec window per RFC 6238
    counter = timestamp // 30
    counter_bytes = counter.to_bytes(8, 'big')

    key = bytes.fromhex(secret)
    h = hmac.new(key, counter_bytes, hashlib.sha1).digest()

    offset = h[-1] & 0x0F
    code = ((h[offset] & 0x7F) << 24 |
            (h[offset + 1] & 0xFF) << 16 |
            (h[offset + 2] & 0xFF) << 8 |
            (h[offset + 3] & 0xFF))

    return str(code % 1000000).zfill(6)

def verify_totp(user_id: int, code: str) -> bool:
    """Verify TOTP code"""
    conn = get_auth_db()
    cursor = conn.execute('SELECT totp_secret FROM users WHERE id = ?', (user_id,))
    row = cursor.fetchone()
    conn.close()

    if not row or not row['totp_secret']:
        return False

    secret = row['totp_secret']
    now = int(time.time())

    # Accept ±1 window for clock drift tolerance
    for offset in [-30, 0, 30]:
        if get_totp_code(secret, now + offset) == code:
            return True

    return False

def enable_totp(user_id: int) -> str:
    """Enable 2FA for user, returns secret"""
    secret = generate_totp_secret()

    conn = get_auth_db()
    conn.execute('UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?',
                (secret, user_id))
    conn.commit()
    conn.close()

    return secret

def disable_totp(user_id: int):
    """Disable 2FA for user"""
    conn = get_auth_db()
    conn.execute('UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?',
                (user_id,))
    conn.commit()
    conn.close()

def check_rate_limit(ip_address: str) -> bool:
    """Check if IP is rate limited"""
    conn = get_auth_db()
    now = datetime.utcnow()

    cursor = conn.execute(
        'SELECT request_count, window_start FROM rate_limits WHERE ip_address = ?',
        (ip_address,)
    )
    row = cursor.fetchone()

    if row:
        window_start = datetime.fromisoformat(row['window_start'])

        if (now - window_start).total_seconds() > RATE_LIMIT_WINDOW:
            # Reset window
            conn.execute('''
                UPDATE rate_limits SET request_count = 1, window_start = ?
                WHERE ip_address = ?
            ''', (now.isoformat(), ip_address))
            conn.commit()
            conn.close()
            return True

        if row['request_count'] >= RATE_LIMIT_REQUESTS:
            conn.close()
            return False

        conn.execute(
            'UPDATE rate_limits SET request_count = request_count + 1 WHERE ip_address = ?',
            (ip_address,)
        )
    else:
        conn.execute(
            'INSERT OR IGNORE INTO rate_limits (ip_address, request_count) VALUES (?, 1)',
            (ip_address,)
        )

    conn.commit()
    conn.close()
    return True


def audit_log(user_id: int, username: str, action: str, resource: str = None,
              details: str = None, ip_address: str = None, success: bool = True):
    """Log security event"""
    conn = get_auth_db()
    conn.execute('''
        INSERT INTO audit_log (user_id, username, action, resource, details,
                              ip_address, user_agent, success)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        user_id,
        username,
        action,
        resource,
        details,
        ip_address or (request.remote_addr if request else None),
        request.headers.get('User-Agent') if request else None,
        1 if success else 0
    ))
    conn.commit()
    conn.close()

    logger.info(f"AUDIT: {action} by {username} on {resource} - {'OK' if success else 'FAIL'}")


def require_auth(f):
    """Require valid JWT token"""
    @wraps(f)
    def decorated(*args, **kwargs):
        # Check rate limit
        if not check_rate_limit(request.remote_addr):
            audit_log(None, 'anonymous', 'RATE_LIMITED', request.path,
                      success=False)
            return jsonify({'error': 'Rate limit exceeded'}), 429

        # Get token
        auth_header = request.headers.get('Authorization')

        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing authorization'}), 401

        token = auth_header.split(' ')[1]
        payload = verify_token(token)

        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401

        # Store user in request context
        g.user_id = int(payload['sub'])
        g.username = payload['username']
        g.role = payload['role']

        return f(*args, **kwargs)
    return decorated

def require_role(*roles):
    """Require specific role"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if g.role not in roles:
                audit_log(g.user_id, g.username, 'ACCESS_DENIED', request.path,
                          f'Required role: {roles}', success=False)
                return jsonify({'error': 'Insufficient permissions'}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

def audit_action(action: str):
    """Log action to audit trail"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            result = f(*args, **kwargs)
            audit_log(
                getattr(g, 'user_id', None),
                getattr(g, 'username', 'anonymous'),
                action,
                request.path,
                json.dumps(request.json) if request.is_json else None
            )
            return result
        return decorated
    return decorator


def create_admin_if_not_exists():
    """Create default admin user if no users exist"""
    conn = get_auth_db()
    cursor = conn.execute('SELECT COUNT(*) FROM users')
    count = cursor.fetchone()[0]
    conn.close()

    if count == 0:
        # Generate random admin password
        admin_password = secrets.token_urlsafe(16)

        try:
            create_user(
                username='admin',
                password=admin_password + 'Aa1!',  # Ensure meets requirements
                role='admin',
                unit='Administration'
            )

            print("=" * 60)
            print("ADMIN USER CREATED")
            print(f"Username: admin")
            print(f"Password: {admin_password}Aa1!")
            print("CHANGE THIS PASSWORD IMMEDIATELY")
            print("=" * 60)

        except Exception as e:
            logger.error(f"Failed to create admin: {e}")

# Create admin on first run
create_admin_if_not_exists()
