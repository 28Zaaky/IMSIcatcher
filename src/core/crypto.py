"""Crypto utilities for sensitive data protection"""

import os
import base64
import hashlib
import secrets
from typing import Optional
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Master key from environment or generate
_MASTER_KEY = os.environ.get('CRYPTO_MASTER_KEY')
_fernet: Optional[Fernet] = None


def _get_fernet() -> Fernet:
    """Get or create Fernet instance"""
    global _fernet, _MASTER_KEY

    if _fernet is None:
        if not _MASTER_KEY:
            # Generate and warn - should be set in production
            _MASTER_KEY = Fernet.generate_key().decode()
            import logging
            logging.warning("CRYPTO_MASTER_KEY not set - using generated key (will change on restart)")

        # If key is a passphrase, derive proper key
        if len(_MASTER_KEY) != 44:  # Fernet key is 44 chars base64
            key = derive_key(_MASTER_KEY.encode(), b'imsi_catcher_salt')
        else:
            key = _MASTER_KEY.encode()

        _fernet = Fernet(key)

    return _fernet


def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derive Fernet key from password"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,  # OWASP 2024 minimum
    )
    return base64.urlsafe_b64encode(kdf.derive(password))


def encrypt_sensitive(data: str) -> str:
    """Encrypt sensitive data (IMSI, MSISDN, etc)"""
    if not data:
        return data
    f = _get_fernet()
    return f.encrypt(data.encode()).decode()


def decrypt_sensitive(encrypted: str) -> str:
    """Decrypt sensitive data"""
    if not encrypted:
        return encrypted
    try:
        f = _get_fernet()
        return f.decrypt(encrypted.encode()).decode()
    except Exception:
        # If decryption fails, data might be unencrypted (legacy)
        return encrypted


def hash_for_lookup(data: str) -> str:
    """Create searchable hash of data (for lookups without exposing value)"""
    salt = os.environ.get('HASH_SALT', 'imsi_catcher_salt')
    return hashlib.sha256(f"{salt}{data}".encode()).hexdigest()[:32]


def mask_imsi(imsi: str) -> str:
    """Mask IMSI for display: 208010****5678"""
    if not imsi or len(imsi) < 10:
        return imsi
    return f"{imsi[:5]}****{imsi[-4:]}"


def mask_msisdn(msisdn: str) -> str:
    """Mask phone number: +336****5678"""
    if not msisdn or len(msisdn) < 8:
        return msisdn
    return f"{msisdn[:4]}****{msisdn[-4:]}"


def generate_secure_token(length: int = 32) -> str:
    """Generate cryptographically secure token"""
    return secrets.token_urlsafe(length)


def constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison (prevents timing attacks)"""
    return secrets.compare_digest(a.encode(), b.encode())
