"""Authentication API routes"""

from flask import Blueprint, request, jsonify, g
from .auth import (
    verify_password, generate_tokens, verify_token, refresh_access_token,
    revoke_token, revoke_all_user_sessions, verify_totp, enable_totp,
    change_password, create_user, audit_log, require_auth, require_role,
    get_auth_db, User
)

auth_bp = Blueprint('auth', __name__, url_prefix='/api/v1/auth')


@auth_bp.route('/login', methods=['POST'])
def login():
    """Login with username/password"""
    data = request.json or {}

    username = data.get('username', '').strip()
    password = data.get('password', '')
    totp_code = data.get('totp_code')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    success, user = verify_password(username, password)

    if not success or not user:
        return jsonify({'error': 'Invalid credentials'}), 401

    # Check 2FA if enabled
    if user.totp_enabled:
        if not totp_code:
            return jsonify({
                'error': '2FA code required',
                'requires_2fa': True
            }), 401

        if not verify_totp(user.id, totp_code):
            audit_log(user.id, username, 'LOGIN_2FA_FAILED', success=False)
            return jsonify({'error': 'Invalid 2FA code'}), 401

    # Generate tokens
    tokens = generate_tokens(
        user,
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent')
    )

    audit_log(user.id, username, 'LOGIN_SUCCESS',
              ip_address=request.remote_addr)

    return jsonify({
        **tokens,
        'user': {
            'id': user.id,
            'username': user.username,
            'role': user.role,
            'unit': user.unit
        }
    })


@auth_bp.route('/refresh', methods=['POST'])
def refresh():
    """Refresh access token"""
    data = request.json or {}
    refresh_token = data.get('refresh_token')

    if not refresh_token:
        return jsonify({'error': 'Refresh token required'}), 400

    tokens = refresh_access_token(refresh_token)

    if not tokens:
        return jsonify({'error': 'Invalid refresh token'}), 401

    return jsonify(tokens)


@auth_bp.route('/logout', methods=['POST'])
@require_auth
def logout():
    """Logout current session"""
    auth_header = request.headers.get('Authorization')
    token = auth_header.split(' ')[1]

    revoke_token(token)
    audit_log(g.user_id, g.username, 'LOGOUT')

    return jsonify({'status': 'logged out'})


@auth_bp.route('/logout/all', methods=['POST'])
@require_auth
def logout_all():
    """Logout all user sessions"""
    revoke_all_user_sessions(g.user_id)
    audit_log(g.user_id, g.username, 'LOGOUT_ALL_SESSIONS')

    return jsonify({'status': 'all sessions logged out'})


@auth_bp.route('/me', methods=['GET'])
@require_auth
def get_current_user():
    """Get current user info"""
    conn = get_auth_db()
    cursor = conn.execute(
        'SELECT id, username, role, unit, badge_number, totp_enabled, last_login FROM users WHERE id = ?',
        (g.user_id,)
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        return jsonify({'error': 'User not found'}), 404

    return jsonify({
        'id': row['id'],
        'username': row['username'],
        'role': row['role'],
        'unit': row['unit'],
        'badge_number': row['badge_number'],
        'totp_enabled': bool(row['totp_enabled']),
        'last_login': row['last_login']
    })


@auth_bp.route('/password', methods=['POST'])
@require_auth
def update_password():
    """Change user password"""
    data = request.json or {}

    old_password = data.get('old_password')
    new_password = data.get('new_password')

    if not old_password or not new_password:
        return jsonify({'error': 'Old and new password required'}), 400

    # Validate new password
    if len(new_password) < 12:
        return jsonify({'error': 'Password must be at least 12 characters'}), 400

    if not change_password(g.user_id, old_password, new_password):
        return jsonify({'error': 'Invalid current password'}), 400

    return jsonify({'status': 'password changed'})


@auth_bp.route('/2fa/enable', methods=['POST'])
@require_auth
def enable_2fa():
    """Enable 2FA for user"""
    secret = enable_totp(g.user_id)

    # Generate OTP URI for authenticator apps
    conn = get_auth_db()
    cursor = conn.execute('SELECT username FROM users WHERE id = ?', (g.user_id,))
    row = cursor.fetchone()
    conn.close()

    otp_uri = f"otpauth://totp/IMSI-Catcher:{row['username']}?secret={secret}&issuer=IMSI-Catcher"

    audit_log(g.user_id, g.username, '2FA_ENABLED')

    return jsonify({
        'secret': secret,
        'otp_uri': otp_uri,
        'message': 'Scan QR code in authenticator app'
    })


@auth_bp.route('/2fa/disable', methods=['POST'])
@require_auth
def disable_2fa():
    """Disable 2FA (requires password)"""
    data = request.json or {}
    password = data.get('password')

    if not password:
        return jsonify({'error': 'Password required'}), 400

    conn = get_auth_db()
    cursor = conn.execute('SELECT username FROM users WHERE id = ?', (g.user_id,))
    row = cursor.fetchone()
    conn.close()

    success, _ = verify_password(row['username'], password)
    if not success:
        return jsonify({'error': 'Invalid password'}), 401

    from .auth import disable_totp
    disable_totp(g.user_id)

    audit_log(g.user_id, g.username, '2FA_DISABLED')

    return jsonify({'status': '2FA disabled'})


@auth_bp.route('/users', methods=['GET'])
@require_auth
@require_role('admin', 'supervisor')
def list_users():
    """List all users (admin only)"""
    conn = get_auth_db()
    cursor = conn.execute('''
        SELECT id, username, role, unit, badge_number, active, last_login, created_at
        FROM users ORDER BY created_at DESC
    ''')
    users = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return jsonify({'users': users})


@auth_bp.route('/users', methods=['POST'])
@require_auth
@require_role('admin')
def create_new_user():
    """Create new user (admin only)"""
    data = request.json or {}

    try:
        user_id = create_user(
            username=data.get('username'),
            password=data.get('password'),
            role=data.get('role', 'operator'),
            unit=data.get('unit'),
            badge_number=data.get('badge_number')
        )

        if not user_id:
            return jsonify({'error': 'Username already exists'}), 400

        return jsonify({'id': user_id, 'status': 'created'}), 201

    except ValueError as e:
        return jsonify({'error': str(e)}), 400


@auth_bp.route('/users/<int:user_id>', methods=['DELETE'])
@require_auth
@require_role('admin')
def delete_user(user_id):
    """Deactivate user (admin only)"""
    conn = get_auth_db()
    conn.execute('UPDATE users SET active = 0 WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()

    # Revoke sessions
    revoke_all_user_sessions(user_id)

    audit_log(g.user_id, g.username, 'USER_DEACTIVATED', f'user:{user_id}')

    return jsonify({'status': 'user deactivated'})


@auth_bp.route('/audit', methods=['GET'])
@require_auth
@require_role('admin', 'supervisor')
def get_audit_log():
    """Get audit log (admin/supervisor only)"""
    limit = min(int(request.args.get('limit', 100)), 1000)
    action = request.args.get('action')
    username = request.args.get('username')

    query = 'SELECT * FROM audit_log WHERE 1=1'
    params = []

    if action:
        query += ' AND action = ?'
        params.append(action)

    if username:
        query += ' AND username = ?'
        params.append(username)

    query += ' ORDER BY timestamp DESC LIMIT ?'
    params.append(limit)

    conn = get_auth_db()
    cursor = conn.execute(query, params)
    logs = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return jsonify({'logs': logs})


@auth_bp.route('/sessions', methods=['GET'])
@require_auth
def get_sessions():
    """Get current user's active sessions"""
    conn = get_auth_db()
    cursor = conn.execute('''
        SELECT id, ip_address, user_agent, created_at, expires_at
        FROM sessions
        WHERE user_id = ? AND revoked = 0 AND datetime(expires_at) > datetime('now')
        ORDER BY created_at DESC
    ''', (g.user_id,))
    sessions = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return jsonify({'sessions': sessions})


@auth_bp.route('/sessions/<int:session_id>', methods=['DELETE'])
@require_auth
def revoke_session(session_id):
    """Revoke specific session"""
    conn = get_auth_db()
    conn.execute(
        'UPDATE sessions SET revoked = 1 WHERE id = ? AND user_id = ?',
        (session_id, g.user_id)
    )
    conn.commit()
    conn.close()

    return jsonify({'status': 'session revoked'})
