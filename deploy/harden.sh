#!/bin/bash
# IMSI Catcher - Server Hardening Script

# Usage: sudo ./harden.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

if [ "$EUID" -ne 0 ]; then
    log_error "Run as root (sudo)"
    exit 1
fi

echo "  IMSI CATCHER - SERVER HARDENING"
echo "  "
echo

log_info "1/12 Updating system packages..."
apt update && apt upgrade -y
apt install -y ufw fail2ban unattended-upgrades auditd apparmor-utils

log_info "2/12 Configuring firewall..."
ufw default deny incoming
ufw default allow outgoing
ufw allow ssh
ufw allow 443/tcp comment 'HTTPS'
# Block all other ports
ufw --force enable
log_info "Firewall enabled - only SSH and HTTPS allowed"

log_info "3/12 Configuring fail2ban..."
cp deploy/fail2ban/imsi-catcher.conf /etc/fail2ban/filter.d/
cat deploy/fail2ban/jail.local >> /etc/fail2ban/jail.local
systemctl restart fail2ban
log_info "Fail2ban configured with aggressive auth protection"

log_info "4/12 Hardening SSH..."
SSHD_CONFIG="/etc/ssh/sshd_config"

# Backup original
cp $SSHD_CONFIG ${SSHD_CONFIG}.bak

# Apply hardening
cat >> $SSHD_CONFIG << 'EOF'


PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowTcpForwarding no
X11Forwarding no
PermitEmptyPasswords no
Protocol 2
EOF

systemctl restart sshd
log_info "SSH hardened - root login disabled, key-only auth"

log_info "5/12 Applying kernel hardening..."
cat > /etc/sysctl.d/99-imsi-catcher-hardening.conf << 'EOF'
# Network hardening
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5

# IPv6 - disable if not needed
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1

# Memory protection
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 3

# File system hardening
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF

sysctl -p /etc/sysctl.d/99-imsi-catcher-hardening.conf
log_info "Kernel hardening applied"

log_info "6/12 Configuring audit logging..."
cat > /etc/audit/rules.d/imsi-catcher.rules << 'EOF'
# IMSI Catcher audit rules
-w /opt/imsi-catcher/ -p wa -k imsi_catcher
-w /var/lib/imsi-catcher/ -p wa -k imsi_data
-w /etc/imsi-catcher/ -p wa -k imsi_config

# Monitor authentication
-w /var/log/imsi-catcher/api.log -p wa -k imsi_auth

# Monitor privilege escalation
-w /etc/sudoers -p wa -k sudo_changes
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes

# Monitor network config
-w /etc/hosts -p wa -k hosts_changes
-w /etc/network/ -p wa -k network_changes
EOF

service auditd restart
log_info "Audit logging configured"

log_info "7/12 Enabling automatic security updates..."
cat > /etc/apt/apt.conf.d/50unattended-upgrades << 'EOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
EOF

systemctl enable unattended-upgrades
log_info "Automatic security updates enabled"

log_info "8/12 Disabling unnecessary services..."
SERVICES_TO_DISABLE="cups avahi-daemon bluetooth"
for svc in $SERVICES_TO_DISABLE; do
    if systemctl is-enabled $svc 2>/dev/null; then
        systemctl disable $svc --now 2>/dev/null || true
    fi
done
log_info "Unnecessary services disabled"

log_info "9/12 Securing file permissions..."
chmod 700 /root
chmod 600 /etc/shadow
chmod 600 /etc/gshadow
chmod 644 /etc/passwd
chmod 644 /etc/group

# IMSI Catcher specific
if [ -d /opt/imsi-catcher ]; then
    chmod 750 /opt/imsi-catcher
    chmod 600 /opt/imsi-catcher/.env
    chown -R imsi-catcher:imsi-catcher /opt/imsi-catcher
fi
log_info "File permissions secured"

log_info "10/12 Configuring log rotation..."
cat > /etc/logrotate.d/imsi-catcher << 'EOF'
/var/log/imsi-catcher/*.log {
    daily
    missingok
    rotate 90
    compress
    delaycompress
    notifempty
    create 640 imsi-catcher imsi-catcher
    sharedscripts
    postrotate
        systemctl reload imsi-catcher > /dev/null 2>&1 || true
    endscript
}
EOF
log_info "Log rotation configured (90 days retention)"

log_info "11/12 Setting login banner..."
cat > /etc/issue.net << 'EOF'
*******************************************************************
*                   RESTRICTED ACCESS                              *
*       AUTHORIZED ACCESS - AUTHORIZED PERSONNEL ONLY          *
*                                                                   *
*  This system is for official use only. All activities are        *
*  monitored and logged. Unauthorized access is prohibited and     *
*  will be prosecuted to the fullest extent of the law.            *
*                                                                   *
*  Art. 323-1 et seq. Code Penal - Acces frauduleux a un STAD     *
*******************************************************************
EOF
log_info "Login banner configured"

log_info "12/12 Generating cryptographic secrets..."
SECRETS_FILE="/opt/imsi-catcher/secrets.env"
if [ ! -f $SECRETS_FILE ]; then
    cat > $SECRETS_FILE << EOF
# Generated $(date)
# DO NOT SHARE - KEEP SECURE
CRYPTO_MASTER_KEY=$(openssl rand -base64 32)
JWT_SECRET_KEY=$(openssl rand -hex 32)
FLASK_SECRET_KEY=$(openssl rand -hex 32)
HASH_SALT=$(openssl rand -hex 16)
EOF
    chmod 600 $SECRETS_FILE
    chown imsi-catcher:imsi-catcher $SECRETS_FILE
    log_info "Secrets generated in $SECRETS_FILE"
else
    log_warn "Secrets file already exists - not overwriting"
fi

echo
echo "  HARDENING COMPLETE"
echo
echo "Actions completed:"
echo "  - Firewall: SSH + HTTPS only"
echo "  - Fail2ban: Auth brute force protection"
echo "  - SSH: Key-only, no root login"
echo "  - Kernel: Network + memory hardening"
echo "  - Audit: Full activity logging"
echo "  - Updates: Automatic security patches"
echo
echo "Manual steps required:"
echo "  1. Review /opt/imsi-catcher/secrets.env"
echo "  2. Add SSH public keys for operators"
echo "  3. Test all services: systemctl status imsi-catcher"
echo "  4. Review firewall: ufw status verbose"
echo "  5. Check fail2ban: fail2ban-client status"
echo
log_warn "REBOOT RECOMMENDED to apply all changes"
