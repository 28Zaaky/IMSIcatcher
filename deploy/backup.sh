#!/bin/bash
# IMSI Catcher - Encrypted Backup Script

# Usage: ./backup.sh [restore backup_file.gpg]

set -e

BACKUP_DIR="/var/backups/imsi-catcher"
DATA_DIR="/var/lib/imsi-catcher"
CONFIG_DIR="/opt/imsi-catcher"
RETENTION_DAYS=30
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="imsi_backup_${DATE}.tar.gz"
ENCRYPTED_FILE="${BACKUP_FILE}.gpg"

# GPG key ID for encryption (set your key)
GPG_KEY_ID="${BACKUP_GPG_KEY:-}"

log_info() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] INFO: $1"; }
log_error() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] ERROR: $1" >&2; }

create_backup() {
    log_info "Starting encrypted backup..."

    mkdir -p $BACKUP_DIR
    chmod 700 $BACKUP_DIR

    # Create tarball
    log_info "Archiving data..."
    tar -czf /tmp/${BACKUP_FILE} \
        --exclude='*.log' \
        --exclude='__pycache__' \
        --exclude='.git' \
        -C / \
        var/lib/imsi-catcher \
        opt/imsi-catcher/.env \
        opt/imsi-catcher/secrets.env 2>/dev/null || true

    # Encrypt with GPG
    if [ -n "$GPG_KEY_ID" ]; then
        log_info "Encrypting with GPG key: $GPG_KEY_ID"
        gpg --encrypt --recipient "$GPG_KEY_ID" \
            --output ${BACKUP_DIR}/${ENCRYPTED_FILE} \
            /tmp/${BACKUP_FILE}
        rm /tmp/${BACKUP_FILE}
        log_info "Encrypted backup: ${BACKUP_DIR}/${ENCRYPTED_FILE}"
    else
        # Symmetric encryption with passphrase
        log_info "No GPG key set - using symmetric encryption"
        echo "Enter backup passphrase:"
        gpg --symmetric --cipher-algo AES256 \
            --output ${BACKUP_DIR}/${ENCRYPTED_FILE} \
            /tmp/${BACKUP_FILE}
        rm /tmp/${BACKUP_FILE}
        log_info "Encrypted backup: ${BACKUP_DIR}/${ENCRYPTED_FILE}"
    fi

    # Calculate checksum
    sha256sum ${BACKUP_DIR}/${ENCRYPTED_FILE} > ${BACKUP_DIR}/${ENCRYPTED_FILE}.sha256

    # Cleanup old backups
    log_info "Cleaning backups older than ${RETENTION_DAYS} days..."
    find $BACKUP_DIR -name "*.gpg" -mtime +$RETENTION_DAYS -delete
    find $BACKUP_DIR -name "*.sha256" -mtime +$RETENTION_DAYS -delete

    log_info "Backup complete"
    ls -lh ${BACKUP_DIR}/${ENCRYPTED_FILE}
}

restore_backup() {
    RESTORE_FILE="$1"

    if [ ! -f "$RESTORE_FILE" ]; then
        log_error "Backup file not found: $RESTORE_FILE"
        exit 1
    fi

    log_info "Restoring from: $RESTORE_FILE"

    # Verify checksum if available
    if [ -f "${RESTORE_FILE}.sha256" ]; then
        log_info "Verifying checksum..."
        sha256sum -c "${RESTORE_FILE}.sha256" || {
            log_error "Checksum verification failed!"
            exit 1
        }
    fi

    # Stop services
    log_info "Stopping services..."
    systemctl stop imsi-catcher 2>/dev/null || true

    # Decrypt
    log_info "Decrypting backup..."
    TEMP_TAR="/tmp/restore_${DATE}.tar.gz"
    gpg --decrypt --output $TEMP_TAR "$RESTORE_FILE"

    # Restore
    log_info "Restoring files..."
    tar -xzf $TEMP_TAR -C /
    rm $TEMP_TAR

    # Fix permissions
    chown -R imsi-catcher:imsi-catcher $DATA_DIR
    chmod 600 $CONFIG_DIR/.env $CONFIG_DIR/secrets.env 2>/dev/null || true

    # Restart services
    log_info "Restarting services..."
    systemctl start imsi-catcher

    log_info "Restore complete"
}

verify_backup() {
    VERIFY_FILE="$1"

    if [ ! -f "$VERIFY_FILE" ]; then
        log_error "File not found: $VERIFY_FILE"
        exit 1
    fi

    log_info "Verifying backup integrity..."

    # Check GPG encryption
    gpg --list-packets "$VERIFY_FILE" > /dev/null 2>&1 || {
        log_error "Invalid GPG file"
        exit 1
    }

    # Check checksum
    if [ -f "${VERIFY_FILE}.sha256" ]; then
        sha256sum -c "${VERIFY_FILE}.sha256" && \
            log_info "Checksum OK" || \
            log_error "Checksum FAILED"
    else
        log_info "No checksum file found"
    fi

    # Try to decrypt and list contents
    log_info "Listing backup contents..."
    gpg --decrypt "$VERIFY_FILE" 2>/dev/null | tar -tzf - | head -20

    log_info "Verification complete"
}

case "${1:-backup}" in
    backup)
        create_backup
        ;;
    restore)
        if [ -z "$2" ]; then
            log_error "Usage: $0 restore <backup_file.gpg>"
            exit 1
        fi
        restore_backup "$2"
        ;;
    verify)
        if [ -z "$2" ]; then
            log_error "Usage: $0 verify <backup_file.gpg>"
            exit 1
        fi
        verify_backup "$2"
        ;;
    list)
        ls -lht $BACKUP_DIR/*.gpg 2>/dev/null || echo "No backups found"
        ;;
    *)
        echo "Usage: $0 {backup|restore|verify|list} [file]"
        exit 1
        ;;
esac
