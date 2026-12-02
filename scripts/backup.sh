#!/bin/bash
# Keeps last 30 backups, auto-cleanup older
# Run via cron: 0 2 * * * /opt/imsi-catcher/scripts/backup.sh

set -e

BACKUP_DIR="${BACKUP_DIR:-/var/backups/imsi-catcher}"
DB_DIR="${DB_DIR:-/var/lib/osmocom}"
CONFIG_DIR="${CONFIG_DIR:-/etc/osmocom}"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_NAME="imsi_backup_${DATE}"

mkdir -p "${BACKUP_DIR}/${BACKUP_NAME}"

echo "[*] Starting backup: ${BACKUP_NAME}"

echo "[*] Backing up databases..."
for db in "${DB_DIR}"/*.db; do
    if [ -f "$db" ]; then
        cp "$db" "${BACKUP_DIR}/${BACKUP_NAME}/"
        echo "    - $(basename $db)"
    fi
done

echo "[*] Backing up config..."
if [ -d "$CONFIG_DIR" ]; then
    cp -r "$CONFIG_DIR" "${BACKUP_DIR}/${BACKUP_NAME}/config"
fi

echo "[*] Creating archive..."
cd "$BACKUP_DIR"
tar -czf "${BACKUP_NAME}.tar.gz" "${BACKUP_NAME}"
rm -rf "${BACKUP_NAME}"

echo "[*] Cleaning old backups..."
ls -t "${BACKUP_DIR}"/imsi_backup_*.tar.gz 2>/dev/null | tail -n +31 | xargs -r rm -f

echo "[+] Backup complete: ${BACKUP_DIR}/${BACKUP_NAME}.tar.gz"

ls -lh "${BACKUP_DIR}/${BACKUP_NAME}.tar.gz"
