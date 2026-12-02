#!/bin/bash
# Safe to run multiple times
# Kill order: BTS -> TRX -> BSC -> MSC -> HLR (reverse of start)

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[+]${NC} $1"
}

log "Arrêt de la stack IMSI Catcher..."

pkill -f "rest_api" || true
pkill -9 osmo-bts-trx || true
pkill -9 osmo-trx-lms || true
pkill -9 osmo-bsc || true
pkill -9 osmo-msc || true
pkill -9 osmo-mgw || true
pkill -9 osmo-hlr || true

sleep 1

log "Vérification..."
for proc in osmo-hlr osmo-msc osmo-bsc osmo-trx-lms osmo-bts-trx; do
    if pgrep -x "$proc" > /dev/null; then
        echo -e "  ${RED}✗${NC} $proc encore actif"
    else
        echo -e "  ${GREEN}✓${NC} $proc arrêté"
    fi
done

log "Stack arrêtée."
