#!/bin/bash
# Requires: osmo-hlr osmo-msc osmo-bsc osmo-trx-lms osmo-bts-trx osmo-mgw installed
# Requires: LimeSDR Mini connected (USB3 recommended)
# Run as root

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
CONFIG_DIR="$PROJECT_DIR/config/osmocom"
LOG_DIR="/var/log/osmocom"
DATA_DIR="/var/lib/osmocom"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[+]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[!]${NC} $1"
}

error() {
    echo -e "${RED}[ERROR]${NC} $1"
    exit 1
}

if [[ $EUID -ne 0 ]]; then
   error "Ce script doit être exécuté en root"
fi

mkdir -p "$LOG_DIR" "$DATA_DIR"
chmod 755 "$LOG_DIR" "$DATA_DIR"

log "Arrêt des processus existants..."
# Kill order matters: BTS before TRX, TRX before BSC
pkill -9 osmo-trx-lms || true
pkill -9 osmo-bts-trx || true
pkill -9 osmo-bsc || true
pkill -9 osmo-msc || true
pkill -9 osmo-hlr || true
pkill -9 osmo-mgw || true
sleep 2

log "Vérification LimeSDR..."
if ! LimeUtil --find 2>/dev/null | grep -q "LimeSDR"; then
    warn "LimeSDR non détecté! Continuer sans SDR? (y/N)"
    read -r response
    if [[ ! "$response" =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

log "Démarrage OsmoHLR..."
# HLR first: MSC depends on it for subscriber auth
osmo-hlr -c "$CONFIG_DIR/osmo-hlr.cfg" -l "$LOG_DIR/osmo-hlr.log" &
sleep 2

log "Démarrage OsmoMGW..."
osmo-mgw -c "$CONFIG_DIR/osmo-mgw.cfg" -l "$LOG_DIR/osmo-mgw.log" &
sleep 1

log "Démarrage OsmoMSC..."
osmo-msc -c "$CONFIG_DIR/osmo-msc.cfg" -l "$LOG_DIR/osmo-msc.log" &
sleep 2

log "Démarrage OsmoBSC..."
osmo-bsc -c "$CONFIG_DIR/osmo-bsc.cfg" -l "$LOG_DIR/osmo-bsc.log" &
sleep 2

log "Démarrage OsmoTRX-LMS..."
# TRX needs 3s to init LimeSDR, fails silently if USB2
osmo-trx-lms -c "$CONFIG_DIR/osmo-trx-lms.cfg" -l "$LOG_DIR/osmo-trx.log" &
sleep 3

log "Démarrage OsmoBTS-TRX..."
osmo-bts-trx -c "$CONFIG_DIR/osmo-bts-trx.cfg" -l "$LOG_DIR/osmo-bts.log" &
sleep 2

log "Vérification des services..."
for proc in osmo-hlr osmo-msc osmo-bsc osmo-trx-lms osmo-bts-trx; do
    if pgrep -x "$proc" > /dev/null; then
        echo -e "  ${GREEN}✓${NC} $proc"
    else
        echo -e "  ${RED}✗${NC} $proc"
    fi
done

log "Démarrage API REST..."
cd "$PROJECT_DIR/src"
source "$PROJECT_DIR/venv/bin/activate" 2>/dev/null || true
python3 -m api.rest_api &
API_PID=$!
sleep 2

if ps -p $API_PID > /dev/null; then
    echo -e "  ${GREEN}✓${NC} API REST (PID: $API_PID)"
else
    warn "API REST non démarrée"
fi

echo ""
log "Stack IMSI Catcher démarré!"
echo ""
echo "Interfaces VTY:"
echo "  OsmoHLR: telnet localhost 4258"
echo "  OsmoMSC: telnet localhost 4254"
echo "  OsmoBSC: telnet localhost 4249"
echo ""
echo "API REST: http://localhost:5000"
echo "Logs: $LOG_DIR/"
echo ""
echo "Commandes utiles:"
echo "  ./scripts/stop_stack.sh    - Arrêter tout"
echo "  ./scripts/add_subscriber.sh - Ajouter subscriber"
echo "  tail -f $LOG_DIR/osmo-msc.log"
