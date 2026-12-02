#!/bin/bash
# Run before first deploy to verify install
# No root required

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo ""

check_cmd() {
    if command -v "$1" &> /dev/null; then
        echo -e "${GREEN}✓${NC} $1"
        return 0
    else
        echo -e "${RED}✗${NC} $1 - non installé"
        return 1
    fi
}

check_python_module() {
    if python3 -c "import $1" 2>/dev/null; then
        echo -e "${GREEN}✓${NC} Python: $1"
        return 0
    else
        echo -e "${RED}✗${NC} Python: $1 - non installé"
        return 1
    fi
}

echo "[Osmocom Stack]"
check_cmd osmo-hlr
check_cmd osmo-msc
check_cmd osmo-bsc
check_cmd osmo-mgw
check_cmd osmo-trx-lms
check_cmd osmo-bts-trx

echo ""
echo "[SDR Tools]"
check_cmd LimeUtil
check_cmd SoapySDRUtil
check_cmd rtl_test
check_cmd grgsm_scanner
check_cmd grgsm_livemon

echo ""
echo "[Python]"
check_cmd python3
check_cmd pip3

echo ""
echo "[Python Modules]"
check_python_module flask
check_python_module flask_cors
check_python_module argon2
check_python_module jwt
check_python_module pyotp
check_python_module scapy

echo ""
echo "[Autres]"
check_cmd adb
check_cmd telnet
check_cmd sqlite3

echo ""
echo "[LimeSDR]"
if LimeUtil --find 2>/dev/null | grep -q "LimeSDR"; then
    echo -e "${GREEN}✓${NC} LimeSDR détecté"
    LimeUtil --find
else
    echo -e "${YELLOW}!${NC} LimeSDR non connecté"
fi

echo ""
echo "[RTL-SDR]"
if rtl_test -t 2>/dev/null | grep -q "Found"; then
    echo -e "${GREEN}✓${NC} RTL-SDR détecté"
else
    echo -e "${YELLOW}!${NC} RTL-SDR non connecté"
fi

echo ""
echo ""
echo "Osmocom: sudo apt install osmocom-nightly"
echo "gr-gsm:  sudo apt install gr-gsm"
echo "LimeSuite: sudo apt install limesuite"
echo "Python:  pip install -r requirements.txt"
