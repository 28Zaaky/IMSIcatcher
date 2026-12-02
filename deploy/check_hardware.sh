#!/bin/bash
# Hardware and software checks before deployment

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

OK="${GREEN}[OK]${NC}"
FAIL="${RED}[FAIL]${NC}"
WARN="${YELLOW}[WARN]${NC}"

echo "  IMSI CATCHER - HARDWARE & SOFTWARE CHECK"
echo ""

ERRORS=0

echo "[1] LimeSDR USB..."

if command -v LimeUtil &> /dev/null; then
    LIME=$(LimeUtil --find 2>/dev/null)
    if echo "$LIME" | grep -q "LimeSDR"; then
        echo -e "    $OK LimeSDR detected"
        echo "    $LIME" | head -3

        # Check firmware
        if LimeUtil --update 2>&1 | grep -q "Programming"; then
            echo -e "    $WARN Firmware update available"
        else
            echo -e "    $OK Firmware up to date"
        fi
    else
        echo -e "    $FAIL LimeSDR not found"
        echo "    → Connect LimeSDR USB"
        echo "    → Check: lsusb | grep -i lime"
        ((ERRORS++))
    fi
else
    echo -e "    $FAIL LimeSuite not installed"
    echo "    → Run install_debian.sh first"
    ((ERRORS++))
fi

echo ""
echo "[2] Osmocom components..."

OSMO_COMPONENTS=("osmo-hlr" "osmo-msc" "osmo-bsc" "osmo-bts-trx" "osmo-trx-lms" "osmo-mgw" "osmo-stp")

for comp in "${OSMO_COMPONENTS[@]}"; do
    if command -v $comp &> /dev/null; then
        VERSION=$($comp --version 2>&1 | head -1)
        echo -e "    $OK $comp: $VERSION"
    else
        echo -e "    $FAIL $comp not found"
        ((ERRORS++))
    fi
done

echo ""
echo "[3] Configuration files..."

CONFIGS=(
    "/etc/osmocom/osmo-hlr.cfg"
    "/etc/osmocom/osmo-msc.cfg"
    "/etc/osmocom/osmo-bsc.cfg"
    "/etc/osmocom/osmo-bts.cfg"
    "/etc/osmocom/osmo-trx-lms.cfg"
)

for cfg in "${CONFIGS[@]}"; do
    if [ -f "$cfg" ]; then
        echo -e "    $OK $cfg"
    else
        echo -e "    $FAIL $cfg missing"
        ((ERRORS++))
    fi
done

echo ""
echo "[4] A5/0 (no encryption) enforcement..."

if grep -q "encryption a5 0" /etc/osmocom/osmo-msc.cfg 2>/dev/null; then
    echo -e "    $OK MSC: encryption a5 0"
else
    echo -e "    $FAIL MSC: A5/0 not configured"
    ((ERRORS++))
fi

if grep -q "encryption a5 0" /etc/osmocom/osmo-bsc.cfg 2>/dev/null; then
    echo -e "    $OK BSC: encryption a5 0"
else
    echo -e "    $FAIL BSC: A5/0 not configured"
    ((ERRORS++))
fi

echo ""
echo "[5] Python environment..."

if [ -d "/opt/imsi-catcher/venv" ]; then
    echo -e "    $OK Virtual environment exists"

    source /opt/imsi-catcher/venv/bin/activate

    PACKAGES=("flask" "flask-jwt-extended" "pyotp" "cryptography")
    for pkg in "${PACKAGES[@]}"; do
        if pip show $pkg &> /dev/null; then
            echo -e "    $OK $pkg installed"
        else
            echo -e "    $FAIL $pkg missing"
            ((ERRORS++))
        fi
    done

    deactivate
else
    echo -e "    $FAIL Virtual environment not found"
    ((ERRORS++))
fi

echo ""
echo "[6] Application code..."

if [ -d "/opt/imsi-catcher/app/src" ]; then
    echo -e "    $OK /opt/imsi-catcher/app/src exists"

    FILES=("api/rest_api.py" "core/sms_injector.py" "core/osmo_hook.py")
    for f in "${FILES[@]}"; do
        if [ -f "/opt/imsi-catcher/app/src/$f" ]; then
            echo -e "    $OK src/$f"
        else
            echo -e "    $WARN src/$f missing"
        fi
    done
else
    echo -e "    $WARN Application code not deployed"
    echo "    → scp -r src/ root@<ip>:/opt/imsi-catcher/app/"
fi

echo ""
echo "[7] Network ports..."

check_port() {
    if ss -tuln | grep -q ":$1 "; then
        echo -e "    $OK Port $1 ($2)"
    else
        echo -e "    - Port $1 ($2) not listening (normal if stack stopped)"
    fi
}

check_port 4242 "HLR VTY"
check_port 4254 "MSC VTY"
check_port 4248 "BSC VTY"
check_port 5000 "REST API"

echo ""
echo "[8] USB permissions..."

if [ -f "/etc/udev/rules.d/64-limesdr.rules" ]; then
    echo -e "    $OK LimeSDR udev rules present"
else
    echo -e "    $FAIL LimeSDR udev rules missing"
    ((ERRORS++))
fi

echo ""
if [ $ERRORS -eq 0 ]; then
    echo -e "  ${GREEN}ALL CHECKS PASSED${NC} - Ready for deployment"
else
    echo -e "  ${RED}$ERRORS ERROR(S) FOUND${NC} - Fix before deployment"
fi
echo ""

exit $ERRORS
