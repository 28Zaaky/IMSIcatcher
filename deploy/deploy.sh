#!/bin/bash
# IMSI Catcher - Script de deploiement production
# Usage: sudo ./deploy.sh

set -e

INSTALL_DIR="/opt/imsi-catcher"
DATA_DIR="/var/lib/imsi-catcher"
LOG_DIR="/var/log/imsi-catcher"
SERVICE_USER="imsi-catcher"


# Verifier root
if [ "$EUID" -ne 0 ]; then
    echo "Erreur: Executer en root (sudo)"
    exit 1
fi

# Creer utilisateur systeme
echo "[1/8] Creation utilisateur systeme..."
if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /bin/false $SERVICE_USER
fi

# Creer repertoires
echo "[2/8] Creation repertoires..."
mkdir -p $INSTALL_DIR $DATA_DIR $LOG_DIR
chown -R $SERVICE_USER:$SERVICE_USER $DATA_DIR $LOG_DIR

# Copier fichiers
echo "[3/8] Copie des fichiers..."
cp -r src $INSTALL_DIR/
cp requirements.txt $INSTALL_DIR/
cp .env.example $INSTALL_DIR/.env

# Environnement virtuel Python
echo "[4/8] Creation environnement Python..."
python3 -m venv $INSTALL_DIR/venv
$INSTALL_DIR/venv/bin/pip install --upgrade pip
$INSTALL_DIR/venv/bin/pip install -r $INSTALL_DIR/requirements.txt

# Generer secrets
echo "[5/8] Generation des secrets..."
JWT_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
FLASK_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
sed -i "s/CHANGE_ME_IN_PRODUCTION_64_CHARS_MINIMUM/$JWT_SECRET/" $INSTALL_DIR/.env
sed -i "s/CHANGE_ME_ANOTHER_SECRET_KEY/$FLASK_SECRET/" $INSTALL_DIR/.env

# Initialiser bases de donnees
echo "[6/8] Initialisation bases de donnees..."
$INSTALL_DIR/venv/bin/python -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
from src.api.auth import init_auth_db
init_auth_db()
print('Auth DB initialized')
"

# Installer service systemd
echo "[7/8] Installation service systemd..."
cp deploy/imsi-catcher.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable imsi-catcher

# Permissions finales
echo "[8/8] Configuration permissions..."
chown -R $SERVICE_USER:$SERVICE_USER $INSTALL_DIR
chmod 600 $INSTALL_DIR/.env
chmod -R 750 $DATA_DIR

echo ""
echo ""
echo "Actions manuelles requises:"
echo "  1. Configurer Osmocom (osmo-hlr, osmo-msc, osmo-bts-trx)"
echo "  2. Editer /opt/imsi-catcher/.env avec les bons parametres"
echo "  3. Configurer SSL: certbot ou certificat manuel"
echo "  4. Copier nginx config: cp deploy/nginx-imsi-catcher.conf /etc/nginx/sites-available/"
echo "  5. Creer admin: cd $INSTALL_DIR && ./venv/bin/python -c \"from src.api.auth import create_user; create_user('admin', 'VotreMotDePasse!', 'admin')\""
echo "  6. Demarrer: systemctl start imsi-catcher"
echo ""
echo "Verifier status: systemctl status imsi-catcher"
echo "Logs: journalctl -u imsi-catcher -f"
