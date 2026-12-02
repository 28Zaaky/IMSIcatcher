#!/bin/bash
# Requires: osmo-hlr running on localhost:4258
# KI/OPC: 32 hex chars each, printed on sysmoISIM-SJA5 cards

set -e

IMSI=$1
MSISDN=$2
KI=$3
OPC=${4:-"00000000000000000000000000000000"}

if [[ -z "$IMSI" || -z "$MSISDN" || -z "$KI" ]]; then
    echo "Usage: $0 <IMSI> <MSISDN> <KI> [OPC]"
    echo ""
    echo "Exemple:"
    echo "  $0 001010000000001 1001 00112233445566778899AABBCCDDEEFF"
    echo ""
    echo "Pour SIM sysmocom, KI et OPC sont sur la carte."
    exit 1
fi

echo "Ajout subscriber:"
echo "  IMSI: $IMSI"
echo "  MSISDN: $MSISDN"
echo "  KI: $KI"
echo "  OPC: $OPC"
echo ""

# Connexion VTY OsmoHLR
(
    echo "enable"
    sleep 0.2
    echo "subscriber imsi $IMSI create"
    sleep 0.2
    echo "subscriber imsi $IMSI update msisdn $MSISDN"
    sleep 0.2
    echo "subscriber imsi $IMSI update aud3g milenage k $KI opc $OPC"
    sleep 0.2
    echo "subscriber imsi $IMSI update aud2g comp128v1 ki $KI"
    sleep 0.2
    echo "subscriber imsi $IMSI show"
    sleep 0.2
    echo "exit"
) | telnet localhost 4258

echo ""
echo "Subscriber ajouté!"
echo ""
echo "Test: Insérer SIM programmée avec IMSI $IMSI dans téléphone."
echo "Le téléphone devrait se connecter au réseau GEND-TEST."
