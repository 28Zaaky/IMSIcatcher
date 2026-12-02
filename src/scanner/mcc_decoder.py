"""MCC/MNC Decoder - IMSI to country/operator"""

import json
import os
from typing import Dict, Tuple, Optional
from dataclasses import dataclass


@dataclass
class OperatorInfo:
    """Operator info decoded from IMSI"""
    mcc: str
    mnc: str
    country: str
    country_code: str
    brand: str
    operator: str
    imsi_suffix: str  # Partie MSIN


class MCCDecoder:
    """Decode MCC/MNC from IMSI"""

    def __init__(self, mcc_file: str = None):
        if mcc_file is None:
            # Chemin par défaut
            base = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
            mcc_file = os.path.join(base, 'data', 'mcc_codes.json')

        self.mcc_codes: Dict = {}
        self._load_codes(mcc_file)

    def _load_codes(self, filepath: str):
        """Load MCC/MNC database"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                self.mcc_codes = json.load(f)
        except FileNotFoundError:
            print(f"[!] MCC codes file not found: {filepath}")
            self.mcc_codes = {}
        except json.JSONDecodeError as e:
            print(f"[!] Invalid MCC codes JSON: {e}")
            self.mcc_codes = {}

    def decode_imsi(self, imsi: str) -> Optional[OperatorInfo]:
        """Decode IMSI to OperatorInfo"""
        # Nettoyer IMSI
        imsi = ''.join(c for c in imsi if c.isdigit())

        if len(imsi) < 5:
            return None

        mcc = imsi[0:3]

        # MNC: 2 digits (Europe) or 3 digits (Americas, some Asia)
        for mnc_len in [2, 3]:
            mnc = imsi[3:3+mnc_len]

            if mcc in self.mcc_codes and mnc in self.mcc_codes[mcc]:
                info = self.mcc_codes[mcc][mnc]
                # Format: [brand, operator, country, country_code]
                return OperatorInfo(
                    mcc=mcc,
                    mnc=mnc,
                    brand=info[0] if len(info) > 0 else "",
                    operator=info[1] if len(info) > 1 else "",
                    country=info[2] if len(info) > 2 else "",
                    country_code=info[3] if len(info) > 3 else "",
                    imsi_suffix=imsi[3+mnc_len:]
                )

        # MCC inconnu
        return OperatorInfo(
            mcc=mcc,
            mnc=imsi[3:5],
            brand="Unknown",
            operator="Unknown",
            country=f"Unknown MCC {mcc}",
            country_code="??",
            imsi_suffix=imsi[5:]
        )

    def decode_imsi_bytes(self, imsi_bytes: bytes) -> Optional[OperatorInfo]:
        """Decode IMSI from BCD-swapped bytes (GSM format)"""
        # GSM 04.08: nibbles swapped per byte (low nibble first)
        imsi_str = ''
        for b in imsi_bytes:
            d1 = (b >> 4) & 0x0F
            d2 = b & 0x0F
            if d2 <= 9:
                imsi_str += str(d2)
            if d1 <= 9:
                imsi_str += str(d1)

        # Premier digit est type, skip
        if len(imsi_str) > 1:
            imsi_str = imsi_str[1:]

        return self.decode_imsi(imsi_str)

    def get_france_operators(self) -> Dict[str, str]:
        """Return French operators (MCC 208)"""
        france = {}
        if "208" in self.mcc_codes:
            for mnc, info in self.mcc_codes["208"].items():
                france[mnc] = info[0] if info[0] else info[1]
        return france

    def format_imsi(self, imsi: str) -> str:
        """Format IMSI readable: MCC MNC MSIN"""
        info = self.decode_imsi(imsi)
        if info:
            return f"{info.mcc} {info.mnc} {info.imsi_suffix}"
        return imsi

    def get_country(self, mcc: int) -> Optional[str]:
        """Get country name by MCC"""
        mcc_str = f"{mcc:03d}"
        if mcc_str in self.mcc_codes:
            for mnc, info in self.mcc_codes[mcc_str].items():
                if len(info) > 2 and info[2]:
                    return info[2]
        return None

    def get_operator(self, mcc: int, mnc: int) -> Optional[str]:
        """Get operator name by MCC+MNC"""
        mcc_str = f"{mcc:03d}"
        mnc_str = f"{mnc:02d}"

        if mcc_str in self.mcc_codes:
            if mnc_str in self.mcc_codes[mcc_str]:
                info = self.mcc_codes[mcc_str][mnc_str]
                return info[1] if len(info) > 1 and info[1] else info[0]
            # Try 3-digit MNC
            mnc_str = f"{mnc:03d}"
            if mnc_str in self.mcc_codes[mcc_str]:
                info = self.mcc_codes[mcc_str][mnc_str]
                return info[1] if len(info) > 1 and info[1] else info[0]
        return None


# France MCC 208 - main operators
FRANCE_OPERATORS = {
    "01": "Orange",
    "02": "Orange",
    "10": "SFR",
    "11": "SFR",
    "13": "SFR",
    "15": "Free",
    "16": "Free",
    "20": "Bouygues",
    "21": "Bouygues",
    "22": "Transatel",
    "25": "Lycamobile",
    "26": "NRJ Mobile",
    "27": "Coriolis",
    "88": "Bouygues",
}
