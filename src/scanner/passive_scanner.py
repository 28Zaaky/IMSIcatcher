"""
Passive IMSI Scanner - gr-gsm + RTL-SDR
Based on Oros42/IMSI-catcher
"""

import socket
import struct
import threading
import queue
import sqlite3
import json
import subprocess
import time
import logging
from datetime import datetime
from typing import Dict, List, Optional, Callable, Set
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .mcc_decoder import MCCDecoder, OperatorInfo

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class IMSIRecord:
    """Captured IMSI record"""
    imsi: str
    tmsi: str = ""
    mcc: str = ""
    mnc: str = ""
    lac: int = 0
    cell_id: int = 0
    arfcn: int = 0
    country: str = ""
    operator: str = ""
    brand: str = ""
    first_seen: str = ""
    last_seen: str = ""
    count: int = 1
    signal_strength: int = 0


@dataclass
class CellInfo:
    """Detected cell info"""
    arfcn: int
    freq_mhz: float
    mcc: str
    mnc: str
    lac: int
    cell_id: int
    power: int
    country: str = ""
    operator: str = ""


class GsmtapParser:
    """Parse GSMTAP packets from gr-gsm (UDP 4729)"""

    # GSMTAP v2: version(1) + hdr_len(1) + type(1) + ts(1) + arfcn(2) + signal(1) + snr(1) + frame(4) + sub(1) + ant(1) + sub_slot(1) + res(1)
    GSMTAP_HDR_SIZE = 16

    # GSM message types
    MSG_TYPE_BCCH = 0x01
    MSG_TYPE_CCCH = 0x02
    MSG_TYPE_SDCCH = 0x06

    def __init__(self, decoder: MCCDecoder):
        self.decoder = decoder

    def parse_packet(self, data: bytes) -> Optional[Dict]:
        """Parse GSMTAP packet, return dict or None"""
        if len(data) < self.GSMTAP_HDR_SIZE + 3:
            return None

        # GSMTAP header
        version = data[0]
        hdr_len = data[1] * 4
        ptype = data[2]
        timeslot = data[3]
        arfcn = struct.unpack('>H', data[4:6])[0]
        signal = struct.unpack('b', bytes([data[6]]))[0]
        snr = data[7]
        frame_nr = struct.unpack('>I', data[8:12])[0]
        sub_type = data[12]
        antenna = data[13]
        sub_slot = data[14]

        # Payload GSM
        payload = data[hdr_len:]

        if len(payload) < 3:
            return None

        result = {
            'arfcn': arfcn,
            'signal': signal,
            'frame': frame_nr,
            'sub_type': sub_type,
            'raw': payload.hex()
        }

        # Parse selon type message
        msg_type = payload[1] if len(payload) > 1 else 0

        # Identity Response (GSM 04.08 §9.2.11)
        if msg_type == 0x19 and len(payload) > 4:
            identity_type = payload[4] & 0x07
            if identity_type == 0x01:  # IMSI
                imsi = self._decode_identity(payload[4:])
                if imsi:
                    result['imsi'] = imsi
                    info = self.decoder.decode_imsi(imsi)
                    if info:
                        result['operator_info'] = info

        # Paging Request Type 1/2/3 (GSM 04.08 §9.1.22-24)
        elif msg_type == 0x21 or msg_type == 0x22 or msg_type == 0x24:
            identities = self._parse_paging(payload)
            if identities:
                result['identities'] = identities

        # Location Update Request (GSM 04.08 §9.2.15)
        elif msg_type == 0x08:
            if len(payload) > 10:
                # LAI (Location Area ID)
                lai = payload[2:7]
                result['lai'] = self._decode_lai(lai)

        # System Information
        elif sub_type == self.MSG_TYPE_BCCH:
            si = self._parse_system_info(payload)
            if si:
                result['system_info'] = si

        return result

    def _decode_identity(self, data: bytes) -> Optional[str]:
        """Decode IMSI/IMEI from Identity IE"""
        if len(data) < 4:
            return None

        length = data[0]
        identity_type = data[1] & 0x07

        # Décode BCD
        digits = []
        # Premier digit dans bits 5-8 du premier octet
        d = (data[1] >> 4) & 0x0F
        if d <= 9:
            digits.append(str(d))

        # Reste des digits
        for i in range(2, min(len(data), length + 1)):
            d1 = data[i] & 0x0F
            d2 = (data[i] >> 4) & 0x0F
            if d1 <= 9:
                digits.append(str(d1))
            if d2 <= 9:
                digits.append(str(d2))

        return ''.join(digits) if digits else None

    def _decode_lai(self, data: bytes) -> Optional[Dict]:
        """Decode Location Area Identity"""
        if len(data) < 5:
            return None

        # MCC/MNC encodé BCD
        mcc = f"{data[0] & 0x0F}{(data[0] >> 4) & 0x0F}{data[1] & 0x0F}"

        if (data[1] >> 4) == 0x0F:
            # MNC 2 digits
            mnc = f"{data[2] & 0x0F}{(data[2] >> 4) & 0x0F}"
        else:
            # MNC 3 digits
            mnc = f"{data[2] & 0x0F}{(data[2] >> 4) & 0x0F}{(data[1] >> 4) & 0x0F}"

        lac = struct.unpack('>H', data[3:5])[0]

        return {'mcc': mcc, 'mnc': mnc, 'lac': lac}

    def _parse_paging(self, data: bytes) -> List[Dict]:
        """Parse Paging Request to extract TMSI/IMSI"""
        identities = []
        # Simplifié - parsing complet complexe
        return identities

    def _parse_system_info(self, data: bytes) -> Optional[Dict]:
        """Parse System Information"""
        if len(data) < 5:
            return None

        # SI Type dans byte 2
        si_type = data[2]

        return {'type': si_type}


class PassiveScanner:
    """
    Scanner IMSI passif utilisant gr-gsm

    Requires:
        - gr-gsm installed
        - RTL-SDR or compatible SDR
        - grgsm_livemon or grgsm_scanner
    """

    def __init__(self,
                 db_path: str = "/var/lib/osmocom/passive_scan.db",
                 gsmtap_port: int = 4729,
                 interface: str = "lo"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.port = gsmtap_port
        self.interface = interface

        self.decoder = MCCDecoder()
        self.parser = GsmtapParser(self.decoder)

        self.running = False
        self.imsi_cache: Dict[str, IMSIRecord] = {}
        self.tmsi_map: Dict[str, str] = {}  # TMSI -> IMSI
        self.seen_imsis: Set[str] = set()

        self.callbacks: List[Callable[[IMSIRecord], None]] = []
        self.capture_queue: queue.Queue = queue.Queue()

        self._init_db()
        self._load_cache()

        logger.info(f"PassiveScanner initialized, port {gsmtap_port}")

    def _init_db(self):
        """Init SQLite database"""
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS scanned_imsi (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                imsi TEXT UNIQUE NOT NULL,
                tmsi TEXT,
                mcc TEXT,
                mnc TEXT,
                lac INTEGER,
                cell_id INTEGER,
                arfcn INTEGER,
                country TEXT,
                operator TEXT,
                brand TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                count INTEGER DEFAULT 1,
                signal_strength INTEGER
            );

            CREATE TABLE IF NOT EXISTS scanned_cells (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                arfcn INTEGER NOT NULL,
                freq_mhz REAL,
                mcc TEXT,
                mnc TEXT,
                lac INTEGER,
                cell_id INTEGER,
                power INTEGER,
                country TEXT,
                operator TEXT,
                first_seen TEXT,
                last_seen TEXT,
                UNIQUE(arfcn, lac, cell_id)
            );

            CREATE INDEX IF NOT EXISTS idx_imsi ON scanned_imsi(imsi);
            CREATE INDEX IF NOT EXISTS idx_mcc ON scanned_imsi(mcc);
            CREATE INDEX IF NOT EXISTS idx_last_seen ON scanned_imsi(last_seen);
        ''')
        conn.commit()
        conn.close()

    def _load_cache(self):
        """Load existing IMSI from DB"""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('SELECT * FROM scanned_imsi')
        for row in cursor.fetchall():
            self.imsi_cache[row['imsi']] = IMSIRecord(**dict(row))
            self.seen_imsis.add(row['imsi'])
        conn.close()
        logger.info(f"Loaded {len(self.imsi_cache)} IMSI from cache")

    def start(self, frequency: float = None):
        """Start passive scan. frequency in MHz, None = auto."""
        self.running = True

        # Thread réception UDP
        recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        recv_thread.start()

        # Thread processing
        proc_thread = threading.Thread(target=self._process_loop, daemon=True)
        proc_thread.start()

        # Lancer grgsm_livemon si fréquence fournie
        if frequency:
            self._start_livemon(frequency)

        logger.info("Passive scanner started")

    def stop(self):
        """Stop scan"""
        self.running = False
        self._save_cache()
        logger.info("Passive scanner stopped")

    def _start_livemon(self, freq_mhz: float):
        """Start grgsm_livemon in background"""
        cmd = ['grgsm_livemon', '-f', f'{freq_mhz}M']

        try:
            self.livemon_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            logger.info(f"Started grgsm_livemon at {freq_mhz} MHz")
        except FileNotFoundError:
            logger.error("grgsm_livemon not found! Install gr-gsm")

    def _receive_loop(self):
        """UDP GSMTAP packet receive loop"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', self.port))
        sock.settimeout(1.0)

        logger.info(f"Listening on UDP port {self.port}")

        while self.running:
            try:
                data, addr = sock.recvfrom(4096)
                self.capture_queue.put(data)
            except socket.timeout:
                continue
            except Exception as e:
                logger.error(f"Receive error: {e}")

        sock.close()

    def _process_loop(self):
        """Packet processing loop"""
        while self.running:
            try:
                data = self.capture_queue.get(timeout=1)
                self._process_packet(data)
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Process error: {e}")

    def _process_packet(self, data: bytes):
        """Process a GSMTAP packet"""
        result = self.parser.parse_packet(data)

        if not result:
            return

        # IMSI trouvé
        if 'imsi' in result:
            self._handle_imsi(result['imsi'], result)

        # Identités dans paging
        if 'identities' in result:
            for ident in result['identities']:
                if 'imsi' in ident:
                    self._handle_imsi(ident['imsi'], result)

    def _handle_imsi(self, imsi: str, packet: Dict):
        """Handle detected IMSI"""
        now = datetime.utcnow().isoformat() + "Z"

        if imsi in self.imsi_cache:
            # Update existing
            record = self.imsi_cache[imsi]
            record.last_seen = now
            record.count += 1
            if packet.get('signal'):
                record.signal_strength = packet['signal']
        else:
            # New IMSI
            info = self.decoder.decode_imsi(imsi)

            record = IMSIRecord(
                imsi=imsi,
                mcc=info.mcc if info else "",
                mnc=info.mnc if info else "",
                country=info.country if info else "",
                operator=info.operator if info else "",
                brand=info.brand if info else "",
                arfcn=packet.get('arfcn', 0),
                signal_strength=packet.get('signal', 0),
                first_seen=now,
                last_seen=now
            )

            self.imsi_cache[imsi] = record
            self.seen_imsis.add(imsi)

            logger.info(f"[NEW IMSI] {imsi} - {record.country} {record.operator}")

        # Notify callbacks
        for cb in self.callbacks:
            try:
                cb(record)
            except Exception as e:
                logger.error(f"Callback error: {e}")

        # Save to DB periodically
        if len(self.imsi_cache) % 10 == 0:
            self._save_record(record)

    def _save_record(self, record: IMSIRecord):
        """Save/update record in DB"""
        conn = sqlite3.connect(str(self.db_path))
        conn.execute('''
            INSERT INTO scanned_imsi
            (imsi, tmsi, mcc, mnc, lac, cell_id, arfcn, country, operator, brand,
             first_seen, last_seen, count, signal_strength)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(imsi) DO UPDATE SET
                last_seen = excluded.last_seen,
                count = count + 1,
                signal_strength = excluded.signal_strength
        ''', (
            record.imsi, record.tmsi, record.mcc, record.mnc,
            record.lac, record.cell_id, record.arfcn,
            record.country, record.operator, record.brand,
            record.first_seen, record.last_seen, record.count,
            record.signal_strength
        ))
        conn.commit()
        conn.close()

    def _save_cache(self):
        """Save all cache to DB"""
        conn = sqlite3.connect(str(self.db_path))
        for record in self.imsi_cache.values():
            conn.execute('''
                INSERT OR REPLACE INTO scanned_imsi
                (imsi, tmsi, mcc, mnc, lac, cell_id, arfcn, country, operator, brand,
                 first_seen, last_seen, count, signal_strength)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                record.imsi, record.tmsi, record.mcc, record.mnc,
                record.lac, record.cell_id, record.arfcn,
                record.country, record.operator, record.brand,
                record.first_seen, record.last_seen, record.count,
                record.signal_strength
            ))
        conn.commit()
        conn.close()
        logger.info(f"Saved {len(self.imsi_cache)} IMSI to DB")

    def register_callback(self, callback: Callable[[IMSIRecord], None]):
        """Register callback for new IMSI"""
        self.callbacks.append(callback)

    def scan_frequencies(self) -> List[CellInfo]:
        """Scan GSM frequencies with grgsm_scanner"""
        cells = []

        try:
            result = subprocess.run(
                ['grgsm_scanner', '-v'],
                capture_output=True,
                text=True,
                timeout=60
            )

            # Parse output
            for line in result.stdout.split('\n'):
                if 'ARFCN:' in line:
                    # Format: ARFCN: 123, Freq: 925.0M, CID: 456, LAC: 789, MCC: 208, MNC: 01, Pwr: -45
                    parts = {}
                    for part in line.split(','):
                        if ':' in part:
                            key, val = part.split(':', 1)
                            parts[key.strip()] = val.strip()

                    if parts:
                        info = self.decoder.decode_imsi(f"{parts.get('MCC', '000')}{parts.get('MNC', '00')}0000000000")

                        cell = CellInfo(
                            arfcn=int(parts.get('ARFCN', 0)),
                            freq_mhz=float(parts.get('Freq', '0M').rstrip('M')),
                            mcc=parts.get('MCC', ''),
                            mnc=parts.get('MNC', ''),
                            lac=int(parts.get('LAC', 0)),
                            cell_id=int(parts.get('CID', 0)),
                            power=int(parts.get('Pwr', 0)),
                            country=info.country if info else "",
                            operator=info.operator if info else ""
                        )
                        cells.append(cell)

        except subprocess.TimeoutExpired:
            logger.warning("grgsm_scanner timeout")
        except FileNotFoundError:
            logger.error("grgsm_scanner not found")
        except Exception as e:
            logger.error(f"Scan error: {e}")

        return cells

    def get_stats(self) -> Dict:
        """Get scan statistics"""
        return {
            'total_imsi': len(self.imsi_cache),
            'unique_mcc': len(set(r.mcc for r in self.imsi_cache.values())),
            'by_country': self._count_by_field('country'),
            'by_operator': self._count_by_field('operator'),
        }

    def _count_by_field(self, field: str) -> Dict[str, int]:
        """Count IMSI by field"""
        counts = {}
        for record in self.imsi_cache.values():
            val = getattr(record, field, 'Unknown')
            counts[val] = counts.get(val, 0) + 1
        return dict(sorted(counts.items(), key=lambda x: -x[1]))

    def get_imsi_list(self, country: str = None, operator: str = None) -> List[IMSIRecord]:
        """Get IMSI list with optional filters"""
        records = list(self.imsi_cache.values())

        if country:
            records = [r for r in records if country.lower() in r.country.lower()]

        if operator:
            records = [r for r in records if operator.lower() in r.operator.lower()]

        return sorted(records, key=lambda x: x.last_seen, reverse=True)

    def export_imsi(self, filepath: str, format: str = 'json'):
        """Export IMSI to file"""
        records = list(self.imsi_cache.values())

        if format == 'json':
            with open(filepath, 'w') as f:
                json.dump([asdict(r) for r in records], f, indent=2)

        elif format == 'csv':
            with open(filepath, 'w') as f:
                f.write("imsi,mcc,mnc,country,operator,first_seen,last_seen,count\n")
                for r in records:
                    f.write(f"{r.imsi},{r.mcc},{r.mnc},{r.country},{r.operator},{r.first_seen},{r.last_seen},{r.count}\n")

        elif format == 'txt':
            with open(filepath, 'w') as f:
                for r in records:
                    f.write(f"{r.imsi}\n")

        logger.info(f"Exported {len(records)} IMSI to {filepath}")
