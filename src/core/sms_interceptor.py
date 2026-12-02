"""SMS interception via Osmocom BTS"""

import sqlite3
import json
import logging
import threading
import queue
from datetime import datetime
from typing import Optional, Dict, List, Callable
from dataclasses import dataclass, asdict
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class InterceptedSMS:
    """Intercepted SMS structure"""
    id: Optional[int] = None
    timestamp: str = ""
    direction: str = ""  # MO/MT per 3GPP TS 23.040
    src_imsi: str = ""
    src_msisdn: str = ""
    dst_imsi: str = ""
    dst_msisdn: str = ""
    smsc_addr: str = ""
    tpdu_type: str = ""  # 3GPP 23.040 §9.2.2 TP-MTI values
    user_data: str = ""
    user_data_hex: str = ""
    pdu_raw: str = ""
    encoding: str = "GSM-7"  # TP-DCS charset per GSM 03.38
    concat_ref: int = 0
    concat_max: int = 1
    concat_seq: int = 1
    location_area: int = 0
    cell_id: int = 0
    signal_strength: int = 0


class SMSInterceptor:
    """SMS MO/MT interceptor with SQLite storage"""

    def __init__(self, db_path: str = "imsi_catcher.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.callbacks: List[Callable[[InterceptedSMS], None]] = []
        self.capture_queue = queue.Queue()
        self._init_db()
        self._start_worker()
        logger.info(f"SMSInterceptor initialized, DB: {self.db_path}")

    def _init_db(self):
        """Initialize database schema"""
        with self.lock:
            self.db.executescript('''
                CREATE TABLE IF NOT EXISTS intercepted_sms (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    src_imsi TEXT,
                    src_msisdn TEXT,
                    dst_imsi TEXT,
                    dst_msisdn TEXT,
                    smsc_addr TEXT,
                    tpdu_type TEXT,
                    user_data TEXT,
                    user_data_hex TEXT,
                    pdu_raw TEXT,
                    encoding TEXT DEFAULT 'GSM-7',
                    concat_ref INTEGER DEFAULT 0,
                    concat_max INTEGER DEFAULT 1,
                    concat_seq INTEGER DEFAULT 1,
                    location_area INTEGER,
                    cell_id INTEGER,
                    signal_strength INTEGER
                );

                CREATE TABLE IF NOT EXISTS targets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    imsi TEXT UNIQUE NOT NULL,
                    msisdn TEXT,
                    imei TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    sms_count INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'active',
                    priority INTEGER DEFAULT 0,
                    notes TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_sms_timestamp ON intercepted_sms(timestamp);
                CREATE INDEX IF NOT EXISTS idx_sms_src_imsi ON intercepted_sms(src_imsi);
                CREATE INDEX IF NOT EXISTS idx_sms_dst_imsi ON intercepted_sms(dst_imsi);
                CREATE INDEX IF NOT EXISTS idx_sms_direction ON intercepted_sms(direction);
                CREATE INDEX IF NOT EXISTS idx_targets_imsi ON targets(imsi);
            ''')
            self.db.commit()

    def _start_worker(self):
        """Async DB write worker thread"""
        def worker():
            while True:
                try:
                    sms = self.capture_queue.get(timeout=1)
                    self._store_sms(sms)
                    self._update_target(sms)
                    self._notify_callbacks(sms)
                except queue.Empty:
                    continue
                except Exception as e:
                    logger.error(f"Worker error: {e}")

        t = threading.Thread(target=worker, daemon=True)
        t.start()

    def capture(self, sms_data: Dict) -> int:
        """Entry point for osmo-msc hook"""
        sms = InterceptedSMS(
            timestamp=datetime.utcnow().isoformat() + "Z",
            direction=sms_data.get('direction', 'MO'),
            src_imsi=sms_data.get('src_imsi', ''),
            src_msisdn=sms_data.get('src_msisdn', ''),
            dst_imsi=sms_data.get('dst_imsi', ''),
            dst_msisdn=sms_data.get('dst_msisdn', ''),
            smsc_addr=sms_data.get('smsc', ''),
            tpdu_type=sms_data.get('tpdu_type', 'SMS-SUBMIT'),
            user_data=sms_data.get('text', ''),
            user_data_hex=sms_data.get('text_hex', ''),
            pdu_raw=sms_data.get('pdu_raw', ''),
            encoding=sms_data.get('encoding', 'GSM-7'),
            concat_ref=sms_data.get('concat_ref', 0),
            concat_max=sms_data.get('concat_max', 1),
            concat_seq=sms_data.get('concat_seq', 1),
            location_area=sms_data.get('lac', 0),
            cell_id=sms_data.get('cell_id', 0),
            signal_strength=sms_data.get('signal', 0)
        )

        self.capture_queue.put(sms)
        logger.info(f"SMS captured: {sms.src_imsi} -> {sms.dst_imsi}")
        return 0

    def _store_sms(self, sms: InterceptedSMS) -> int:
        """Store SMS in database"""
        with self.lock:
            cursor = self.db.execute('''
                INSERT INTO intercepted_sms
                (timestamp, direction, src_imsi, src_msisdn, dst_imsi, dst_msisdn,
                 smsc_addr, tpdu_type, user_data, user_data_hex, pdu_raw, encoding,
                 concat_ref, concat_max, concat_seq, location_area, cell_id, signal_strength)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                sms.timestamp, sms.direction, sms.src_imsi, sms.src_msisdn,
                sms.dst_imsi, sms.dst_msisdn, sms.smsc_addr, sms.tpdu_type,
                sms.user_data, sms.user_data_hex, sms.pdu_raw, sms.encoding,
                sms.concat_ref, sms.concat_max, sms.concat_seq,
                sms.location_area, sms.cell_id, sms.signal_strength
            ))
            self.db.commit()
            sms.id = cursor.lastrowid
            return sms.id

    def _update_target(self, sms: InterceptedSMS):
        """Update targets table with seen IMSIs"""
        with self.lock:
            for imsi in [sms.src_imsi, sms.dst_imsi]:
                if not imsi:
                    continue
                self.db.execute('''
                    INSERT INTO targets (imsi, first_seen, last_seen, sms_count)
                    VALUES (?, ?, ?, 1)
                    ON CONFLICT(imsi) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        sms_count = sms_count + 1
                ''', (imsi, sms.timestamp, sms.timestamp))
            self.db.commit()

    def register_callback(self, callback: Callable[[InterceptedSMS], None]):
        """Register real-time callback"""
        self.callbacks.append(callback)

    def _notify_callbacks(self, sms: InterceptedSMS):
        """Notify all callbacks"""
        for cb in self.callbacks:
            try:
                cb(sms)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    def get_recent(self, limit: int = 100) -> List[Dict]:
        """Get recent intercepted SMS"""
        with self.lock:
            cursor = self.db.execute('''
                SELECT * FROM intercepted_sms
                ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def get_by_imsi(self, imsi: str, limit: int = 500) -> List[Dict]:
        """Get SMS for specific IMSI"""
        with self.lock:
            cursor = self.db.execute('''
                SELECT * FROM intercepted_sms
                WHERE src_imsi = ? OR dst_imsi = ?
                ORDER BY timestamp DESC LIMIT ?
            ''', (imsi, imsi, limit))
            return [dict(row) for row in cursor.fetchall()]

    def get_between(self, imsi1: str, imsi2: str) -> List[Dict]:
        """Get conversation between two IMSIs"""
        with self.lock:
            cursor = self.db.execute('''
                SELECT * FROM intercepted_sms
                WHERE (src_imsi = ? AND dst_imsi = ?)
                   OR (src_imsi = ? AND dst_imsi = ?)
                ORDER BY timestamp ASC
            ''', (imsi1, imsi2, imsi2, imsi1))
            return [dict(row) for row in cursor.fetchall()]

    def search_content(self, keyword: str, limit: int = 200) -> List[Dict]:
        """Search in SMS content"""
        with self.lock:
            cursor = self.db.execute('''
                SELECT * FROM intercepted_sms
                WHERE user_data LIKE ?
                ORDER BY timestamp DESC LIMIT ?
            ''', (f'%{keyword}%', limit))
            return [dict(row) for row in cursor.fetchall()]

    def get_targets(self) -> List[Dict]:
        """List all observed IMSIs"""
        with self.lock:
            cursor = self.db.execute('''
                SELECT * FROM targets ORDER BY last_seen DESC
            ''')
            return [dict(row) for row in cursor.fetchall()]

    def get_stats(self) -> Dict:
        """Get global statistics"""
        with self.lock:
            stats = {}
            cursor = self.db.execute('SELECT COUNT(*) FROM intercepted_sms')
            stats['total_sms'] = cursor.fetchone()[0]

            cursor = self.db.execute('SELECT COUNT(*) FROM targets')
            stats['total_targets'] = cursor.fetchone()[0]

            cursor = self.db.execute('''
                SELECT direction, COUNT(*) as count
                FROM intercepted_sms GROUP BY direction
            ''')
            stats['by_direction'] = {row['direction']: row['count'] for row in cursor.fetchall()}

            cursor = self.db.execute('''
                SELECT DATE(timestamp) as date, COUNT(*) as count
                FROM intercepted_sms
                GROUP BY DATE(timestamp)
                ORDER BY date DESC LIMIT 30
            ''')
            stats['daily'] = [dict(row) for row in cursor.fetchall()]

            return stats

    def export_json(self, filepath: str, imsi: Optional[str] = None):
        """Export SMS to JSON"""
        if imsi:
            data = self.get_by_imsi(imsi)
        else:
            data = self.get_recent(limit=10000)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        logger.info(f"Exported {len(data)} SMS to {filepath}")


# Hook function for osmo-msc
_interceptor: Optional[SMSInterceptor] = None

def get_interceptor() -> SMSInterceptor:
    global _interceptor
    if _interceptor is None:
        _interceptor = SMSInterceptor()
    return _interceptor

def osmo_sms_hook(sms_data: Dict) -> int:
    """osmo-msc hook for each MO/MT SMS"""
    return get_interceptor().capture(sms_data)
