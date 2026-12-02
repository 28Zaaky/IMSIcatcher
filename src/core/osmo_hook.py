"""osmo-msc hook - SMS MO/MT interception via logs or VTY"""

import re
import subprocess
import threading
import queue
from datetime import datetime
from typing import Optional, Callable
import logging

from .sms_interceptor import get_interceptor, InterceptedSMS

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class OsmoLogParser:
    """Parse osmo-msc logs to extract SMS"""

    # Regex patterns for log parsing
    SMS_MO_PATTERN = re.compile(
        r'SMS MO.*IMSI:(\d+).*MSISDN:(\d*).*dest:(\d+).*text:(.+)'
    )
    SMS_MT_PATTERN = re.compile(
        r'SMS MT.*IMSI:(\d+).*MSISDN:(\d*).*from:(\d+).*text:(.+)'
    )
    SMS_SUBMIT_PATTERN = re.compile(
        r'RX SMS SUBMIT.*src=(\d+).*dst=(\d+).*'
    )
    SMS_DELIVER_PATTERN = re.compile(
        r'TX SMS DELIVER.*src=(\d+).*dst=(\d+).*'
    )

    def __init__(self, log_path: str = "/var/log/osmocom/osmo-msc.log"):
        self.log_path = log_path
        self.running = False
        self.interceptor = get_interceptor()
        self._thread: Optional[threading.Thread] = None

    def start(self):
        """Start background log parsing"""
        self.running = True
        self._thread = threading.Thread(target=self._tail_log, daemon=True)
        self._thread.start()
        logger.info(f"Started log parser for {self.log_path}")

    def stop(self):
        """Stop parsing"""
        self.running = False
        if self._thread:
            self._thread.join(timeout=2)

    def _tail_log(self):
        """Tail -f sur log osmo-msc"""
        try:
            proc = subprocess.Popen(
                ['tail', '-F', self.log_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            while self.running:
                line = proc.stdout.readline()
                if line:
                    self._parse_line(line.strip())

            proc.terminate()

        except Exception as e:
            logger.error(f"Log parser error: {e}")

    def _parse_line(self, line: str):
        """Parse a log line"""

        # Search SMS MO
        if 'SMS' in line and ('MO' in line or 'SUBMIT' in line):
            match = self.SMS_MO_PATTERN.search(line)
            if match:
                self._capture_sms(
                    direction='MO',
                    src_imsi=match.group(1),
                    src_msisdn=match.group(2),
                    dst_msisdn=match.group(3),
                    text=match.group(4)
                )
                return

        # Search SMS MT
        if 'SMS' in line and ('MT' in line or 'DELIVER' in line):
            match = self.SMS_MT_PATTERN.search(line)
            if match:
                self._capture_sms(
                    direction='MT',
                    dst_imsi=match.group(1),
                    dst_msisdn=match.group(2),
                    src_msisdn=match.group(3),
                    text=match.group(4)
                )

    def _capture_sms(self, **kwargs):
        """Send captured SMS to interceptor"""
        sms_data = {
            'direction': kwargs.get('direction', 'MO'),
            'src_imsi': kwargs.get('src_imsi', ''),
            'src_msisdn': kwargs.get('src_msisdn', ''),
            'dst_imsi': kwargs.get('dst_imsi', ''),
            'dst_msisdn': kwargs.get('dst_msisdn', ''),
            'text': kwargs.get('text', ''),
            'text_hex': kwargs.get('text', '').encode().hex(),
            'tpdu_type': 'SMS-SUBMIT' if kwargs.get('direction') == 'MO' else 'SMS-DELIVER',
            'pdu_raw': ''
        }

        self.interceptor.capture(sms_data)
        logger.info(f"Captured {sms_data['direction']}: {sms_data['src_imsi']} -> {sms_data['dst_msisdn']}")


class VTYMonitor:
    """Monitor osmo-msc VTY for SMS events"""

    def __init__(self, host: str = "127.0.0.1", port: int = 4254):  # osmo-msc VTY default
        self.host = host
        self.port = port
        self.running = False
        self.interceptor = get_interceptor()
        self.seen_sms_ids = set()

    def start(self, interval: float = 1.0):
        """Start monitoring"""
        self.running = True

        def monitor():
            import telnetlib
            while self.running:
                try:
                    tn = telnetlib.Telnet(self.host, self.port, timeout=5)
                    tn.read_until(b"OsmoMSC> ")
                    tn.write(b"show sms\n")
                    output = tn.read_until(b"OsmoMSC> ", timeout=2)
                    tn.close()

                    self._parse_sms_list(output.decode())

                except Exception as e:
                    logger.debug(f"VTY monitor: {e}")

                import time
                time.sleep(interval)

        t = threading.Thread(target=monitor, daemon=True)
        t.start()
        logger.info(f"Started VTY monitor on {self.host}:{self.port}")

    def stop(self):
        self.running = False

    def _parse_sms_list(self, output: str):
        """Parse 'show sms' output"""
        # Format varies by osmo-msc version
        pass


def external_sms_handler(pdu: bytes, direction: str, src_imsi: str, dst_imsi: str):
    """Handler for osmo-msc external SMS interface"""
    from .pdu_parser import decode_sms_pdu

    decoded = decode_sms_pdu(pdu)

    sms_data = {
        'direction': direction,
        'src_imsi': src_imsi,
        'dst_imsi': dst_imsi,
        'src_msisdn': decoded.get('oa', ''),
        'dst_msisdn': decoded.get('da', ''),
        'text': decoded.get('ud', ''),
        'text_hex': decoded.get('ud_hex', ''),
        'tpdu_type': decoded.get('mti', 'SMS-SUBMIT'),
        'pdu_raw': pdu.hex(),
        'encoding': decoded.get('dcs', 'GSM-7')
    }

    interceptor = get_interceptor()
    interceptor.capture(sms_data)


# Singleton instances
_log_parser: Optional[OsmoLogParser] = None
_vty_monitor: Optional[VTYMonitor] = None


def start_capture(method: str = "log", **kwargs):
    """Start SMS capture: 'log' or 'vty'"""
    global _log_parser, _vty_monitor

    if method == "log":
        _log_parser = OsmoLogParser(kwargs.get('log_path', '/var/log/osmocom/osmo-msc.log'))
        _log_parser.start()
    elif method == "vty":
        _vty_monitor = VTYMonitor(
            kwargs.get('host', '127.0.0.1'),
            kwargs.get('port', 4254)
        )
        _vty_monitor.start(kwargs.get('interval', 1.0))


def stop_capture():
    """Stop capture"""
    global _log_parser, _vty_monitor

    if _log_parser:
        _log_parser.stop()
    if _vty_monitor:
        _vty_monitor.stop()
