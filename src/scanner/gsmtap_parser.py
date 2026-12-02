"""
GSMTAP Parser - Based on Oros42/IMSI-catcher
Parse GSM packets from gr-gsm (UDP 4729)

Extracts:
- System Information Type 3: MCC, MNC, LAC, Cell ID
- Paging Request Type 1/2: IMSI, TMSI
- Identity Response: IMSI
- Location Update Request: LAI
"""

import ctypes
import struct
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime


# GSMTAP header structure (from gr-gsm gsmtap.h)
class GsmtapHeader(ctypes.BigEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("version", ctypes.c_ubyte),      # Version (2)
        ("hdr_len", ctypes.c_ubyte),      # Header length in 32-bit words
        ("type", ctypes.c_ubyte),         # Type (GSM Um, etc)
        ("timeslot", ctypes.c_ubyte),     # Timeslot
        ("arfcn", ctypes.c_uint16),       # ARFCN
        ("signal_dbm", ctypes.c_byte),    # Signal level dBm
        ("snr_db", ctypes.c_ubyte),       # SNR dB
        ("frame_number", ctypes.c_uint32), # GSM frame number
        ("sub_type", ctypes.c_ubyte),     # Channel type
        ("antenna_nr", ctypes.c_ubyte),   # Antenna number
        ("sub_slot", ctypes.c_ubyte),     # Sub-slot
        ("res", ctypes.c_ubyte),          # Reserved
    ]


# Channel types (sub_type)
GSMTAP_CHANNEL_UNKNOWN = 0x00
GSMTAP_CHANNEL_BCCH = 0x01
GSMTAP_CHANNEL_CCCH = 0x02
GSMTAP_CHANNEL_RACH = 0x03
GSMTAP_CHANNEL_AGCH = 0x04
GSMTAP_CHANNEL_PCH = 0x05
GSMTAP_CHANNEL_SDCCH = 0x06
GSMTAP_CHANNEL_SDCCH4 = 0x07
GSMTAP_CHANNEL_SDCCH8 = 0x08
GSMTAP_CHANNEL_TCH_F = 0x09
GSMTAP_CHANNEL_TCH_H = 0x0a

# Message types (GSM 04.08)
MSG_TYPE_SYS_INFO_1 = 0x19
MSG_TYPE_SYS_INFO_2 = 0x1a
MSG_TYPE_SYS_INFO_3 = 0x1b
MSG_TYPE_SYS_INFO_4 = 0x1c
MSG_TYPE_PAGING_REQ_1 = 0x21
MSG_TYPE_PAGING_REQ_2 = 0x22
MSG_TYPE_PAGING_REQ_3 = 0x24
MSG_TYPE_IDENTITY_RESP = 0x19
MSG_TYPE_LOC_UPD_REQ = 0x08
MSG_TYPE_IMSI_DETACH = 0x01
MSG_TYPE_CM_SERVICE_REQ = 0x24

# Identity types
IDENTITY_TYPE_IMSI = 0x01
IDENTITY_TYPE_IMEI = 0x02
IDENTITY_TYPE_IMEISV = 0x03
IDENTITY_TYPE_TMSI = 0x04


@dataclass
class CellInfo:
    """Cell information from System Information"""
    mcc: str
    mnc: str
    lac: int
    cell_id: int
    arfcn: int
    timestamp: datetime


@dataclass
class IMSICapture:
    """Captured IMSI/TMSI"""
    imsi: str = ""
    tmsi: str = ""
    mcc: str = ""
    mnc: str = ""
    lac: int = 0
    cell_id: int = 0
    arfcn: int = 0
    signal_dbm: int = 0
    frame_number: int = 0
    timestamp: datetime = None
    message_type: str = ""


class GsmtapParser:
    """Parse GSMTAP packets from gr-gsm (UDP 4729)"""

    def __init__(self):
        self.current_cell = CellInfo("", "", 0, 0, 0, datetime.now())
        self.imsis: Dict[str, IMSICapture] = {}
        self.tmsi_map: Dict[str, str] = {}  # TMSI -> IMSI

        # Callbacks
        self.on_imsi = None
        self.on_cell = None
        self.on_tmsi = None

    def parse(self, data: bytes) -> Optional[IMSICapture]:
        """Parse GSMTAP UDP packet"""
        if len(data) < ctypes.sizeof(GsmtapHeader):
            return None

        # Parse header
        hdr = GsmtapHeader.from_buffer_copy(data)
        payload_offset = hdr.hdr_len * 4

        if len(data) < payload_offset:
            return None

        payload = data[payload_offset:]

        # Route by channel type
        if hdr.sub_type == GSMTAP_CHANNEL_BCCH:
            self._parse_bcch(payload, hdr)
        else:
            return self._parse_dedicated(payload, hdr)

        return None

    def _parse_bcch(self, payload: bytes, hdr: GsmtapHeader):
        """Parse BCCH (Broadcast Control Channel) - System Information"""
        if len(payload) < 3:
            return

        msg_type = payload[2]

        if msg_type == MSG_TYPE_SYS_INFO_3:
            self._parse_sys_info_3(payload, hdr)

    def _parse_sys_info_3(self, payload: bytes, hdr: GsmtapHeader):
        """
        Parse System Information Type 3
        Contains: Cell ID, LAI (MCC, MNC, LAC)

        Structure (offset from L2 pseudo header):
        [0x00-0x01] L2 pseudo header
        [0x02]      Message type (0x1b)
        [0x03-0x04] Cell ID (16 bit)
        [0x05-0x09] LAI (MCC, MNC, LAC)
        """
        if len(payload) < 10:
            return

        # Cell ID
        cell_id = (payload[3] << 8) | payload[4]

        # LAI - Location Area Identification
        # MCC: digits 2,1 in byte 5, digit 3 in lower nibble of byte 6
        # MNC: digits 2,1 in byte 7, digit 3 in upper nibble of byte 6 (0xF if 2-digit)
        mcc = self._decode_mcc(payload[5:7])
        mnc = self._decode_mnc(payload[6:8])
        lac = (payload[8] << 8) | payload[9]

        # Update current cell
        self.current_cell = CellInfo(
            mcc=mcc,
            mnc=mnc,
            lac=lac,
            cell_id=cell_id,
            arfcn=hdr.arfcn,
            timestamp=datetime.now()
        )

        if self.on_cell:
            self.on_cell(self.current_cell)

    def _decode_mcc(self, data: bytes) -> str:
        """Decode MCC from BCD"""
        d1 = data[0] & 0x0F
        d2 = (data[0] >> 4) & 0x0F
        d3 = data[1] & 0x0F
        return f"{d1}{d2}{d3}"

    def _decode_mnc(self, data: bytes) -> str:
        """Decode MNC from BCD (2 or 3 digits)"""
        d1 = data[1] & 0x0F
        d2 = (data[1] >> 4) & 0x0F
        d3 = (data[0] >> 4) & 0x0F

        if d3 == 0x0F:
            return f"{d1}{d2}"
        else:
            return f"{d1}{d2}{d3}"

    def _parse_dedicated(self, payload: bytes, hdr: GsmtapHeader) -> Optional[IMSICapture]:
        """Parse dedicated channels (SDCCH, etc) for paging/identity"""
        if len(payload) < 3:
            return None

        msg_type = payload[2]

        if msg_type == MSG_TYPE_PAGING_REQ_1:
            return self._parse_paging_req_1(payload, hdr)
        elif msg_type == MSG_TYPE_PAGING_REQ_2:
            return self._parse_paging_req_2(payload, hdr)
        elif msg_type == MSG_TYPE_PAGING_REQ_3:
            return self._parse_paging_req_3(payload, hdr)

        return None

    def _parse_paging_req_1(self, payload: bytes, hdr: GsmtapHeader) -> Optional[IMSICapture]:
        """
        Parse Paging Request Type 1
        Can contain 1-2 mobile identities (IMSI or TMSI)

        Structure:
        [0x00]      L2 pseudo length
        [0x01]      Protocol discriminator
        [0x02]      Message type (0x21)
        [0x03]      Page mode + channel needed
        [0x04]      Mobile Identity 1 length
        [0x05...]   Mobile Identity 1 (IMSI or TMSI)
        [...]       Mobile Identity 2 (optional)
        """
        if len(payload) < 6:
            return None

        result = None

        # Mobile Identity 1
        mi1_len = payload[4]
        if mi1_len > 0 and len(payload) >= 5 + mi1_len:
            mi1_data = payload[5:5 + mi1_len]
            identity_type = mi1_data[0] & 0x07

            if identity_type == IDENTITY_TYPE_IMSI:
                imsi = self._decode_imsi(mi1_data)
                if imsi:
                    result = self._create_capture(imsi, "", hdr, "PAGING_REQ_1")
            elif identity_type == IDENTITY_TYPE_TMSI:
                tmsi = self._decode_tmsi(mi1_data)
                if tmsi and self.on_tmsi:
                    self.on_tmsi(tmsi, hdr.arfcn)

        # Mobile Identity 2 (if present)
        mi2_offset = 5 + mi1_len
        if len(payload) > mi2_offset + 2:
            mi2_ie = payload[mi2_offset]
            if mi2_ie == 0x17:  # Mobile Identity IEI
                mi2_len = payload[mi2_offset + 1]
                if len(payload) >= mi2_offset + 2 + mi2_len:
                    mi2_data = payload[mi2_offset + 2:mi2_offset + 2 + mi2_len]
                    identity_type = mi2_data[0] & 0x07

                    if identity_type == IDENTITY_TYPE_IMSI:
                        imsi = self._decode_imsi(mi2_data)
                        if imsi:
                            result = self._create_capture(imsi, "", hdr, "PAGING_REQ_1")

        return result

    def _parse_paging_req_2(self, payload: bytes, hdr: GsmtapHeader) -> Optional[IMSICapture]:
        """
        Parse Paging Request Type 2
        Contains 2 TMSI + optional IMSI

        Structure:
        [0x04-0x07] TMSI 1 (4 bytes)
        [0x08-0x0B] TMSI 2 (4 bytes)
        [0x0C]      Mobile Identity 3 length (optional)
        [0x0D...]   Mobile Identity 3 (IMSI)
        """
        if len(payload) < 12:
            return None

        # TMSI 1 & 2
        tmsi1 = payload[4:8].hex()
        tmsi2 = payload[8:12].hex()

        if self.on_tmsi:
            self.on_tmsi(tmsi1, hdr.arfcn)
            self.on_tmsi(tmsi2, hdr.arfcn)

        # Mobile Identity 3 (IMSI)
        if len(payload) > 13:
            mi3_len = payload[12]
            if mi3_len > 0 and len(payload) >= 13 + mi3_len:
                mi3_data = payload[13:13 + mi3_len]
                identity_type = mi3_data[0] & 0x07

                if identity_type == IDENTITY_TYPE_IMSI:
                    imsi = self._decode_imsi(mi3_data)
                    if imsi:
                        return self._create_capture(imsi, "", hdr, "PAGING_REQ_2")

        return None

    def _parse_paging_req_3(self, payload: bytes, hdr: GsmtapHeader) -> Optional[IMSICapture]:
        """Parse Paging Request Type 3 - 4x TMSI only, no IMSI"""
        # Contains 4 TMSIs, no IMSI
        if len(payload) < 20:
            return None

        for i in range(4):
            offset = 4 + (i * 4)
            tmsi = payload[offset:offset + 4].hex()
            if self.on_tmsi:
                self.on_tmsi(tmsi, hdr.arfcn)

        return None

    def _decode_imsi(self, data: bytes) -> Optional[str]:
        """Decode IMSI from Mobile Identity IE (BCD swapped nibbles)"""
        if len(data) < 2:
            return None

        # First digit in upper nibble of first byte
        digits = [str((data[0] >> 4) & 0x0F)]

        # Remaining digits in swapped BCD
        for i in range(1, len(data)):
            d1 = data[i] & 0x0F
            d2 = (data[i] >> 4) & 0x0F

            if d1 <= 9:
                digits.append(str(d1))
            if d2 <= 9:
                digits.append(str(d2))

        imsi = ''.join(digits)

        # Valid IMSI is 14-15 digits
        if 14 <= len(imsi) <= 15:
            return imsi

        return None

    def _decode_tmsi(self, data: bytes) -> Optional[str]:
        """Decode TMSI (4 bytes after type byte)"""
        if len(data) < 5:
            return None

        return data[1:5].hex()

    def _create_capture(self, imsi: str, tmsi: str, hdr: GsmtapHeader,
                        msg_type: str) -> IMSICapture:
        """Create IMSICapture with current cell info"""
        capture = IMSICapture(
            imsi=imsi,
            tmsi=tmsi,
            mcc=self.current_cell.mcc,
            mnc=self.current_cell.mnc,
            lac=self.current_cell.lac,
            cell_id=self.current_cell.cell_id,
            arfcn=hdr.arfcn,
            signal_dbm=hdr.signal_dbm,
            frame_number=hdr.frame_number,
            timestamp=datetime.now(),
            message_type=msg_type
        )

        # Store and notify
        if imsi not in self.imsis:
            self.imsis[imsi] = capture
            if self.on_imsi:
                self.on_imsi(capture)
        else:
            # Update existing
            self.imsis[imsi].timestamp = capture.timestamp
            self.imsis[imsi].signal_dbm = capture.signal_dbm

        return capture

    def get_stats(self) -> Dict:
        """Get capture statistics"""
        return {
            'total_imsi': len(self.imsis),
            'total_tmsi': len(self.tmsi_map),
            'current_cell': {
                'mcc': self.current_cell.mcc,
                'mnc': self.current_cell.mnc,
                'lac': self.current_cell.lac,
                'cell_id': self.current_cell.cell_id,
                'arfcn': self.current_cell.arfcn
            }
        }


class GsmtapReceiver:
    """UDP receiver for GSMTAP packets from gr-gsm"""

    def __init__(self, host: str = "127.0.0.1", port: int = 4729):
        self.host = host
        self.port = port
        self.parser = GsmtapParser()
        self.running = False

    def start(self, on_imsi=None, on_cell=None):
        """Start receiving packets"""
        import socket
        import threading

        self.parser.on_imsi = on_imsi
        self.parser.on_cell = on_cell
        self.running = True

        def receive_loop():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.settimeout(1.0)

            while self.running:
                try:
                    data, addr = sock.recvfrom(4096)
                    self.parser.parse(data)
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"Receive error: {e}")

            sock.close()

        self.thread = threading.Thread(target=receive_loop, daemon=True)
        self.thread.start()

    def stop(self):
        """Stop receiver"""
        self.running = False
        if hasattr(self, 'thread'):
            self.thread.join(timeout=2)


# Standalone test
if __name__ == "__main__":
    import sys

    receiver = GsmtapReceiver()

    def on_imsi(capture):
        print(f"[IMSI] {capture.imsi} | MCC:{capture.mcc} MNC:{capture.mnc} | "
              f"LAC:{capture.lac} CID:{capture.cell_id} | {capture.signal_dbm}dBm")

    def on_cell(cell):
        print(f"[CELL] MCC:{cell.mcc} MNC:{cell.mnc} LAC:{cell.lac} "
              f"CID:{cell.cell_id} ARFCN:{cell.arfcn}")

    print("Listening for GSMTAP on UDP 4729...")
    print("Run: grgsm_livemon -f <freq>M")
    print("Ctrl+C to stop\n")

    receiver.start(on_imsi=on_imsi, on_cell=on_cell)

    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
        receiver.stop()

        stats = receiver.parser.get_stats()
        print(f"\nTotal IMSI: {stats['total_imsi']}")
