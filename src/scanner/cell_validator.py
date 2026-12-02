#!/usr/bin/env python3
"""
Cell Validator - Validate BTS via Android phone
Based on AIMSICD
"""

import subprocess
import re
import json
import time
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Callable
from datetime import datetime


@dataclass
class CellReading:
    """Cell tower reading from Android device"""
    mcc: int = 0
    mnc: int = 0
    lac: int = 0
    cid: int = 0
    arfcn: int = 0
    rssi: int = -999  # dBm
    rat: str = ""  # GSM, UMTS, LTE
    registered: bool = False
    timestamp: datetime = field(default_factory=datetime.now)

    def matches(self, expected_lac: int, expected_cid: int) -> bool:
        return self.lac == expected_lac and self.cid == expected_cid


@dataclass
class ValidationResult:
    """Result of BTS validation"""
    success: bool
    our_cell_visible: bool
    our_cell_registered: bool
    signal_strength: int  # dBm
    competing_cells: int
    strongest_competitor: Optional[CellReading]
    message: str
    readings: List[CellReading] = field(default_factory=list)


class CellValidator:
    """Validate IMSI Catcher BTS via Android phone"""

    def __init__(self, device_id: Optional[str] = None):
        self.device_id = device_id
        self.adb_prefix = ['adb']
        if device_id:
            self.adb_prefix = ['adb', '-s', device_id]

        # Our BTS config (loaded from osmo-bsc config)
        self.our_mcc = 1
        self.our_mnc = 1
        self.our_lac = 1
        self.our_cid = 1

    def load_bts_config(self, config_path: str = "config/osmocom/osmo-bsc.cfg"):
        """Load our BTS config to know what to look for"""
        try:
            with open(config_path) as f:
                content = f.read()

            # Parse LAC
            lac_match = re.search(r'location_area_code\s+(\d+)', content)
            if lac_match:
                self.our_lac = int(lac_match.group(1))

            # Parse Cell ID
            cid_match = re.search(r'cell_identity\s+(\d+)', content)
            if cid_match:
                self.our_cid = int(cid_match.group(1))

            # Parse MCC/MNC from network code
            mcc_match = re.search(r'mobile_country_code\s+(\d+)', content)
            mnc_match = re.search(r'mobile_network_code\s+(\d+)', content)
            if mcc_match:
                self.our_mcc = int(mcc_match.group(1))
            if mnc_match:
                self.our_mnc = int(mnc_match.group(1))

        except Exception as e:
            print(f"[!] Config load failed: {e}")

    def _adb_shell(self, cmd: str) -> str:
        """Execute ADB shell command"""
        full_cmd = self.adb_prefix + ['shell', cmd]
        try:
            result = subprocess.run(full_cmd, capture_output=True, text=True, timeout=10)
            return result.stdout
        except Exception as e:
            return f"ERROR: {e}"

    def get_cell_info_dumpsys(self) -> List[CellReading]:
        """Get cell info via dumpsys telephony (no root needed)"""
        readings = []

        output = self._adb_shell('dumpsys telephony.registry')

        # Parse GSM cell info
        # mCellLocation=Bundle[{cid=XXXX, lac=XXXX}]
        # mSignalStrength=SignalStrength: XX XX XX XX...

        cid_match = re.search(r'cid=(\d+)', output)
        lac_match = re.search(r'lac=(\d+)', output)

        if cid_match and lac_match:
            cell = CellReading(
                cid=int(cid_match.group(1)),
                lac=int(lac_match.group(1)),
                registered=True
            )

            # ASU to dBm: GSM uses ASU 0-31 (99=unknown), dBm = 2*ASU - 113
            sig_match = re.search(r'SignalStrength:\s*(\d+)', output)
            if sig_match:
                asu = int(sig_match.group(1))
                cell.rssi = (2 * asu) - 113 if asu < 99 else -999

            readings.append(cell)

        # Also try getAllCellInfo (requires API 17+)
        cellinfo_output = self._adb_shell('dumpsys telephony.registry | grep -i cellinfo')

        # Parse CellInfoGsm entries
        for match in re.finditer(r'CellInfoGsm.*?mcc=(\d+).*?mnc=(\d+).*?lac=(\d+).*?cid=(\d+)',
                                  cellinfo_output, re.DOTALL):
            cell = CellReading(
                mcc=int(match.group(1)),
                mnc=int(match.group(2)),
                lac=int(match.group(3)),
                cid=int(match.group(4))
            )
            readings.append(cell)

        return readings

    def get_cell_info_service(self) -> List[CellReading]:
        """Get cell info via service call (more detailed, may need root)"""
        readings = []

        # service call phone 38 = getNeighboringCellInfo (ITelephony.aidl)
        output = self._adb_shell('service call phone 38')

        if 'Parcel' in output:
            # Parse parcel data for neighboring cells
            # Format varies by Android version
            pass

        return readings

    def get_logcat_cell_changes(self, duration: int = 5) -> List[str]:
        """Monitor logcat for cell changes (like AIMSICD SmsDetector)"""

        cmd = f'timeout {duration} logcat -b radio -v time | grep -iE "(cell|lac|cid|attach|camp)"'
        output = self._adb_shell(cmd)

        return output.strip().split('\n') if output.strip() else []

    def validate_bts(self, timeout: int = 30) -> ValidationResult:
        """Check BTS visibility and registration"""

        print(f"[*] Validating BTS: MCC={self.our_mcc} MNC={self.our_mnc} "
              f"LAC={self.our_lac} CID={self.our_cid}")

        start_time = time.time()
        our_cell_seen = False
        our_cell_registered = False
        best_signal = -999
        all_readings = []
        competitors = []

        while time.time() - start_time < timeout:
            readings = self.get_cell_info_dumpsys()
            all_readings.extend(readings)

            for cell in readings:
                # Check if it's our cell
                if cell.matches(self.our_lac, self.our_cid):
                    our_cell_seen = True
                    if cell.registered:
                        our_cell_registered = True
                    if cell.rssi > best_signal:
                        best_signal = cell.rssi
                else:
                    competitors.append(cell)

            if our_cell_registered:
                break

            time.sleep(2)

        # Find strongest competitor
        strongest_competitor = None
        if competitors:
            strongest_competitor = max(competitors, key=lambda c: c.rssi)

        # Build result
        if our_cell_registered:
            msg = f"BTS OK - Phone registered. Signal: {best_signal} dBm"
            success = True
        elif our_cell_seen:
            msg = f"BTS visible but phone not registered. Signal: {best_signal} dBm"
            success = False
        else:
            msg = f"BTS NOT visible. {len(competitors)} other cells seen."
            success = False

        return ValidationResult(
            success=success,
            our_cell_visible=our_cell_seen,
            our_cell_registered=our_cell_registered,
            signal_strength=best_signal,
            competing_cells=len(set((c.lac, c.cid) for c in competitors)),
            strongest_competitor=strongest_competitor,
            message=msg,
            readings=all_readings
        )

    def monitor_attachments(self, callback: Callable[[CellReading], None],
                            duration: int = 300):
        """Monitor attachments to our BTS"""

        print(f"[*] Monitoring attachments for {duration}s...")

        start_time = time.time()
        last_cell = None

        while time.time() - start_time < duration:
            readings = self.get_cell_info_dumpsys()

            for cell in readings:
                if cell.registered and cell != last_cell:
                    if cell.matches(self.our_lac, self.our_cid):
                        print(f"[+] Attached to OUR cell! Signal: {cell.rssi} dBm")
                    else:
                        print(f"[-] Attached to OTHER cell: LAC={cell.lac} CID={cell.cid}")
                    callback(cell)
                    last_cell = cell

            time.sleep(1)

    def check_ciphering(self) -> Dict[str, any]:
        """Check cipher mode (A5/1, A5/3) via dumpsys"""

        # This is tricky without root/RIL access
        # Best we can do is infer from logcat

        output = self._adb_shell('logcat -b radio -d | grep -i cipher')

        return {
            'raw_output': output,
            'a5_1_suspected': 'A5/1' in output or 'cipher' in output.lower(),
            'no_cipher_suspected': 'no cipher' in output.lower() or 'A5/0' in output
        }


def main():
    """Test cell validator"""
    import argparse

    parser = argparse.ArgumentParser(description='Validate IMSI Catcher BTS')
    parser.add_argument('--device', '-d', help='ADB device ID')
    parser.add_argument('--lac', type=int, default=1, help='Expected LAC')
    parser.add_argument('--cid', type=int, default=1, help='Expected CID')
    parser.add_argument('--monitor', '-m', action='store_true', help='Monitor mode')
    parser.add_argument('--timeout', '-t', type=int, default=30, help='Timeout seconds')

    args = parser.parse_args()

    validator = CellValidator(args.device)
    validator.our_lac = args.lac
    validator.our_cid = args.cid

    if args.monitor:
        validator.monitor_attachments(
            callback=lambda c: print(f"  Cell change: {c}"),
            duration=args.timeout
        )
    else:
        result = validator.validate_bts(timeout=args.timeout)

        print("\n=== Validation Result ===")
        print(f"Success: {result.success}")
        print(f"Our cell visible: {result.our_cell_visible}")
        print(f"Phone registered: {result.our_cell_registered}")
        print(f"Signal strength: {result.signal_strength} dBm")
        print(f"Competing cells: {result.competing_cells}")

        if result.strongest_competitor:
            c = result.strongest_competitor
            print(f"Strongest competitor: LAC={c.lac} CID={c.cid} ({c.rssi} dBm)")

        print(f"\nMessage: {result.message}")


if __name__ == '__main__':
    main()
