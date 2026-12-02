"""Android Phone Bridge - Test/monitoring via ADB"""

import subprocess
import json
import re
import time
import logging
from typing import Dict, List, Optional
from dataclasses import dataclass
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class AndroidCellInfo:
    """Cell info from Android device"""
    type: str  # GSM, LTE, NR
    mcc: str
    mnc: str
    lac: int
    cid: int
    pci: int = 0  # LTE Physical Cell ID
    tac: int = 0  # LTE Tracking Area Code
    rssi: int = 0
    rsrp: int = 0  # LTE
    rsrq: int = 0  # LTE
    registered: bool = False


@dataclass
class AndroidSMS:
    """SMS from Android device"""
    id: int
    address: str
    body: str
    date: int
    type: int  # 1=inbox, 2=sent
    read: int


class AndroidBridge:
    """Bridge Android via ADB - cell info, SMS, monitoring"""

    def __init__(self, device_id: str = None):
        self.device_id = device_id
        self.connected = False
        self._check_adb()

    def _check_adb(self):
        """Check ADB availability"""
        try:
            result = subprocess.run(['adb', 'version'], capture_output=True, text=True)
            if result.returncode == 0:
                logger.info("ADB found")
            else:
                logger.error("ADB not working")
        except FileNotFoundError:
            logger.error("ADB not installed! Install Android SDK Platform Tools")

    def _adb(self, *args) -> subprocess.CompletedProcess:
        """Execute ADB command"""
        cmd = ['adb']
        if self.device_id:
            cmd.extend(['-s', self.device_id])
        cmd.extend(args)

        return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    def connect(self) -> bool:
        """Connect to device"""
        result = self._adb('devices')

        if result.returncode != 0:
            logger.error("ADB devices failed")
            return False

        lines = result.stdout.strip().split('\n')[1:]  # Skip header
        devices = [l.split('\t')[0] for l in lines if '\tdevice' in l]

        if not devices:
            logger.error("No Android device connected")
            return False

        if not self.device_id:
            self.device_id = devices[0]

        logger.info(f"Connected to {self.device_id}")
        self.connected = True
        return True

    def get_device_info(self) -> Dict:
        """Get device information"""
        info = {}

        # Model
        result = self._adb('shell', 'getprop', 'ro.product.model')
        info['model'] = result.stdout.strip()

        # Manufacturer
        result = self._adb('shell', 'getprop', 'ro.product.manufacturer')
        info['manufacturer'] = result.stdout.strip()

        # Android version
        result = self._adb('shell', 'getprop', 'ro.build.version.release')
        info['android_version'] = result.stdout.strip()

        # IMEI via IPhoneSubInfo.getDeviceId() - service call 1
        result = self._adb('shell', 'service', 'call', 'iphonesubinfo', '1')
        imei_match = re.findall(r"'([0-9]+)'", result.stdout)
        if imei_match:
            info['imei'] = ''.join(imei_match)

        return info

    def get_cell_info(self) -> List[AndroidCellInfo]:
        """Get cell info via dumpsys telephony"""
        cells = []

        result = self._adb('shell', 'dumpsys', 'telephony.registry')

        if result.returncode != 0:
            logger.error("Failed to get telephony info")
            return cells

        output = result.stdout

        # Parse mCellInfo
        # Format varies by Android version

        # Try to find registered cell
        mcc_match = re.search(r'mMcc=(\d+)', output)
        mnc_match = re.search(r'mMnc=(\d+)', output)
        lac_match = re.search(r'mLac=(\d+)', output)
        cid_match = re.search(r'mCid=(\d+)', output)

        if mcc_match and mnc_match:
            cell = AndroidCellInfo(
                type='GSM',
                mcc=mcc_match.group(1),
                mnc=mnc_match.group(1),
                lac=int(lac_match.group(1)) if lac_match else 0,
                cid=int(cid_match.group(1)) if cid_match else 0,
                registered=True
            )
            cells.append(cell)

        # Parse signal strength
        rssi_match = re.search(r'mSignalStrength=(-?\d+)', output)
        if rssi_match and cells:
            cells[0].rssi = int(rssi_match.group(1))

        return cells

    def get_signal_strength(self) -> Dict:
        """Get current signal strength"""
        result = self._adb('shell', 'dumpsys', 'telephony.registry', '|', 'grep', '-i', 'signal')

        signal = {'raw': result.stdout}

        # ASU (Arbitrary Strength Unit) to dBm conversion for GSM
        asu_match = re.search(r'mAsu=(\d+)', result.stdout)
        if asu_match:
            signal['asu'] = int(asu_match.group(1))
            signal['dbm'] = (int(asu_match.group(1)) * 2) - 113

        return signal

    def get_sms_inbox(self, limit: int = 50) -> List[AndroidSMS]:
        """Read SMS inbox"""
        sms_list = []

        # Use content provider
        result = self._adb(
            'shell', 'content', 'query',
            '--uri', 'content://sms/inbox',
            '--projection', '_id:address:body:date:read'
        )

        if result.returncode != 0:
            # Try alternative method
            result = self._adb('shell', 'dumpsys', 'isms')

        # Parse output
        for line in result.stdout.split('\n'):
            if 'Row:' in line or '_id=' in line:
                # Parse SMS row
                try:
                    sms = self._parse_sms_row(line)
                    if sms:
                        sms_list.append(sms)
                except (ValueError, AttributeError, KeyError):
                    continue

        return sms_list[:limit]

    def _parse_sms_row(self, line: str) -> Optional[AndroidSMS]:
        """Parse SMS content query row"""
        # Format: Row: 0 _id=1, address=+33612345678, body=Hello, date=1234567890, read=1
        try:
            id_match = re.search(r'_id=(\d+)', line)
            addr_match = re.search(r'address=([^,]+)', line)
            body_match = re.search(r'body=([^,]+)', line)
            date_match = re.search(r'date=(\d+)', line)
            read_match = re.search(r'read=(\d+)', line)

            if id_match and addr_match:
                return AndroidSMS(
                    id=int(id_match.group(1)),
                    address=addr_match.group(1).strip(),
                    body=body_match.group(1).strip() if body_match else "",
                    date=int(date_match.group(1)) if date_match else 0,
                    type=1,
                    read=int(read_match.group(1)) if read_match else 0
                )
        except Exception as e:
            logger.debug(f"Parse SMS error: {e}")

        return None

    def send_sms(self, number: str, message: str) -> bool:
        """Send SMS via ADB intent"""
        # URI encode message
        message_encoded = message.replace(' ', '%20').replace('\n', '%0A')

        # Method 1: Intent
        result = self._adb(
            'shell', 'am', 'start',
            '-a', 'android.intent.action.SENDTO',
            '-d', f'sms:{number}',
            '--es', 'sms_body', message,
            '--ez', 'exit_on_sent', 'true'
        )

        if result.returncode == 0:
            logger.info(f"SMS intent sent to {number}")
            return True

        # Method 2: service call (requires root)
        # result = self._adb('shell', 'service', 'call', 'isms', '7', ...)

        return False

    def force_network_mode(self, mode: str) -> bool:
        """Force network mode: '2g', '3g', '4g', 'auto'"""
        # Mode codes vary by device
        modes = {
            '2g': '1',    # GSM only
            '3g': '2',    # WCDMA only
            '4g': '3',    # LTE only
            'auto': '0',  # Automatic
        }

        if mode not in modes:
            return False

        # Requires root or special permissions
        result = self._adb(
            'shell', 'settings', 'put', 'global',
            'preferred_network_mode', modes[mode]
        )

        return result.returncode == 0

    def monitor_cells(self, interval: float = 2.0, callback=None):
        """Monitor cell changes in real-time"""
        last_cell = None

        logger.info("Starting cell monitoring...")

        while True:
            try:
                cells = self.get_cell_info()

                if cells:
                    current = cells[0]

                    if last_cell is None or current.cid != last_cell.cid:
                        logger.info(f"Cell change: {current.mcc}/{current.mnc} LAC:{current.lac} CID:{current.cid}")

                        if callback:
                            callback(current)

                    last_cell = current

                time.sleep(interval)

            except KeyboardInterrupt:
                logger.info("Monitoring stopped")
                break
            except Exception as e:
                logger.error(f"Monitor error: {e}")
                time.sleep(interval)

    def screenshot(self, output_path: str) -> bool:
        """Take screenshot"""
        result = self._adb('exec-out', 'screencap', '-p')

        if result.returncode == 0:
            with open(output_path, 'wb') as f:
                f.write(result.stdout.encode('latin-1'))
            return True

        return False

    def get_installed_apps(self) -> List[str]:
        """List installed apps"""
        result = self._adb('shell', 'pm', 'list', 'packages')

        packages = []
        for line in result.stdout.split('\n'):
            if line.startswith('package:'):
                packages.append(line.replace('package:', '').strip())

        return packages

    def check_network_apps(self) -> Dict[str, bool]:
        """Check if useful network apps are installed"""
        apps = {
            'netmonitor': 'com.parizene.netmonitor',
            'network_cell_info': 'com.wilysis.cellinfolite',
            'signal_strength': 'com.androidsx.smssend',
            'sms_backup': 'com.riteshsahu.SMSBackupRestore',
        }

        installed = self.get_installed_apps()

        return {name: pkg in installed for name, pkg in apps.items()}


# CLI interface
def main():
    import argparse

    parser = argparse.ArgumentParser(description="Android Bridge")
    parser.add_argument('--device', '-d', help='Device ID')
    parser.add_argument('--info', action='store_true', help='Show device info')
    parser.add_argument('--cell', action='store_true', help='Show cell info')
    parser.add_argument('--sms', action='store_true', help='Show SMS inbox')
    parser.add_argument('--monitor', action='store_true', help='Monitor cells')
    parser.add_argument('--send', nargs=2, metavar=('NUMBER', 'MESSAGE'), help='Send SMS')

    args = parser.parse_args()

    bridge = AndroidBridge(args.device)

    if not bridge.connect():
        print("Failed to connect to Android device")
        return

    if args.info:
        info = bridge.get_device_info()
        print(f"Model: {info.get('model')}")
        print(f"Manufacturer: {info.get('manufacturer')}")
        print(f"Android: {info.get('android_version')}")
        print(f"IMEI: {info.get('imei', 'N/A')}")

    if args.cell:
        cells = bridge.get_cell_info()
        for cell in cells:
            print(f"Type: {cell.type}")
            print(f"MCC/MNC: {cell.mcc}/{cell.mnc}")
            print(f"LAC: {cell.lac}, CID: {cell.cid}")
            print(f"RSSI: {cell.rssi} dBm")

    if args.sms:
        sms_list = bridge.get_sms_inbox()
        for sms in sms_list[:10]:
            print(f"[{sms.address}] {sms.body[:50]}...")

    if args.monitor:
        bridge.monitor_cells()

    if args.send:
        number, message = args.send
        if bridge.send_sms(number, message):
            print(f"SMS sent to {number}")
        else:
            print("Failed to send SMS")


if __name__ == '__main__':
    main()
