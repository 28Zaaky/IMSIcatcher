#!/usr/bin/env python3
"""
IMSI Catcher - Quick Start Script

Usage:
    python quick_start.py          # Start API + dashboard
    python quick_start.py --prod   # Production mode (requires hardware)
"""

import os
import sys
import sqlite3
import argparse
import webbrowser
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

DB_PATH = "imsi_catcher.db"  # SQLite in working dir
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), 'src', 'database', 'schema.sql')


def init_database():
    if os.path.exists(DB_PATH):
        print(f"[*] Database exists: {DB_PATH}")
        return

    print("[*] Creating database...")
    conn = sqlite3.connect(DB_PATH)
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())
    conn.close()
    print(f"[+] Database created: {DB_PATH}")


def start_api(debug=True, port=5000):
    from api.rest_api import app

    print(f"\n{'='*50}")
    print("IMSI Catcher - IMSI Catcher")
    print(f"{'='*50}")
    print(f"\nDashboard: http://localhost:{port}/dashboard")
    print(f"API:       http://localhost:{port}/api/v1/")
    print(f"\nCtrl+C to stop\n")

    # 0.0.0.0 binds all interfaces
    app.run(host='0.0.0.0', port=port, debug=debug)


def check_hardware():
    import subprocess

    print("[*] Checking hardware...")

    # LimeSDR
    try:
        result = subprocess.run(['LimeUtil', '--find'], capture_output=True, text=True, timeout=5)
        if 'LimeSDR' in result.stdout:
            print("[+] LimeSDR detected")
            return True
        else:
            print("[-] LimeSDR not found")
    except (FileNotFoundError, subprocess.SubprocessError):
        print("[-] LimeUtil not installed")

    # RTL-SDR
    try:
        result = subprocess.run(['rtl_test', '-t'], capture_output=True, text=True, timeout=5)
        if 'Found' in result.stderr:
            print("[+] RTL-SDR detected")
            return True
    except (FileNotFoundError, subprocess.SubprocessError):
        pass

    return False


def main():
    parser = argparse.ArgumentParser(description="IMSI Catcher Quick Start")
    parser.add_argument('--prod', action='store_true', help='Production mode (requires hardware)')
    parser.add_argument('--port', type=int, default=5000, help='API port')
    parser.add_argument('--no-browser', action='store_true', help='Do not open browser')

    args = parser.parse_args()

    print("\n" + "="*50)
    print("  IMSI CATCHER - QUICK START")
    print("="*50 + "\n")

    if args.prod:
        print("[MODE] Production")
        if not check_hardware():
            print("\n[!] No SDR hardware detected!")
            sys.exit(1)
    else:
        print("[MODE] Development")

    init_database()

    if not args.no_browser:
        print("\n[*] Opening browser...")
        time.sleep(1)  # Wait for Flask to start
        webbrowser.open(f"http://localhost:{args.port}/dashboard")

    try:
        start_api(debug=not args.prod, port=args.port)
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")


if __name__ == '__main__':
    main()
