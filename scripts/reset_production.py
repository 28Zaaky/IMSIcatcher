#!/usr/bin/env python3
"""
Clears all operational data. Run before new deployment.
Keeps admin user by default. Use --clear-logs for full wipe.
"""

import sqlite3
import os
import sys
import argparse
from pathlib import Path
from datetime import datetime

# Paths
BASE_DIR = Path(__file__).parent.parent
IMSI_DB = BASE_DIR / "imsi_catcher.db"
AUTH_DB = BASE_DIR / "auth.db"
LOG_FILE = BASE_DIR / "imsi_catcher.log"


def reset_imsi_db():
    if not IMSI_DB.exists():
        print(f"  [SKIP] {IMSI_DB} not found")
        return

    conn = sqlite3.connect(IMSI_DB)
    c = conn.cursor()

    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    tables = [r[0] for r in c.fetchall()]

    for table in tables:
        c.execute(f"DELETE FROM {table}")
        print(f"  [CLEARED] {table}")

    c.execute("DELETE FROM sqlite_sequence")

    conn.commit()
    conn.close()
    print(f"  [OK] {IMSI_DB} reset")


def reset_auth_db(keep_admin=True):
    if not AUTH_DB.exists():
        print(f"  [SKIP] {AUTH_DB} not found")
        return

    conn = sqlite3.connect(AUTH_DB)
    c = conn.cursor()

    if keep_admin:
        c.execute("DELETE FROM users WHERE username != 'admin'")
        print("  [CLEARED] users (kept admin)")
    else:
        c.execute("DELETE FROM users")
        print("  [CLEARED] users (all)")

    tables_to_clear = ['audit_log', 'rate_limits', 'sessions']
    for table in tables_to_clear:
        try:
            c.execute(f"DELETE FROM {table}")
            print(f"  [CLEARED] {table}")
        except sqlite3.OperationalError:
            pass  # Table doesn't exist

    conn.commit()
    conn.close()
    print(f"  [OK] {AUTH_DB} reset")


def clear_logs():
    log_files = list(BASE_DIR.glob("*.log"))

    for log in log_files:
        try:
            log.unlink()
            print(f"  [DELETED] {log.name}")
        except Exception as e:
            print(f"  [ERROR] {log.name}: {e}")


def main():
    parser = argparse.ArgumentParser(description="Reset IMSI Catcher databases")
    parser.add_argument("--confirm", action="store_true", help="Confirm reset")
    parser.add_argument("--keep-admin", action="store_true", default=True, help="Keep admin user")
    parser.add_argument("--clear-logs", action="store_true", help="Also clear log files")
    args = parser.parse_args()

    print("=" * 50)
    print("  IMSI CATCHER - PRODUCTION RESET")
    print("=" * 50)
    print()
    print(f"  Date: {datetime.now().isoformat()}")
    print(f"  IMSI DB: {IMSI_DB}")
    print(f"  Auth DB: {AUTH_DB}")
    print()

    if not args.confirm:
        print("WARNING: This will DELETE ALL operational data!")
        print()
        response = input("Type 'RESET' to confirm: ")
        if response != "RESET":
            print("Aborted.")
            sys.exit(1)

    print()
    print("[1/3] Resetting operational database...")
    reset_imsi_db()

    print()
    print("[2/3] Resetting auth database...")
    reset_auth_db(keep_admin=args.keep_admin)

    if args.clear_logs:
        print()
        print("[3/3] Clearing logs...")
        clear_logs()

    print()
    print("=" * 50)
    print("  RESET COMPLETE")
    print("=" * 50)
    print()
    print("Next steps:")
    print("  1. Change admin password")
    print("  2. Create operator accounts")
    print("  3. Verify Osmocom connection")
    print()


if __name__ == "__main__":
    main()
