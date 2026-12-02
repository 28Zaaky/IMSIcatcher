#!/usr/bin/env python3
"""
IMSI Catcher - CLI interface
Usage: python cli.py
"""

import sys
import os
import sqlite3
import cmd
import shutil
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

DB_PATH = "imsi_catcher.db"  # Same as quick_start.py

def get_terminal_width():
    return shutil.get_terminal_size().columns

def print_table(headers, rows, widths=None):
    if not widths:
        widths = [max(len(str(h)), max((len(str(r[i])) for r in rows), default=0))
                  for i, h in enumerate(headers)]

    header_line = " | ".join(str(h).ljust(w)[:w] for h, w in zip(headers, widths))
    print(header_line)
    print("-" * len(header_line))

    for row in rows:
        print(" | ".join(str(c).ljust(w)[:w] for c, w in zip(row, widths)))


class IMSICatcherCLI(cmd.Cmd):
    prompt = "imsi> "
    intro = """
╔══════════════════════════════════════════╗
║         IMSI CATCHER - CLI               ║
║         IMSI Catcher            ║
╚══════════════════════════════════════════╝

Type 'help' for commands. 'quit' to exit.
"""

    def __init__(self):
        super().__init__()
        self.db = sqlite3.connect(DB_PATH)
        self.db.row_factory = sqlite3.Row  # Access columns by name

    def do_status(self, arg):
        cur = self.db.cursor()

        sms = cur.execute("SELECT COUNT(*) FROM intercepted_sms").fetchone()[0]
        targets = cur.execute("SELECT COUNT(*) FROM targets").fetchone()[0]
        sent = cur.execute("SELECT COUNT(*) FROM sent_sms").fetchone()[0]
        ops = cur.execute("SELECT COUNT(*) FROM operations WHERE status='active'").fetchone()[0]

        print(f"""
STATUS
------
SMS intercepted : {sms}
Targets tracked : {targets}
SMS sent        : {sent}
Active ops      : {ops}
""")

    def do_sms(self, arg):
        """List recent SMS. Usage: sms [limit]"""
        limit = int(arg) if arg else 20
        cur = self.db.cursor()

        rows = cur.execute("""
            SELECT timestamp, direction, src_imsi, dst_imsi,
                   substr(user_data, 1, 40) as content
            FROM intercepted_sms
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()

        print(f"\nLAST {len(rows)} SMS\n")
        print_table(
            ["TIME", "DIR", "SRC_IMSI", "DST_IMSI", "CONTENT"],
            [(r['timestamp'][-8:], r['direction'], r['src_imsi'][:15],
              r['dst_imsi'][:15], r['content'] or "") for r in rows],
            [8, 3, 15, 15, 40]
        )
        print()

    def do_targets(self, arg):
        """List targets. Usage: targets [limit]"""
        limit = int(arg) if arg else 20
        cur = self.db.cursor()

        rows = cur.execute("""
            SELECT imsi, msisdn, sms_count, last_seen, status
            FROM targets
            ORDER BY last_seen DESC LIMIT ?
        """, (limit,)).fetchall()

        print(f"\nTARGETS ({len(rows)})\n")
        print_table(
            ["IMSI", "MSISDN", "SMS", "LAST_SEEN", "STATUS"],
            [(r['imsi'], r['msisdn'] or "-", r['sms_count'],
              r['last_seen'][-16:] if r['last_seen'] else "-", r['status']) for r in rows],
            [15, 12, 4, 16, 8]
        )
        print()

    def do_search(self, arg):
        """Search SMS by IMSI or content. Usage: search <term>"""
        if not arg:
            print("Usage: search <term>")
            return

        cur = self.db.cursor()
        term = f"%{arg}%"

        rows = cur.execute("""
            SELECT timestamp, direction, src_imsi, dst_imsi, user_data
            FROM intercepted_sms
            WHERE src_imsi LIKE ? OR dst_imsi LIKE ? OR user_data LIKE ?
            ORDER BY timestamp DESC LIMIT 50
        """, (term, term, term)).fetchall()

        print(f"\nSEARCH '{arg}' - {len(rows)} results\n")
        for r in rows:
            print(f"[{r['timestamp'][-8:]}] {r['direction']} {r['src_imsi']} -> {r['dst_imsi']}")
            print(f"  {r['user_data'][:80]}")
        print()

    def do_inject(self, arg):
        """Inject SMS. Usage: inject <imsi> <message>"""
        parts = arg.split(" ", 1)
        if len(parts) < 2:
            print("Usage: inject <imsi> <message>")
            return

        imsi, message = parts
        print(f"Injecting SMS to {imsi}...")

        try:
            from core.sms_injector import SMSInjector, SMSJob
            inj = SMSInjector()
            job = SMSJob(dest_imsi=imsi, sender_msisdn="ALERT", text=message)
            result = inj.send_sms(job)
            print(f"Result: {'OK' if result else 'FAILED'}")
        except Exception as e:
            print(f"Error: {e}")
            print("(MSC not connected)")

    def do_broadcast(self, arg):
        """Broadcast SMS. Usage: broadcast <file> <message>"""
        parts = arg.split(" ", 1)
        if len(parts) < 2:
            print("Usage: broadcast <imsi_file> <message>")
            return

        filepath, message = parts

        if not os.path.exists(filepath):
            print(f"File not found: {filepath}")
            return

        with open(filepath) as f:
            imsis = [line.strip() for line in f if line.strip()]

        print(f"Broadcasting to {len(imsis)} targets...")
        print(f"Message: {message[:50]}...")

        confirm = input("Confirm? [y/N]: ")
        if confirm.lower() != 'y':
            print("Cancelled.")
            return

        # Requires osmo-msc running
        try:
            from core.sms_injector import SMSInjector, SMSJob
            inj = SMSInjector()
            for i, imsi in enumerate(imsis):
                job = SMSJob(dest_imsi=imsi, sender_msisdn="ALERT", text=message)
                result = inj.send_sms(job)
                status = "OK" if result else "FAILED"
                print(f"  [{i+1}/{len(imsis)}] {imsi} - {status}")
        except Exception as e:
            print(f"Error: {e}")
            print("(MSC not connected)")

    def do_export(self, arg):
        """Export SMS to CSV. Usage: export [filename]"""
        filename = arg or f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

        cur = self.db.cursor()
        rows = cur.execute("""
            SELECT timestamp, direction, src_imsi, src_msisdn,
                   dst_imsi, dst_msisdn, user_data
            FROM intercepted_sms ORDER BY timestamp DESC
        """).fetchall()

        import csv
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp', 'direction', 'src_imsi', 'src_msisdn',
                           'dst_imsi', 'dst_msisdn', 'content'])
            for r in rows:
                writer.writerow([r['timestamp'], r['direction'], r['src_imsi'],
                               r['src_msisdn'], r['dst_imsi'], r['dst_msisdn'],
                               r['user_data']])

        print(f"Exported {len(rows)} SMS to {filename}")

    def do_stats(self, arg):
        cur = self.db.cursor()

        mo = cur.execute("SELECT COUNT(*) FROM intercepted_sms WHERE direction='MO'").fetchone()[0]
        mt = cur.execute("SELECT COUNT(*) FROM intercepted_sms WHERE direction='MT'").fetchone()[0]

        daily = cur.execute("""
            SELECT DATE(timestamp) as day, COUNT(*) as cnt
            FROM intercepted_sms
            GROUP BY DATE(timestamp)
            ORDER BY day DESC LIMIT 7
        """).fetchall()

        print(f"""
STATISTICS
----------
Total SMS   : {mo + mt}
  MO (out)  : {mo}
  MT (in)   : {mt}

Last 7 days:""")
        for d in daily:
            print(f"  {d['day']} : {d['cnt']}")
        print()

    def do_clear(self, arg):
        os.system('cls' if os.name == 'nt' else 'clear')

    def do_quit(self, arg):
        print("Bye.")
        return True

    def do_exit(self, arg):
        return self.do_quit(arg)

    def do_help(self, arg):
        if arg:
            super().do_help(arg)
        else:
            print("""
COMMANDS
--------
status      - System status
sms [n]     - List last n SMS (default 20)
targets [n] - List targets
search <t>  - Search SMS by IMSI or content
inject <imsi> <msg> - Send SMS to target
broadcast <file> <msg> - Mass send
export [file] - Export SMS to CSV
stats       - Statistics
clear       - Clear screen
quit        - Exit
""")

    def default(self, line):
        print(f"Unknown command: {line}")
        print("Type 'help' for available commands.")

    def emptyline(self):
        pass


def main():
    if not os.path.exists(DB_PATH):
        print(f"Database not found: {DB_PATH}")
        print("Run 'python quick_start.py' first to initialize.")
        sys.exit(1)

    cli = IMSICatcherCLI()
    try:
        cli.cmdloop()
    except KeyboardInterrupt:
        print("\nBye.")  # Ctrl+C


if __name__ == '__main__':
    main()
