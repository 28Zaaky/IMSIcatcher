#!/usr/bin/env python3
"""
Requires: pySim, PC/SC reader (Omnikey 3121, ACR38)
Tested: sysmoUSIM-SJS1, sysmoISIM-SJA5
"""

import argparse
import subprocess
import sys
import os
import secrets

def generate_ki():
    """Generate random 128-bit KI key"""
    return secrets.token_hex(16).upper()

def generate_opc():
    """Generate random 128-bit OPc key"""
    return secrets.token_hex(16).upper()

def program_sim(imsi: str, msisdn: str, ki: str = None, opc: str = None,
                mcc: str = "001", mnc: str = "01", reader: int = 0):
    if not ki:
        ki = generate_ki()
        print(f"[+] KI generated: {ki}")

    if not opc:
        opc = generate_opc()
        print(f"[+] OPC generated: {opc}")

    # Validation
    if len(imsi) != 15:
        print(f"[!] IMSI must be 15 digits (current: {len(imsi)})")
        sys.exit(1)

    if len(ki) != 32:
        print(f"[!] KI must be 32 hex characters (current: {len(ki)})")
        sys.exit(1)

    print(f"\n[*] Programming SIM:")
    print(f"    IMSI: {imsi}")
    print(f"    MSISDN: {msisdn}")
    print(f"    MCC: {mcc}")
    print(f"    MNC: {mnc}")
    print(f"    KI: {ki}")
    print(f"    OPC: {opc}")
    print(f"    Reader: {reader}")
    print()

    # Commande pySim-prog
    cmd = [
        "pySim-prog.py",
        "-p", str(reader),
        "--mcc", mcc,
        "--mnc", mnc,
        "--imsi", imsi,
        "--msisdn", msisdn,
        "--ki", ki,
        "--opc", opc,
        "--acc", "0001",  # Access control class
        "-t", "sysmoUSIM-SJS1",  # Card type (adjust if different)
    ]

    print(f"[*] Running: {' '.join(cmd)}\n")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(result.stdout)

        if result.returncode != 0:
            print(f"[!] pySim error:")
            print(result.stderr)
            sys.exit(1)

        print("\n[+] SIM programmed successfully!")
        print("\n[*] Save these credentials:")
        print(f"    IMSI={imsi}")
        print(f"    MSISDN={msisdn}")
        print(f"    KI={ki}")
        print(f"    OPC={opc}")

        # Save to file
        sim_file = f"sim_{imsi}.txt"
        with open(sim_file, 'w') as f:
            f.write(f"IMSI={imsi}\n")
            f.write(f"MSISDN={msisdn}\n")
            f.write(f"MCC={mcc}\n")
            f.write(f"MNC={mnc}\n")
            f.write(f"KI={ki}\n")
            f.write(f"OPC={opc}\n")

        print(f"\n[+] Credentials saved to: {sim_file}")

    except FileNotFoundError:
        print("[!] pySim-prog.py not found!")
        print("    Installer: git clone https://github.com/osmocom/pysim")
        print("    cd pysim && pip install -r requirements.txt")
        sys.exit(1)


def read_sim(reader: int = 0):
    cmd = ["pySim-read.py", "-p", str(reader)]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(result.stdout)
        if result.stderr:
            print(result.stderr)
    except FileNotFoundError:
        print("[!] pySim-read.py not found!")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="SIM programming for IMSI Catcher",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Program SIM with default values
  %(prog)s --imsi 001010000000001 --msisdn 1001

  # Program with specific keys
  %(prog)s --imsi 001010000000001 --msisdn 1001 --ki 00112233... --opc AABBCCDD...

  # Read current SIM
  %(prog)s --read

  # Program batch of SIMs
  for i in $(seq 1 10); do
    %(prog)s --imsi 00101000000000$i --msisdn 100$i
  done
        """
    )

    parser.add_argument("--imsi", help="IMSI (15 digits)")
    parser.add_argument("--msisdn", help="Phone number")
    parser.add_argument("--ki", help="Ki key 128-bit hex (generated if absent)")
    parser.add_argument("--opc", help="OPc key 128-bit hex (generated if absent)")
    parser.add_argument("--mcc", default="001", help="Mobile Country Code (default: 001)")
    parser.add_argument("--mnc", default="01", help="Mobile Network Code (default: 01)")
    parser.add_argument("--reader", type=int, default=0, help="PC/SC reader index (default: 0)")
    parser.add_argument("--read", action="store_true", help="Read SIM instead of program")

    args = parser.parse_args()

    if args.read:
        read_sim(args.reader)
    elif args.imsi and args.msisdn:
        program_sim(
            imsi=args.imsi,
            msisdn=args.msisdn,
            ki=args.ki,
            opc=args.opc,
            mcc=args.mcc,
            mnc=args.mnc,
            reader=args.reader
        )
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
