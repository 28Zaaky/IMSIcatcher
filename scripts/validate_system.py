#!/usr/bin/env python3
"""
Pre-deploy smoke test. No hardware required.
Exit 0 = ready, Exit 1 = broken imports or schema.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

def test_imports():
    print("[*] Testing imports...")

    errors = []

    modules = [
        ('core.sms_interceptor', ['SMSInterceptor', 'get_interceptor']),
        ('core.sms_injector', ['SMSInjector', 'SMSJob', 'get_injector']),
        ('core.detection_evasion', ['DetectionAnalyzer', 'EvasionManager']),
        ('core.pdu_parser', ['decode_sms_pdu', 'encode_sms_submit']),
        ('scanner.mcc_decoder', ['MCCDecoder']),
        ('scanner.gsmtap_parser', ['GsmtapParser', 'GsmtapReceiver']),
        ('scanner.cell_validator', ['CellValidator']),
    ]

    for module_name, classes in modules:
        try:
            module = __import__(module_name, fromlist=classes)
            for cls in classes:
                getattr(module, cls)
            print(f"  {module_name}: OK")
        except Exception as e:
            print(f"  {module_name}: FAIL - {e}")
            errors.append((module_name, str(e)))

    return len(errors) == 0


def test_database():
    print("\n[*] Testing database...")

    import tempfile
    import sqlite3

    db_path = tempfile.mktemp(suffix='.db')
    schema_path = os.path.join(os.path.dirname(__file__), '..', 'src', 'database', 'schema.sql')

    try:
        conn = sqlite3.connect(db_path)
        with open(schema_path) as f:
            conn.executescript(f.read())

        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]

        required = ['targets', 'intercepted_sms', 'sent_sms', 'operations', 'audit_log']
        missing = [t for t in required if t not in tables]

        if missing:
            print(f"  Missing tables: {missing}")
            return False

        print(f"  Tables created: {len(tables)}")
        print(f"  Schema: OK")

        conn.close()
        os.unlink(db_path)
        return True

    except Exception as e:
        print(f"  Database: FAIL - {e}")
        return False


def test_interceptor():
    print("\n[*] Testing SMS interceptor...")

    import tempfile
    from core.sms_interceptor import SMSInterceptor

    db_path = tempfile.mktemp(suffix='.db')

    try:
        interceptor = SMSInterceptor(db_path)

        sms_id = interceptor.capture({
            'direction': 'MO',
            'src_imsi': '208010123456789',
            'dst_imsi': '208010987654321',
            'text': 'Test message'
        })

        import time
        time.sleep(0.5)

        recent = interceptor.get_recent(limit=10)
        print(f"  SMS captured: {len(recent)}")

        targets = interceptor.get_targets()
        print(f"  Targets tracked: {len(targets)}")

        stats = interceptor.get_stats()
        print(f"  Total SMS: {stats.get('total_sms', 0)}")

        interceptor.db.close()
        time.sleep(0.1)

        try:
            os.unlink(db_path)
        except OSError:
            pass

        return True

    except Exception as e:
        print(f"  Interceptor: FAIL - {e}")
        return False


def test_mcc_decoder():
    print("\n[*] Testing MCC decoder...")

    from scanner.mcc_decoder import MCCDecoder

    try:
        decoder = MCCDecoder()

        # Test French IMSI
        result = decoder.decode_imsi("208010123456789")

        if result and 'France' in str(result.country):
            print(f"  France (208): {result.country} - {result.operator}")
        else:
            print(f"  France decode: FAIL")
            return False

        # Test German IMSI
        result = decoder.decode_imsi("262010123456789")
        print(f"  Germany (262): {result.country if result else 'Unknown'}")

        print(f"  MCC decoder: OK")
        return True

    except Exception as e:
        print(f"  MCC decoder: FAIL - {e}")
        return False


def main():
    print("=" * 50)
    print("IMSI Catcher - System Validation")
    print("=" * 50)

    results = []

    results.append(("Imports", test_imports()))
    results.append(("Database", test_database()))
    results.append(("Interceptor", test_interceptor()))
    results.append(("MCC Decoder", test_mcc_decoder()))

    print("\n" + "=" * 50)
    print("RESULTS")
    print("=" * 50)

    passed = 0
    failed = 0

    for name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"  {name}: {status}")
        if result:
            passed += 1
        else:
            failed += 1

    print(f"\nTotal: {passed} passed, {failed} failed")

    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
