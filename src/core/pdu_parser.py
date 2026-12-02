"""SMS PDU parser (3GPP TS 23.040)"""

from typing import Dict, Optional
import struct


# GSM 03.38 Table 6.2.1 - Basic Character Set
GSM7_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)


def decode_gsm7(data: bytes, num_septets: int) -> str:
    """Decode GSM-7 data to text"""
    result = []
    shift = 0
    byte_idx = 0

    for _ in range(num_septets):
        if byte_idx >= len(data):
            break

        if shift == 7:
            shift = 0
            byte_idx += 1
            if byte_idx >= len(data):
                break

        char = (data[byte_idx] >> shift) & 0x7F
        if byte_idx + 1 < len(data) and shift > 0:
            char |= (data[byte_idx + 1] << (8 - shift)) & 0x7F

        if char < len(GSM7_BASIC):
            result.append(GSM7_BASIC[char])
        else:
            result.append('?')

        shift += 1
        if shift == 7:
            shift = 0
            byte_idx += 1
        elif shift == 8:
            shift = 0
            byte_idx += 1

    return ''.join(result)


def encode_gsm7(text: str) -> tuple[bytes, int]:
    """Encode text to GSM-7 packed format. Returns (packed_bytes, num_septets)."""
    # Convert to GSM-7 septets
    septets = []
    for char in text:
        idx = GSM7_BASIC.find(char)
        if idx >= 0:
            septets.append(idx)
        else:
            septets.append(0x3F)  # '?' for unknown

    # Pack 7-bit values into bytes
    packed = []
    shift = 0
    current = 0

    for septet in septets:
        current |= (septet << shift)
        shift += 7

        while shift >= 8:
            packed.append(current & 0xFF)
            current >>= 8
            shift -= 8

    if shift > 0:
        packed.append(current & 0xFF)

    return bytes(packed), len(septets)


def decode_ucs2(data: bytes) -> str:
    """Decode UCS-2 data to text"""
    return data.decode('utf-16-be', errors='replace')


def decode_address(data: bytes, length: int) -> Dict:
    """Decode TP-OA or TP-DA address"""
    if length == 0 or len(data) < 2:
        return {'number': '', 'type': 0, 'npi': 0}

    type_byte = data[0]
    ton = (type_byte >> 4) & 0x07  # 3GPP 23.040 §9.1.2.5 Type of Number
    npi = type_byte & 0x0F        # Numbering Plan Identification

    # Number of bytes for digits
    num_bytes = (length + 1) // 2

    if len(data) < 1 + num_bytes:
        return {'number': '', 'type': ton, 'npi': npi}

    # BCD semi-octet swap per 3GPP 23.040 §9.1.2.3
    digits = []
    for i in range(1, 1 + num_bytes):
        byte = data[i]
        d1 = byte & 0x0F
        d2 = (byte >> 4) & 0x0F
        if d1 <= 9:
            digits.append(str(d1))
        if d2 <= 9 and len(digits) < length:
            digits.append(str(d2))

    number = ''.join(digits)

    # International prefix
    if ton == 1:  # International
        number = '+' + number

    return {'number': number, 'type': ton, 'npi': npi}


def decode_timestamp(data: bytes) -> str:
    """Décode TP-SCTS (BCD swap)"""
    if len(data) < 7:
        return ""

    def bcd_swap(b):
        return ((b & 0x0F) * 10) + ((b >> 4) & 0x0F)

    year = 2000 + bcd_swap(data[0])
    month = bcd_swap(data[1])
    day = bcd_swap(data[2])
    hour = bcd_swap(data[3])
    minute = bcd_swap(data[4])
    second = bcd_swap(data[5])

    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"


def decode_sms_pdu(pdu: bytes) -> Dict:
    """Decode complete SMS PDU"""
    result = {
        'mti': '',
        'oa': '',
        'da': '',
        'pid': 0,
        'dcs': 'GSM-7',
        'scts': '',
        'ud': '',
        'ud_hex': '',
        'ud_length': 0,
        'concat': None,
        'raw': pdu.hex()
    }

    if not pdu or len(pdu) < 2:
        return result

    idx = 0

    # SMSC address (optional, often present)
    smsc_len = pdu[idx]
    idx += 1 + smsc_len

    if idx >= len(pdu):
        return result

    # PDU type
    pdu_type = pdu[idx]
    idx += 1

    mti = pdu_type & 0x03

    if mti == 0:  # SMS-DELIVER
        result['mti'] = 'SMS-DELIVER'

        # OA (Originating Address)
        if idx >= len(pdu):
            return result
        oa_len = pdu[idx]
        idx += 1

        oa_bytes = (oa_len + 1) // 2 + 1
        if idx + oa_bytes > len(pdu):
            return result

        oa = decode_address(pdu[idx:idx+oa_bytes], oa_len)
        result['oa'] = oa['number']
        idx += oa_bytes

        # PID
        if idx >= len(pdu):
            return result
        result['pid'] = pdu[idx]
        idx += 1

        # DCS
        if idx >= len(pdu):
            return result
        dcs = pdu[idx]
        idx += 1

        if (dcs & 0x0C) == 0x08:
            result['dcs'] = 'UCS-2'
        elif (dcs & 0x04) == 0x04:
            result['dcs'] = '8-bit'
        else:
            result['dcs'] = 'GSM-7'

        # SCTS
        if idx + 7 > len(pdu):
            return result
        result['scts'] = decode_timestamp(pdu[idx:idx+7])
        idx += 7

        # UDL (User Data Length)
        if idx >= len(pdu):
            return result
        udl = pdu[idx]
        result['ud_length'] = udl
        idx += 1

        # UD (User Data)
        ud_bytes = pdu[idx:]
        result['ud_hex'] = ud_bytes.hex()

        # Check UDH (User Data Header)
        udhi = (pdu_type >> 6) & 0x01
        if udhi:
            if len(ud_bytes) > 0:
                udhl = ud_bytes[0]
                if len(ud_bytes) > udhl + 1:
                    udh = ud_bytes[1:udhl+1]
                    # Check for concatenation
                    if len(udh) >= 5 and udh[0] == 0x00:
                        result['concat'] = {
                            'ref': udh[2],
                            'max': udh[3],
                            'seq': udh[4]
                        }
                    ud_bytes = ud_bytes[udhl+1:]
                    if result['dcs'] == 'GSM-7':
                        # Adjust for fill bits
                        fill_bits = (7 - ((udhl + 1) * 8) % 7) % 7
                        udl -= (udhl + 1) * 8 // 7

        if result['dcs'] == 'GSM-7':
            result['ud'] = decode_gsm7(ud_bytes, udl)
        elif result['dcs'] == 'UCS-2':
            result['ud'] = decode_ucs2(ud_bytes)
        else:
            result['ud'] = ud_bytes.hex()

    elif mti == 1:  # SMS-SUBMIT
        result['mti'] = 'SMS-SUBMIT'

        # MR (Message Reference)
        if idx >= len(pdu):
            return result
        idx += 1

        # DA (Destination Address)
        if idx >= len(pdu):
            return result
        da_len = pdu[idx]
        idx += 1

        da_bytes = (da_len + 1) // 2 + 1
        if idx + da_bytes > len(pdu):
            return result

        da = decode_address(pdu[idx:idx+da_bytes], da_len)
        result['da'] = da['number']
        idx += da_bytes

        # PID
        if idx >= len(pdu):
            return result
        result['pid'] = pdu[idx]
        idx += 1

        # DCS
        if idx >= len(pdu):
            return result
        dcs = pdu[idx]
        idx += 1

        if (dcs & 0x0C) == 0x08:
            result['dcs'] = 'UCS-2'
        elif (dcs & 0x04) == 0x04:
            result['dcs'] = '8-bit'
        else:
            result['dcs'] = 'GSM-7'

        # VP (Validity Period) - optionnel selon VPF
        vpf = (pdu_type >> 3) & 0x03
        if vpf == 2:  # Relative
            idx += 1
        elif vpf == 3:  # Absolute
            idx += 7

        # UDL
        if idx >= len(pdu):
            return result
        udl = pdu[idx]
        result['ud_length'] = udl
        idx += 1

        # UD
        ud_bytes = pdu[idx:]
        result['ud_hex'] = ud_bytes.hex()

        if result['dcs'] == 'GSM-7':
            result['ud'] = decode_gsm7(ud_bytes, udl)
        elif result['dcs'] == 'UCS-2':
            result['ud'] = decode_ucs2(ud_bytes)
        else:
            result['ud'] = ud_bytes.hex()

    return result


def encode_sms_submit(dest: str, text: str, src: str = "") -> bytes:
    """Encode SMS-SUBMIT PDU"""
    pdu = bytearray()

    # SMSC (use default)
    pdu.append(0x00)

    # PDU type: SMS-SUBMIT, no VP, no UDH, no RP
    pdu.append(0x11)

    # MR (Message Reference)
    pdu.append(0x00)

    # DA (Destination Address)
    dest_clean = dest.lstrip('+')
    da_len = len(dest_clean)
    pdu.append(da_len)

    # Type of address: international
    if dest.startswith('+'):
        pdu.append(0x91)
    else:
        pdu.append(0x81)

    # Encode digits BCD swap
    for i in range(0, len(dest_clean), 2):
        d1 = int(dest_clean[i])
        d2 = int(dest_clean[i+1]) if i+1 < len(dest_clean) else 0x0F
        pdu.append((d2 << 4) | d1)

    # PID
    pdu.append(0x00)

    # DCS (GSM-7)
    pdu.append(0x00)

    # VP (relative, 24h)
    pdu.append(0xAA)

    # UD - GSM-7 packed encoding
    packed_data, num_septets = encode_gsm7(text)
    pdu.append(num_septets)
    pdu.extend(packed_data)

    return bytes(pdu)
