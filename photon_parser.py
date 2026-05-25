"""
Photon Protocol 16 parser for Albion Online packet capture.

Reference: Photon Network SDK binary protocol used by Albion Online.
Packet structure: 12-byte header + N commands, each with 12-byte cmd header + payload.
"""
import struct
from dataclasses import dataclass, field
from typing import Any, Optional

PHOTON_MAGIC = b'\xF3\xF3'

MSG_REQUEST  = 0x02
MSG_RESPONSE = 0x03
MSG_EVENT    = 0x04

CMD_SEND_RELIABLE          = 6
CMD_SEND_UNRELIABLE        = 7
CMD_SEND_RELIABLE_FRAGMENT = 8

_frag_buf: dict = {}
_FRAG_BUF_MAX = 64

T_NULL       = 0x00
T_DICT       = 0x01
T_STR_ARRAY  = 0x02
T_BYTE       = 0x03
T_DOUBLE     = 0x04
T_FLOAT      = 0x06
T_INT        = 0x07
T_SHORT      = 0x08
T_LONG       = 0x09
T_INT_ARRAY  = 0x0A
T_BOOL       = 0x0B
T_STRING     = 0x0E
T_BYTE_ARRAY = 0x0F
T_ARRAY      = 0x10
T_OBJ_ARRAY  = 0x11


@dataclass
class PhotonMessage:
    msg_type:    int
    code:        int
    params:      dict = field(default_factory=dict)
    return_code: int = 0
    debug:       str = ""


def _store_fragment(start_seq: int, frag_count: int, frag_num: int, total_len: int, frag_offset: int, frag_data: bytes) -> Optional[bytes]:
    global _frag_buf
    if start_seq not in _frag_buf:
        if len(_frag_buf) >= _FRAG_BUF_MAX:
            del _frag_buf[next(iter(_frag_buf))]
        _frag_buf[start_seq] = {'total': frag_count, 'length': total_len, 'frags': {}}
    buf = _frag_buf[start_seq]
    buf['frags'][frag_num] = (frag_offset, frag_data)
    if len(buf['frags']) == buf['total']:
        result = bytearray(buf['length'])
        for _fn, (off, d) in buf['frags'].items():
            end = min(off + len(d), buf['length'])
            result[off:end] = d[:end - off]
        del _frag_buf[start_seq]
        return bytes(result)
    return None


def parse_packet(data: bytes, on_reassembly=None) -> list[PhotonMessage]:
    """
    Parse a raw UDP payload as a Photon Protocol 16 packet.

    Photon header (12 bytes): PeerID(2) + Flags(1) + CmdCount(1) + Timestamp(4) + Challenge(4)
    Note: there are NO magic bytes at the start of the UDP packet — the first 2 bytes are the
    variable PeerID. The 0xF3 marker appears inside each command's message payload.
    """
    if len(data) < 12:
        return []
    command_count = data[3]
    if command_count == 0 or command_count > 32:
        return []
    messages: list[PhotonMessage] = []
    pos = 12
    for _ in range(command_count):
        if pos + 12 > len(data):
            break
        cmd_type = data[pos]
        try:
            cmd_len = struct.unpack_from('>I', data, pos + 4)[0]
        except struct.error:
            break
        if cmd_len < 12 or pos + cmd_len > len(data):
            break
        if cmd_type == CMD_SEND_RELIABLE:
            payload = data[pos + 12: pos + cmd_len]
            try:
                msg = _parse_message(payload)
                if msg is not None:
                    messages.append(msg)
            except Exception:
                pass
        elif cmd_type == CMD_SEND_UNRELIABLE:
            payload = data[pos + 16: pos + cmd_len]
            try:
                msg = _parse_message(payload)
                if msg is not None:
                    messages.append(msg)
            except Exception:
                pass
        elif cmd_type == CMD_SEND_RELIABLE_FRAGMENT:
            if pos + 32 <= len(data) and cmd_len >= 32:
                try:
                    start_seq   = struct.unpack_from('>I', data, pos + 12)[0]
                    frag_count  = struct.unpack_from('>I', data, pos + 16)[0]
                    frag_num    = struct.unpack_from('>I', data, pos + 20)[0]
                    total_len   = struct.unpack_from('>I', data, pos + 24)[0]
                    frag_offset = struct.unpack_from('>I', data, pos + 28)[0]
                    frag_data   = data[pos + 32: pos + cmd_len]
                    reassembled = _store_fragment(start_seq, frag_count, frag_num, total_len, frag_offset, frag_data)
                    if reassembled is not None:
                        if on_reassembly is not None:
                            on_reassembly(reassembled)
                        msg = _parse_message(reassembled)
                        if msg is not None:
                            messages.append(msg)
                except Exception:
                    pass
        pos += cmd_len
    return messages


def _parse_message(data: bytes) -> Optional[PhotonMessage]:
    if len(data) < 3 or data[0] != 0xF3:
        return None
    msg_type = data[1]
    base_type = msg_type & 0x7F
    if base_type in (MSG_REQUEST, MSG_RESPONSE, MSG_EVENT):
        msg_type = base_type
    code = data[2]
    pos  = 3
    return_code = 0
    debug = ""
    if msg_type == MSG_RESPONSE:
        if pos + 2 > len(data):
            return None
        return_code = struct.unpack_from('>h', data, pos)[0]
        pos += 2
        if pos < len(data):
            debug_type = data[pos]
            pos += 1
            if debug_type == T_STRING and pos + 2 <= len(data):
                str_len = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                debug = data[pos:pos + str_len].decode('utf-8', errors='replace')
                pos += str_len
    if pos + 2 > len(data):
        return PhotonMessage(msg_type, code, {}, return_code, debug)
    # Albion Online uses little-endian uint16 for param count (atypical for Photon)
    param_count = struct.unpack_from('<H', data, pos)[0]
    pos += 2
    params: dict[int, Any] = {}
    for _ in range(param_count):
        if pos >= len(data):
            break
        key = data[pos]
        pos += 1
        try:
            value, pos = _decode(data, pos)
            params[key] = value
        except Exception:
            break
    return PhotonMessage(msg_type, code, params, return_code, debug)


def _decode(data: bytes, pos: int) -> tuple[Any, int]:
    if pos >= len(data):
        return None, pos
    t = data[pos]
    return _decode_typed(data, pos + 1, t)


def _decode_typed(data: bytes, pos: int, t: int) -> tuple[Any, int]:
    if t == T_NULL: return None, pos
    elif t == T_BOOL: return bool(data[pos]), pos + 1
    elif t == T_BYTE: return data[pos], pos + 1
    elif t == T_SHORT: return struct.unpack_from('>h', data, pos)[0], pos + 2
    elif t == T_INT: return struct.unpack_from('>i', data, pos)[0], pos + 4
    elif t == T_LONG: return struct.unpack_from('>q', data, pos)[0], pos + 8
    elif t == T_FLOAT: return struct.unpack_from('>f', data, pos)[0], pos + 4
    elif t == T_DOUBLE: return struct.unpack_from('>d', data, pos)[0], pos + 8
    elif t == T_STRING:
        str_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        return data[pos:pos + str_len].decode('utf-8', errors='replace'), pos + str_len
    elif t == T_BYTE_ARRAY:
        arr_len = struct.unpack_from('>I', data, pos)[0]; pos += 4
        return bytes(data[pos:pos + arr_len]), pos + arr_len
    elif t == T_INT_ARRAY:
        arr_len = struct.unpack_from('>I', data, pos)[0]; pos += 4
        return [struct.unpack_from('>i', data, pos + i * 4)[0] for i in range(arr_len)], pos + arr_len * 4
    elif t == T_STR_ARRAY:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        vals = []
        for _ in range(arr_len):
            slen = struct.unpack_from('>H', data, pos)[0]; pos += 2
            vals.append(data[pos:pos + slen].decode('utf-8', errors='replace')); pos += slen
        return vals, pos
    elif t == T_ARRAY:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        inner_t = data[pos]; pos += 1
        vals = []
        for _ in range(arr_len):
            v, pos = _decode_typed(data, pos, inner_t); vals.append(v)
        return vals, pos
    elif t == T_OBJ_ARRAY:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        vals = []
        for _ in range(arr_len):
            v, pos = _decode(data, pos); vals.append(v)
        return vals, pos
    elif t == T_DICT:
        key_t = data[pos]; val_t = data[pos + 1]; count = struct.unpack_from('>H', data, pos + 2)[0]; pos += 4
        result: dict = {}
        for _ in range(count):
            k, pos = _decode(data, pos) if key_t == 0 else _decode_typed(data, pos, key_t)
            v, pos = _decode(data, pos) if val_t == 0 else _decode_typed(data, pos, val_t)
            result[k] = v
        return result, pos
    elif t == 0x2A: return None, pos
    elif t == 0x44:
        key_t = data[pos]; val_t = data[pos + 1]; count = struct.unpack_from('>H', data, pos + 2)[0]; pos += 4
        result = {}
        for _ in range(count):
            k, pos = _decode(data, pos) if key_t == 0 else _decode_typed(data, pos, key_t)
            v, pos = _decode(data, pos) if val_t == 0 else _decode_typed(data, pos, val_t)
            result[k] = v
        return result, pos
    elif t == 0x53:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        vals = []
        for _ in range(arr_len):
            slen = struct.unpack_from('>H', data, pos)[0]; pos += 2
            vals.append(data[pos:pos + slen].decode('utf-8', errors='replace')); pos += slen
        return vals, pos
    elif t == 0x62: return data[pos], pos + 1
    elif t == 0x64: return struct.unpack_from('>d', data, pos)[0], pos + 8
    elif t == 0x66: return struct.unpack_from('>f', data, pos)[0], pos + 4
    elif t == 0x69: return struct.unpack_from('>i', data, pos)[0], pos + 4
    elif t == 0x6B: return struct.unpack_from('>h', data, pos)[0], pos + 2
    elif t == 0x6C: return struct.unpack_from('>q', data, pos)[0], pos + 8
    elif t == 0x6E:
        arr_len = struct.unpack_from('>I', data, pos)[0]; pos += 4
        return [struct.unpack_from('>i', data, pos + i * 4)[0] for i in range(arr_len)], pos + arr_len * 4
    elif t == 0x6F: return bool(data[pos]), pos + 1
    elif t == 0x73:
        str_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        return data[pos:pos + str_len].decode('utf-8', errors='replace'), pos + str_len
    elif t == 0x78:
        arr_len = struct.unpack_from('>I', data, pos)[0]; pos += 4
        return bytes(data[pos:pos + arr_len]), pos + arr_len
    elif t == 0x79:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        inner_t = data[pos]; pos += 1
        vals = []
        for _ in range(arr_len):
            v, pos = _decode_typed(data, pos, inner_t); vals.append(v)
        return vals, pos
    elif t == 0x7A:
        arr_len = struct.unpack_from('>H', data, pos)[0]; pos += 2
        vals = []
        for _ in range(arr_len):
            v, pos = _decode(data, pos); vals.append(v)
        return vals, pos
    else:
        return f"<type=0x{t:02X}>", pos
