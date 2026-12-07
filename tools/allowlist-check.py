# Modified by Omega Technology Group, Inc, 2026
"""Send one RustDesk session message and print what the server did.

The default host is the documentation address 203.0.113.10. Pass the real
host, ports, and licence key on the command line when you run it.

Field numbers are from libs/hbb_common/protos/rendezvous.proto at
hbb_common 83419b6549636ee39dacef7776c473f5802e08d6:
  RendezvousMessage.punch_hole_request = 8
  RendezvousMessage.punch_hole_response = 11
  RendezvousMessage.request_relay = 18
  PunchHoleRequest.id = 1, licence_key = 3
  PunchHoleResponse.failure = 3
    ID_NOT_EXIST = 0, OFFLINE = 2, LICENSE_MISMATCH = 3, LICENSE_OVERUSE = 4
  RequestRelay.id = 1, uuid = 2, licence_key = 6
The TCP length header matches hbb_common bytes_codec: the low 2 bits are
the header size minus 1, and the length is shifted left by 2.
"""

import argparse
import base64
import hashlib
import os
import socket
import struct
import sys
import uuid

DOC_HOST = "203.0.113.10"
FAILURES = {
    0: "ID_NOT_EXIST",
    2: "OFFLINE",
    3: "LICENSE_MISMATCH",
    4: "LICENSE_OVERUSE",
}


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def proto_bytes(field, payload):
    return varint((field << 3) | 2) + varint(len(payload)) + payload


def proto_string(field, text):
    return proto_bytes(field, text.encode())


def read_varint(buf, index):
    value = 0
    shift = 0
    while True:
        if index >= len(buf):
            raise ValueError("short varint")
        byte = buf[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, index
        shift += 7
        if shift > 63:
            raise ValueError("long varint")


def parse_fields(buf):
    fields = []
    index = 0
    while index < len(buf):
        key, index = read_varint(buf, index)
        field = key >> 3
        wire = key & 7
        if wire == 0:
            value, index = read_varint(buf, index)
        elif wire == 2:
            length, index = read_varint(buf, index)
            value = buf[index : index + length]
            index += length
        elif wire == 5:
            value = buf[index : index + 4]
            index += 4
        elif wire == 1:
            value = buf[index : index + 8]
            index += 8
        else:
            raise ValueError(f"bad wire type {wire}")
        fields.append((field, wire, value))
    return fields


def frame(payload):
    size = len(payload)
    if size <= 0x3F:
        head = bytes([(size << 2) & 0xFF])
    elif size <= 0x3FFF:
        head = struct.pack("<H", (size << 2) | 0x1)
    elif size <= 0x3FFFFF:
        packed = (size << 2) | 0x2
        head = struct.pack("<HB", packed & 0xFFFF, (packed >> 16) & 0xFF)
    elif size <= 0x3FFFFFFF:
        head = struct.pack("<I", (size << 2) | 0x3)
    else:
        raise ValueError("message too long")
    return head + payload


def unframe(buf):
    if not buf:
        return None
    head_len = (buf[0] & 0x3) + 1
    if len(buf) < head_len:
        return None
    size = buf[0]
    if head_len > 1:
        size |= buf[1] << 8
    if head_len > 2:
        size |= buf[2] << 16
    if head_len > 3:
        size |= buf[3] << 24
    size >>= 2
    end = head_len + size
    if len(buf) < end:
        return None
    return buf[head_len:end]


def punch_message(peer_id, licence):
    inner = proto_string(1, peer_id) + proto_string(3, licence)
    return proto_bytes(8, inner)


def relay_message(peer_id, relay_uuid, licence):
    inner = proto_string(1, peer_id) + proto_string(2, relay_uuid) + proto_string(6, licence)
    return proto_bytes(18, inner)


def failure_name(payload):
    for field, wire, value in parse_fields(payload):
        if field == 11 and wire == 2:
            failure = 0
            for inner_field, inner_wire, inner_value in parse_fields(value):
                if inner_field == 3 and inner_wire == 0:
                    failure = inner_value
            return FAILURES.get(failure, f"FAILURE_{failure}")
    return "OTHER"


def connect(host, port, timeout):
    sock = socket.create_connection((host, port), timeout)
    sock.settimeout(timeout)
    return sock


def recv_some(sock):
    try:
        return sock.recv(65536)
    except socket.timeout:
        return None
    except OSError:
        return b""


def read_key(args):
    if args.key is not None:
        return args.key.strip()
    with open(args.key_file, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def command_punch(args, licence):
    message = frame(punch_message(args.id, licence))
    sock = connect(args.host, args.hbbs_port, args.timeout)
    sock.sendall(message)
    data = recv_some(sock)
    sock.close()
    if data is None:
        print("TIMEOUT")
        return 1
    if data == b"":
        print("CLOSED")
        return 0
    payload = unframe(data)
    if payload is None:
        print("SHORT")
        return 1
    print(failure_name(payload))
    return 0


def command_relay(args, licence):
    message = frame(relay_message(args.id, uuid.uuid4().hex, licence))
    sock = connect(args.host, args.hbbs_port, args.timeout)
    sock.sendall(message)
    data = recv_some(sock)
    sock.close()
    if data is None:
        print("OPEN")
        return 0
    if data == b"":
        print("CLOSED")
        return 0
    print("DATA")
    return 0


def command_pair(args, licence):
    relay_uuid = args.uuid or uuid.uuid4().hex
    message = frame(relay_message(args.id, relay_uuid, licence))
    left = connect(args.host, args.hbbr_port, args.timeout)
    right = connect(args.host, args.hbbr_port, args.timeout)
    left.sendall(message)
    right.sendall(message)
    token = b"allowlist-check"
    left.sendall(token)
    data = recv_some(right)
    left.close()
    right.close()
    if data is not None and token in data:
        print("PAIRED")
        return 0
    print("DROPPED")
    return 0


def ws_frame(payload, opcode):
    mask = os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    header.extend(mask)
    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return bytes(header) + masked


def read_ws_frame(sock):
    try:
        head = _recv_exact(sock, 2)
    except (socket.timeout, OSError):
        return None
    if head is None or len(head) < 2:
        return b""
    opcode = head[0] & 0x0F
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    if head[1] & 0x80:
        mask = _recv_exact(sock, 4)
        payload = _recv_exact(sock, length)
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    else:
        payload = _recv_exact(sock, length)
    if opcode == 0x8:
        return b""
    if opcode == 0x9:
        sock.sendall(ws_frame(payload, 0xA))
        return read_ws_frame(sock)
    return payload


def _recv_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def command_ws_punch(args, licence):
    key = base64.b64encode(os.urandom(16)).decode()
    host_header = f"{args.host}:{args.ws_port}"
    request = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"X-Real-IP: {args.x_real_ip}\r\n"
        "\r\n"
    )
    sock = connect(args.host, args.ws_port, args.timeout)
    sock.sendall(request.encode())
    reply = recv_some(sock)
    if not reply or b" 101 " not in reply.split(b"\r\n", 1)[0]:
        print("CLOSED")
        sock.close()
        return 0
    accept = base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    )
    if accept not in reply:
        print("BAD_HANDSHAKE")
        sock.close()
        return 1
    sock.sendall(ws_frame(punch_message(args.id, licence), 0x2))
    payload = read_ws_frame(sock)
    sock.close()
    if payload is None:
        print("TIMEOUT")
        return 1
    if payload == b"":
        print("CLOSED")
        return 0
    print(failure_name(payload))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="Check a RustDesk allowlist decision.")
    parser.add_argument("command", choices=("punch", "relay", "pair", "ws-punch"))
    parser.add_argument("--host", default=DOC_HOST)
    parser.add_argument("--hbbs-port", type=int, default=21116)
    parser.add_argument("--hbbr-port", type=int, default=21117)
    parser.add_argument("--ws-port", type=int, default=21118)
    parser.add_argument(
        "--x-real-ip",
        default=DOC_HOST,
        help="X-Real-IP sent by ws-punch. Pass an allowed address at run time.",
    )
    parser.add_argument("--id", default="000000000")
    parser.add_argument("--uuid", default="")
    parser.add_argument("--timeout", type=float, default=3)
    key = parser.add_mutually_exclusive_group(required=True)
    key.add_argument("--key", help="Licence key. Passed at run time, never stored here.")
    key.add_argument("--key-file", help="File to read the licence key from at run time.")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    licence = read_key(args)
    commands = {
        "punch": command_punch,
        "relay": command_relay,
        "pair": command_pair,
        "ws-punch": command_ws_punch,
    }
    try:
        code = commands[args.command](args, licence)
    except OSError as err:
        print(f"ERROR {err}")
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main())
