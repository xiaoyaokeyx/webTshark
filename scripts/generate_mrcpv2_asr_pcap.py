#!/usr/bin/env python3
"""Generate a small SIP + MRCPv2 + RTP ASR capture without dependencies."""

from __future__ import annotations

import argparse
import ipaddress
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path


CLIENT = "10.20.0.10"
SERVER = "10.20.0.20"
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000020")
CHANNEL = "123456@speechrecog"
CALL_ID = "mrcpv2-asr-demo@webshark.test"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value > 0xFFFF:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def frame(src: str, dst: str, protocol: int, segment: bytes, ident: int) -> bytes:
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(segment), ident, 0, 64, protocol, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )
    ip_header = ip_header[:10] + struct.pack("!H", checksum(ip_header)) + ip_header[12:]
    src_mac, dst_mac = (CLIENT_MAC, SERVER_MAC) if src == CLIENT else (SERVER_MAC, CLIENT_MAC)
    return dst_mac + src_mac + b"\x08\x00" + ip_header + segment


def udp(src: str, dst: str, src_port: int, dst_port: int, payload: bytes, ident: int) -> bytes:
    # A zero UDP checksum is permitted for IPv4.
    segment = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    return frame(src, dst, 17, segment, ident)


def tcp(
    src: str, dst: str, src_port: int, dst_port: int,
    seq: int, ack: int, flags: int, payload: bytes, ident: int,
) -> bytes:
    header = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    segment = header + payload
    pseudo = (
        ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
        + struct.pack("!BBH", 0, 6, len(segment))
    )
    header = header[:16] + struct.pack("!H", checksum(pseudo + segment)) + header[18:]
    return frame(src, dst, 6, header + payload, ident)


def mrcp(start: str, headers: list[str], body: str = "") -> bytes:
    body_bytes = body.encode("utf-8")
    all_headers = [f"Channel-Identifier:{CHANNEL}", *headers, f"Content-Length:{len(body_bytes)}"]
    head = "\r\n".join(all_headers) + "\r\n\r\n"
    length = 0
    while True:
        message = f"MRCP/2.0 {length} {start}\r\n".encode("ascii") + head.encode("ascii") + body_bytes
        if len(message) == length:
            return message
        length = len(message)


def sip(start: str, cseq: str, *, response: bool = False, sdp: str = "") -> bytes:
    body = sdp.encode("ascii")
    headers = [
        start,
        f"Via: SIP/2.0/UDP {CLIENT}:5060;branch=z9hG4bK-mrcp-demo",
        f"From: <sip:asr-client@{CLIENT}>;tag=client-1",
        f"To: <sip:asr-server@{SERVER}>" + (";tag=server-1" if response or cseq.endswith(("ACK", "BYE")) else ""),
        f"Call-ID: {CALL_ID}",
        f"CSeq: {cseq}",
        f"Contact: <sip:asr-{'server' if response else 'client'}@{SERVER if response else CLIENT}:5060>",
        "Content-Type: application/sdp" if body else "Content-Length: 0",
    ]
    if body:
        headers.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


OFFER_SDP = (
    "v=0\r\n"
    f"o=asr-client 1 1 IN IP4 {CLIENT}\r\n"
    "s=ASR demo\r\n"
    f"c=IN IP4 {CLIENT}\r\n"
    "t=0 0\r\n"
    "m=application 9 TCP/MRCPv2 1\r\n"
    "a=setup:active\r\n"
    "a=connection:new\r\n"
    "a=resource:speechrecog\r\n"
    "a=cmid:1\r\n"
    "m=audio 40000 RTP/AVP 8\r\n"
    "a=rtpmap:8 PCMA/8000\r\n"
    "a=sendonly\r\n"
    "a=mid:1\r\n"
)
ANSWER_SDP = (
    "v=0\r\n"
    f"o=asr-server 1 1 IN IP4 {SERVER}\r\n"
    "s=ASR demo\r\n"
    f"c=IN IP4 {SERVER}\r\n"
    "t=0 0\r\n"
    "m=application 1544 TCP/MRCPv2 1\r\n"
    "a=setup:passive\r\n"
    "a=connection:new\r\n"
    f"a=channel:{CHANNEL}\r\n"
    "a=cmid:1\r\n"
    "m=audio 40002 RTP/AVP 8\r\n"
    "a=rtpmap:8 PCMA/8000\r\n"
    "a=recvonly\r\n"
    "a=mid:1\r\n"
)
GRAMMAR = "\r\n".join([
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<grammar xmlns="http://www.w3.org/2001/06/grammar" version="1.0" xml:lang="zh-CN" root="cmd">',
    '  <rule id="cmd" scope="public">',
    '    <one-of><item>打开空调</item><item>关闭空调</item></one-of>',
    '  </rule>',
    '</grammar>',
])
RESULT = "\r\n".join([
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<result xmlns="urn:ietf:params:xml:ns:mrcpv2">',
    '  <interpretation grammar="session:cmd">',
    '    <input>打开空调</input><instance>打开空调</instance>',
    '  </interpretation>',
    '</result>',
])


def build(output: Path) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    start = int(datetime(2026, 11, 14, 10, 0, tzinfo=timezone(timedelta(hours=8))).timestamp())
    packets: list[tuple[int, bytes]] = []
    ident = 1

    def emit(at_ms: int, packet: bytes) -> None:
        nonlocal ident
        packets.append((at_ms, packet))
        ident += 1

    emit(0, udp(CLIENT, SERVER, 5060, 5060, sip(
        f"INVITE sip:asr-server@{SERVER} SIP/2.0", "1 INVITE", sdp=OFFER_SDP,
    ), ident))
    emit(70, udp(SERVER, CLIENT, 5060, 5060, sip(
        "SIP/2.0 200 OK", "1 INVITE", response=True, sdp=ANSWER_SDP,
    ), ident))
    emit(90, udp(CLIENT, SERVER, 5060, 5060, sip(
        f"ACK sip:asr-server@{SERVER} SIP/2.0", "1 ACK",
    ), ident))

    client_seq, server_seq = 100001, 200001
    emit(110, tcp(CLIENT, SERVER, 42000, 1544, client_seq - 1, 0, 0x02, b"", ident))
    emit(120, tcp(SERVER, CLIENT, 1544, 42000, server_seq - 1, client_seq, 0x12, b"", ident))
    emit(130, tcp(CLIENT, SERVER, 42000, 1544, client_seq, server_seq, 0x10, b"", ident))

    def client_message(at_ms: int, payload: bytes) -> None:
        nonlocal client_seq
        emit(at_ms, tcp(CLIENT, SERVER, 42000, 1544, client_seq, server_seq, 0x18, payload, ident))
        client_seq += len(payload)
        emit(at_ms + 8, tcp(SERVER, CLIENT, 1544, 42000, server_seq, client_seq, 0x10, b"", ident))

    def server_message(at_ms: int, payload: bytes) -> None:
        nonlocal server_seq
        emit(at_ms, tcp(SERVER, CLIENT, 1544, 42000, server_seq, client_seq, 0x18, payload, ident))
        server_seq += len(payload)
        emit(at_ms + 8, tcp(CLIENT, SERVER, 42000, 1544, client_seq, server_seq, 0x10, b"", ident))

    client_message(160, mrcp("RECOGNIZE 1", [
        "Confidence-Threshold:0.8", "Content-Type:application/srgs+xml",
    ], GRAMMAR))
    server_message(220, mrcp("1 200 IN-PROGRESS", []))
    server_message(360, mrcp("START-OF-INPUT 1 IN-PROGRESS", []))
    for index in range(20):
        rtp = struct.pack("!BBHII", 0x80, 8, 1000 + index, 160 * index, 0x12345678) + bytes([0xD5] * 160)
        emit(380 + 20 * index, udp(CLIENT, SERVER, 40000, 40002, rtp, ident))
    server_message(850, mrcp("RECOGNITION-COMPLETE 1 COMPLETE", [
        "Completion-Cause:000 success", "Content-Type:application/nlsml+xml",
    ], RESULT))
    emit(900, udp(CLIENT, SERVER, 5060, 5060, sip(
        f"BYE sip:asr-server@{SERVER} SIP/2.0", "2 BYE",
    ), ident))
    emit(930, udp(SERVER, CLIENT, 5060, 5060, sip(
        "SIP/2.0 200 OK", "2 BYE", response=True,
    ), ident))

    with output.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for at_ms, packet in packets:
            seconds, micros = divmod(at_ms * 1000, 1_000_000)
            file.write(struct.pack("<IIII", start + seconds, micros, len(packet), len(packet)))
            file.write(packet)
    return len(packets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("artifacts/mrcpv2-asr-demo.pcap"))
    args = parser.parse_args()
    count = build(args.output)
    print(f"Wrote {count} packets to {args.output} ({args.output.stat().st_size} bytes)")
