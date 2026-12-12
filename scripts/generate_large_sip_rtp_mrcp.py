#!/usr/bin/env python3
"""Generate a large (~100 MiB default) SIP + RTP + MRCPv2 PCAP capture for load testing."""

from __future__ import annotations

import argparse
import ipaddress
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value > 0xFFFF:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def ethernet_ipv4(src: str, dst: str, protocol: int, segment: bytes, ident: int) -> bytes:
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(segment),
        ident & 0xFFFF,
        0,
        64,
        protocol,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    ip_header = ip_header[:10] + struct.pack("!H", checksum(ip_header)) + ip_header[12:]
    src_mac = b"\x02\x00\x00\x00\x00\x10" if src.startswith("10.20.") else b"\x02\x00\x00\x00\x00\x20"
    dst_mac = b"\x02\x00\x00\x00\x00\x20" if src.startswith("10.20.") else b"\x02\x00\x00\x00\x00\x10"
    return dst_mac + src_mac + b"\x08\x00" + ip_header + segment


def udp_packet(src: str, dst: str, sport: int, dport: int, payload: bytes, ident: int) -> bytes:
    segment = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ethernet_ipv4(src, dst, 17, segment, ident)


def tcp_packet(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ident: int,
) -> bytes:
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    segment = header + payload
    pseudo = (
        ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + struct.pack("!BBH", 0, 6, len(segment))
    )
    header = header[:16] + struct.pack("!H", checksum(pseudo + segment)) + header[18:]
    return ethernet_ipv4(src, dst, 6, header + payload, ident)


def mrcp_msg(channel: str, start: str, headers: list[str], body: str = "") -> bytes:
    body_bytes = body.encode("utf-8")
    all_headers = [f"Channel-Identifier:{channel}", *headers, f"Content-Length:{len(body_bytes)}"]
    head = "\r\n".join(all_headers) + "\r\n\r\n"
    length = 0
    while True:
        message = f"MRCP/2.0 {length} {start}\r\n".encode("ascii") + head.encode("ascii") + body_bytes
        if len(message) == length:
            return message
        length = len(message)


def sip_msg(
    client: str,
    server: str,
    call_id: str,
    branch: str,
    start: str,
    cseq: str,
    *,
    response: bool = False,
    sdp: str = "",
) -> bytes:
    body = sdp.encode("ascii")
    headers = [
        start,
        f"Via: SIP/2.0/UDP {client}:5060;branch={branch}",
        f"From: <sip:asr-client@{client}>;tag=client-{branch}",
        f"To: <sip:asr-server@{server}>" + (f";tag=server-{branch}" if response or cseq.endswith(("ACK", "BYE")) else ""),
        f"Call-ID: {call_id}",
        f"CSeq: {cseq}",
        f"Contact: <sip:asr-{'server' if response else 'client'}@{server if response else client}:5060>",
        "Content-Type: application/sdp" if body else "Content-Length: 0",
    ]
    if body:
        headers.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


GRAMMAR = (
    '<?xml version="1.0" encoding="UTF-8"?>\r\n'
    '<grammar xmlns="http://www.w3.org/2001/06/grammar" version="1.0" xml:lang="zh-CN" root="cmd">\r\n'
    '  <rule id="cmd" scope="public"><one-of><item>打开空调</item><item>查询账单</item></one-of></rule>\r\n'
    "</grammar>"
)
RESULT = (
    '<?xml version="1.0" encoding="UTF-8"?>\r\n'
    '<result xmlns="urn:ietf:params:xml:ns:mrcpv2">\r\n'
    '  <interpretation grammar="session:cmd"><input>打开空调</input><instance>打开空调</instance></interpretation>\r\n'
    "</result>"
)


def build_large_pcap(output: Path, target_mb: int) -> tuple[int, int, int]:
    output.parent.mkdir(parents=True, exist_ok=True)
    target_bytes = target_mb * 1024 * 1024
    start_epoch = int(datetime(2026, 12, 12, 10, 0, tzinfo=timezone(timedelta(hours=8))).timestamp())
    rtp_payload = bytes([0xD5] * 160)

    total_bytes = 24
    total_packets = 0
    call_idx = 0
    ident = 1
    rtp_per_call = 2000

    with output.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        buf = bytearray()

        def write_pkt(ts_ms: int, raw: bytes) -> None:
            nonlocal total_bytes, total_packets, ident
            sec, usec = divmod(ts_ms * 1000, 1_000_000)
            buf.extend(struct.pack("<IIII", start_epoch + sec, usec, len(raw), len(raw)))
            buf.extend(raw)
            total_bytes += 16 + len(raw)
            total_packets += 1
            ident += 1
            if len(buf) >= 1024 * 1024:
                f.write(buf)
                buf.clear()

        while total_bytes < target_bytes:
            call_idx += 1
            client = f"10.20.{(call_idx // 250) % 250}.{(call_idx % 250) + 1}"
            server = f"10.30.{(call_idx // 250) % 250}.{(call_idx % 250) + 1}"
            call_id = f"load-call-{call_idx:05d}@webshark.test"
            branch = f"z9hG4bK-{call_idx:05d}"
            channel = f"chan{call_idx:05d}@speechrecog"
            mrcp_sport = 30000 + (call_idx % 20000)
            rtp_sport = 40000 + ((call_idx * 2) % 20000)
            rtp_dport = 40002 + ((call_idx * 2) % 20000)
            ssrc = 0x10000000 + call_idx
            base_ms = (call_idx - 1) * 500

            offer_sdp = (
                f"v=0\r\no=client {call_idx} 1 IN IP4 {client}\r\ns=ASR\r\nc=IN IP4 {client}\r\nt=0 0\r\n"
                f"m=application 9 TCP/MRCPv2 1\r\na=setup:active\r\na=connection:new\r\na=resource:speechrecog\r\na=cmid:1\r\n"
                f"m=audio {rtp_sport} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\na=mid:1\r\n"
            )
            answer_sdp = (
                f"v=0\r\no=server {call_idx} 1 IN IP4 {server}\r\ns=ASR\r\nc=IN IP4 {server}\r\nt=0 0\r\n"
                f"m=application 1544 TCP/MRCPv2 1\r\na=setup:passive\r\na=connection:new\r\na=channel:{channel}\r\na=cmid:1\r\n"
                f"m=audio {rtp_dport} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=recvonly\r\na=mid:1\r\n"
            )

            # SIP INVITE -> 200 OK -> ACK
            write_pkt(base_ms, udp_packet(client, server, 5060, 5060, sip_msg(client, server, call_id, branch, f"INVITE sip:asr@{server} SIP/2.0", "1 INVITE", sdp=offer_sdp), ident))
            write_pkt(base_ms + 15, udp_packet(server, client, 5060, 5060, sip_msg(client, server, call_id, branch, "SIP/2.0 200 OK", "1 INVITE", response=True, sdp=answer_sdp), ident))
            write_pkt(base_ms + 25, udp_packet(client, server, 5060, 5060, sip_msg(client, server, call_id, branch, f"ACK sip:asr@{server} SIP/2.0", "1 ACK"), ident))

            # TCP handshake + MRCPv2 RECOGNIZE
            c_seq, s_seq = 100000 + call_idx * 10000, 200000 + call_idx * 10000
            write_pkt(base_ms + 30, tcp_packet(client, server, mrcp_sport, 1544, c_seq - 1, 0, 0x02, b"", ident))
            write_pkt(base_ms + 35, tcp_packet(server, client, 1544, mrcp_sport, s_seq - 1, c_seq, 0x12, b"", ident))
            write_pkt(base_ms + 40, tcp_packet(client, server, mrcp_sport, 1544, c_seq, s_seq, 0x10, b"", ident))

            rec_req = mrcp_msg(channel, "RECOGNIZE 1", ["Confidence-Threshold:0.8", "Content-Type:application/srgs+xml"], GRAMMAR)
            write_pkt(base_ms + 50, tcp_packet(client, server, mrcp_sport, 1544, c_seq, s_seq, 0x18, rec_req, ident))
            c_seq += len(rec_req)

            in_prog = mrcp_msg(channel, "1 200 IN-PROGRESS", [])
            write_pkt(base_ms + 65, tcp_packet(server, client, 1544, mrcp_sport, s_seq, c_seq, 0x18, in_prog, ident))
            s_seq += len(in_prog)

            soi = mrcp_msg(channel, "START-OF-INPUT 1 IN-PROGRESS", [])
            write_pkt(base_ms + 120, tcp_packet(server, client, 1544, mrcp_sport, s_seq, c_seq, 0x18, soi, ident))
            s_seq += len(soi)

            # RTP media stream
            for r in range(rtp_per_call):
                if total_bytes >= target_bytes:
                    break
                rtp = struct.pack("!BBHII", 0x80, 8, (1000 + r) & 0xFFFF, 160 * r, ssrc) + rtp_payload
                write_pkt(base_ms + 140 + r * 20, udp_packet(client, server, rtp_sport, rtp_dport, rtp, ident))

            # MRCPv2 COMPLETE + SIP BYE
            comp = mrcp_msg(channel, "RECOGNITION-COMPLETE 1 COMPLETE", ["Completion-Cause:000 success", "Content-Type:application/nlsml+xml"], RESULT)
            write_pkt(base_ms + 140 + rtp_per_call * 20, tcp_packet(server, client, 1544, mrcp_sport, s_seq, c_seq, 0x18, comp, ident))
            s_seq += len(comp)

            write_pkt(base_ms + 160 + rtp_per_call * 20, udp_packet(client, server, 5060, 5060, sip_msg(client, server, call_id, branch, f"BYE sip:asr@{server} SIP/2.0", "2 BYE"), ident))
            write_pkt(base_ms + 175 + rtp_per_call * 20, udp_packet(server, client, 5060, 5060, sip_msg(client, server, call_id, branch, "SIP/2.0 200 OK", "2 BYE", response=True), ident))

        if buf:
            f.write(buf)

    return total_packets, call_idx, output.stat().st_size


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=int, default=100)
    parser.add_argument("--output", type=Path, default=Path("artifacts/sip-rtp-mrcp-100m.pcap"))
    args = parser.parse_args()
    packets, calls, size_bytes = build_large_pcap(args.output, args.size_mb)
    print(f"Generated {args.output}: {size_bytes / (1024 * 1024):.2f} MiB ({size_bytes} bytes), {packets} packets across {calls} SIP+MRCPv2+RTP calls")
