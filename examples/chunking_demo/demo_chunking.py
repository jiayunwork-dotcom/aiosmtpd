#!/usr/bin/env python3
"""Terminal demo for CHUNKING / BINARYMIME (BDAT) support in aiosmtpd.

Run with the repository root on PYTHONPATH, e.g.::

    PYTHONPATH=. python3 examples/chunking_demo/demo_chunking.py

The script starts:

* a sink server that accepts CHUNKING and records messages;
* a plain (non-CHUNKING) sink server;
* a proxy that forwards chunked mail with BDAT.

It then demonstrates four guarantees on the wire:

1.  Dot lines / SMTP commands inside a BDAT body stay body-only
    (no SMTP smuggling); the received bytes are identical to the sent ones.
2.  RSET in the middle of a chunked transaction discards the partial message;
    a later message does not contain any of the discarded bytes.
3.  A message that exceeds the size limit gets 552 only after the whole chunk
    is read, and body bytes sent afterwards cannot be executed as commands.
4.  Proxying to a next hop that lacks CHUNKING/BINARYMIME fails with 554 and
    never sends the body; a supporting next hop receives the identical bytes
    via BDAT (and no X-Peer header).
"""

from __future__ import annotations

import socket
import sys

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Proxy
from aiosmtpd.testing.helpers import ReceivingHandler


HOST = "127.0.0.1"
SINK_PORT = 9101
LIMITED_PORT = 9111
PLAIN_PORT = 9102
PROXY_TO_PLAIN_PORT = 9103
PROXY_TO_CHUNK_PORT = 9104
RELAY_SINK_PORT = 9105


class ReplyReader:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = b""

    def read(self) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx >= 0:
                line, self._buf = self._buf[:idx], self._buf[idx + 2:]
                if len(line) >= 4 and line[3:4] == b" ":
                    return line + b"\r\n"
                continue
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("peer closed the connection")
            self._buf += chunk


class RawSMTP:
    def __init__(self, port: int) -> None:
        self.sock = socket.create_connection((HOST, port))
        self.reader = ReplyReader(self.sock)
        self.reader.read()  # greeting

    def close(self) -> None:
        self.sock.close()

    def cmd(self, text: bytes) -> bytes:
        self.sock.sendall(text + b"\r\n")
        return self.reader.read()

    def ehlo(self) -> bytes:
        return self.cmd(b"EHLO example.com")

    def begin(self) -> None:
        assert self.ehlo().startswith(b"250")
        assert self.cmd(
            b"MAIL FROM:<anne@example.com> BODY=BINARYMIME"
        ).startswith(b"250")
        assert self.cmd(b"RCPT TO:<bart@example.com>").startswith(b"250")

    def bdat(self, data: bytes, last: bool = False) -> bytes:
        suffix = b" LAST" if last else b""
        self.sock.sendall(
            b"BDAT " + str(len(data)).encode("ascii") + suffix + b"\r\n" + data
        )
        return self.reader.read()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)


def section(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def demo_body_isolation(handler: ReceivingHandler) -> None:
    section("1. Body isolation: a fake end-of-data / envelope stays body-only")
    smuggled = (
        b"Subject: demo\r\n\r\n"
        b"real body\n.\r\n"                       # classic end-of-data look-alike
        b"MAIL FROM:<attacker@evil.example>\r\n"  # would start a new mail in DATA
        b"RCPT TO:<victim@example.com>\r\n"
        b"DATA\r\nforged\r\n.\r\n"
    )
    raw = RawSMTP(SINK_PORT)
    raw.begin()
    # Arbitrary split: first 10 bytes, then the rest as LAST.
    print(f"-> sending {len(smuggled)} bytes in two BDAT chunks")
    print("   intermediate:", raw.bdat(smuggled[:10]).strip().decode())
    print("   LAST        :", raw.bdat(smuggled[10:], last=True).strip().decode())
    raw.cmd(b"NOOP")
    raw.close()
    received = handler.box[0].content
    print(f"   messages delivered: {len(handler.box)} (expected 1)")
    print(f"   bytes identical   : {received == smuggled}")
    print(f"   envelope flag     : smtp_chunking={handler.box[0].smtp_chunking}")
    assert len(handler.box) == 1
    assert received == smuggled


def demo_rset(handler: ReceivingHandler) -> None:
    section("2. RSET discards a partial chunked message")
    raw = RawSMTP(SINK_PORT)
    raw.begin()
    print("   intermediate:", raw.bdat(b"discard me").strip().decode())
    print("   NOOP mid-BDAT:", raw.cmd(b"NOOP").strip().decode(), "(503 expected)")
    print("   RSET         :", raw.cmd(b"RSET").strip().decode())
    raw.begin()
    print("   new LAST     :",
          raw.bdat(b"kept message", last=True).strip().decode())
    raw.close()
    print(f"   messages delivered so far: {len(handler.box)}")
    print(f"   last message content     : {handler.box[-1].content!r}")
    assert handler.box[-1].content == b"kept message"
    assert b"discard me" not in handler.box[-1].content


def demo_size_limit(limited_handler: ReceivingHandler) -> None:
    section("3. Size limit: 552 after reading the chunk; body is not commands")
    raw = RawSMTP(LIMITED_PORT)
    raw.begin()
    # The limit is 1024 bytes; announce 2000 in one LAST chunk.
    payload = b"RSET\r\nMAIL FROM:<evil@example>\r\n" + b"x" * (2000 - 40)
    raw.send(
        b"BDAT " + str(len(payload)).encode("ascii") + b" LAST\r\n" + payload
    )
    print("   oversized LAST:", raw.reader.read().strip().decode(),
          "(552 expected)")
    # A follow-up BDAT still drains its body, then 503 while waiting for RSET.
    print("   BDAT while waiting RSET:",
          raw.bdat(b"QUIT\r\n").strip().decode(), "(503 expected)")
    print("   RSET:", raw.cmd(b"RSET").strip().decode())
    print("   NOOP:", raw.cmd(b"NOOP").strip().decode(),
          "(250: the QUIT bytes were consumed, not executed)")
    raw.close()
    print(f"   messages delivered to limited handler: {len(limited_handler.box)}")
    assert limited_handler.box == []


def demo_proxy(
    relay_handler: ReceivingHandler, plain_handler: ReceivingHandler
) -> None:
    section("4. Proxy: extension check, identical bytes, no X-Peer")
    body = b"Subject: relay\r\n\r\ndot: .\r\nbare\nlf\r\n\x00\xffend"

    # 4a. Next hop without CHUNKING/BINARYMIME -> 554, nothing delivered.
    raw = RawSMTP(PROXY_TO_PLAIN_PORT)
    raw.begin()
    print("   proxy -> plain upstream, LAST:",
          raw.bdat(body, last=True).strip().decode(), "(554 expected)")
    raw.close()
    print(f"   plain upstream received messages: {len(plain_handler.box)} "
          "(expected 0)")
    assert plain_handler.box == []

    # 4b. Next hop with CHUNKING -> identical bytes via BDAT, no X-Peer.
    raw = RawSMTP(PROXY_TO_CHUNK_PORT)
    raw.begin()
    print("   proxy -> chunking upstream:",
          raw.bdat(body, last=True).strip().decode(), "(250 expected)")
    raw.close()
    delivered = relay_handler.box[0].content
    print(f"   bytes identical : {delivered == body}")
    print(f"   no X-Peer header: {b'X-Peer' not in delivered}")
    print(f"   chunked identity: smtp_chunking="
          f"{relay_handler.box[0].smtp_chunking}")
    assert delivered == body
    assert b"X-Peer" not in delivered


def main() -> int:
    sink = Controller(
        ReceivingHandler(), hostname=HOST, port=SINK_PORT,
        enable_CHUNKING=True, decode_data=False,
    )
    limited = Controller(
        ReceivingHandler(), hostname=HOST, port=LIMITED_PORT,
        enable_CHUNKING=True, decode_data=False, data_size_limit=1024,
    )
    plain = Controller(
        ReceivingHandler(), hostname=HOST, port=PLAIN_PORT,
        enable_CHUNKING=False,
    )
    relay_sink = Controller(
        ReceivingHandler(), hostname=HOST, port=RELAY_SINK_PORT,
        enable_CHUNKING=True, decode_data=False,
    )
    proxy_to_plain = Controller(
        Proxy(HOST, PLAIN_PORT), hostname=HOST, port=PROXY_TO_PLAIN_PORT,
        enable_CHUNKING=True, decode_data=False,
    )
    proxy_to_chunk = Controller(
        Proxy(HOST, RELAY_SINK_PORT), hostname=HOST, port=PROXY_TO_CHUNK_PORT,
        enable_CHUNKING=True, decode_data=False,
    )
    controllers = [
        sink, limited, plain, relay_sink, proxy_to_plain, proxy_to_chunk
    ]
    try:
        for controller in controllers:
            controller.start()
        demo_body_isolation(sink.handler)
        demo_rset(sink.handler)
        demo_size_limit(limited.handler)
        demo_proxy(relay_sink.handler, plain.handler)
    finally:
        for controller in controllers:
            controller.stop()
    section("All demo assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
