# Copyright 2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the optional CHUNKING / BINARYMIME (BDAT) support."""

import socket
import tracemalloc
from typing import Any, Generator, List

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Proxy, Sink
from aiosmtpd.smtp import BDAT_READ_SEGMENT, SMTP as Server
from aiosmtpd.testing.helpers import ReceivingHandler, send_recv

from .conftest import Global, controller_data, handler_data


# region #### Raw BDAT client #################################################


class RawSMTPClient:
    """
    Minimal line-oriented SMTP client that also knows how to frame BDAT
    chunks.  Using raw sockets (instead of smtplib, which gained ``bdata()``
    only in Python 3.12) lets us send malformed frames and interleave bytes
    exactly the way a (possibly hostile) peer would.
    """

    def __init__(self, host: str, port: int):
        self.sock = socket.create_connection((host, port))
        self._buf = b""

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "RawSMTPClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def reply(self) -> bytes:
        """Read one complete (possibly multi-line) SMTP reply."""
        while True:
            idx = self._buf.find(b"\r\n")
            if idx >= 0:
                line, self._buf = self._buf[:idx], self._buf[idx + 2:]
                if len(line) >= 4 and line[3:4] == b" ":
                    return line + b"\r\n"
                continue
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed by peer")
            self._buf += chunk

    def command(self, text: bytes) -> bytes:
        self.sock.sendall(text + b"\r\n")
        return self.reply()

    def ehlo(self, host: str = "example.com") -> bytes:
        return self.command(b"EHLO " + host.encode())

    def helo(self, host: str = "example.com") -> bytes:
        return self.command(b"HELO " + host.encode())

    def mail(self, args: str = "FROM:<anne@example.com>") -> bytes:
        return self.command(b"MAIL " + args.encode())

    def rcpt(self, args: str = "TO:<bart@example.com>") -> bytes:
        return self.command(b"RCPT " + args.encode())

    def rset(self) -> bytes:
        return self.command(b"RSET")

    def noop(self) -> bytes:
        return self.command(b"NOOP")

    def quit(self) -> bytes:
        return self.command(b"QUIT")

    def bdat_raw(self, frame: bytes) -> bytes:
        """Send a fully-formed BDAT frame (command line + body) verbatim."""
        self.sock.sendall(frame)
        return self.reply()

    def bdat(self, data: bytes, last: bool = False) -> bytes:
        suffix = b" LAST" if last else b""
        self.sock.sendall(
            b"BDAT " + str(len(data)).encode("ascii") + suffix + b"\r\n" + data
        )
        return self.reply()

    def bdat_pipeline(
        self, frames: List[bytes], expected_replies: int
    ) -> List[bytes]:
        """Send several frames at once (arbitrary TCP segmentation)."""
        self.sock.sendall(b"".join(frames))
        return [self.reply() for _ in range(expected_replies)]

    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)


def bdat_frame(data: bytes, last: bool = False) -> bytes:
    suffix = b" LAST" if last else b""
    return b"BDAT " + str(len(data)).encode("ascii") + suffix + b"\r\n" + data


def begin_binary_envelope(client: RawSMTPClient) -> None:
    assert client.ehlo().startswith(b"250")
    assert client.mail("FROM:<anne@example.com> BODY=BINARYMIME").startswith(
        b"250"
    )
    assert client.rcpt().startswith(b"250")


# endregion


# region #### Construction & EHLO #############################################


class TestChunkingConfig:
    def test_decode_data_conflict(self) -> None:
        with pytest.raises(ValueError):
            Server(Sink(), enable_CHUNKING=True, decode_data=True)

    @controller_data(enable_CHUNKING=True)
    def test_ehlo_advertises_extensions(
        self, plain_controller, client
    ) -> None:
        code, msg = client.ehlo("example.com")
        assert code == 250
        advertised = msg.decode("ascii")
        assert "CHUNKING" in advertised
        assert "BINARYMIME" in advertised

    def test_disabled_by_default(self, plain_controller, client) -> None:
        code, msg = client.ehlo("example.com")
        assert code == 250
        advertised = msg.decode("ascii")
        assert "CHUNKING" not in advertised
        assert "BINARYMIME" not in advertised
        # Unknown command, not a registered one.
        with socket.socket() as sock:
            sock.connect(
                (plain_controller.hostname, plain_controller.port)
            )
            send_recv(sock, b"EHLO example.com")
            rslt = send_recv(sock, b"BDAT 5")
            assert rslt.startswith(b'500 Error: command "BDAT" not recognized')

    @controller_data(enable_CHUNKING=True)
    def test_help_hides_and_shows_bdat(
        self, plain_controller, client
    ) -> None:
        client.ehlo("example.com")
        code, msg = client.docmd("HELP")
        assert code == 250
        assert b"BDAT" in msg

    def test_help_hides_bdat_when_disabled(
        self, plain_controller, client
    ) -> None:
        client.ehlo("example.com")
        code, msg = client.docmd("HELP")
        assert code == 250
        assert b"BDAT" not in msg

    @controller_data(enable_CHUNKING=True)
    def test_mail_accepts_binarymime(
        self, plain_controller, client
    ) -> None:
        client.ehlo("example.com")
        code, msg = client.docmd(
            "MAIL", "FROM:<anne@example.com> BODY=BINARYMIME"
        )
        assert code == 250

    @controller_data(enable_CHUNKING=True)
    def test_data_refused_for_binarymime(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.command(b"DATA").startswith(b"503")

    def test_mail_rejects_binarymime_when_disabled(
        self, plain_controller, client
    ) -> None:
        client.ehlo("example.com")
        code, msg = client.docmd(
            "MAIL", "FROM:<anne@example.com> BODY=BINARYMIME"
        )
        assert code == 501


# endregion


# region #### Command sequencing & syntax #####################################


@controller_data(enable_CHUNKING=True)
@handler_data(class_=ReceivingHandler)
class TestChunkingCommands:
    def test_bdat_without_envelope_is_503_and_discards_body(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            c.ehlo()
            # The body looks like a command, but it must be swallowed.
            rslt = c.bdat(b"MAIL FROM:<evil@example.com>\r\n")
            assert rslt.startswith(b"503")
            # A fresh, legal command still works -> body never parsed.
            assert c.noop().startswith(b"250")

    def test_bdat_after_helo_only_is_503(self, plain_controller) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            c.helo()
            rslt = c.bdat(b"abc")
            assert rslt.startswith(b"503")

    def test_non_bdat_command_mid_transaction_is_503(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"hello").startswith(b"250")
            for bad in (b"NOOP", b"EHLO x", b"MAIL FROM:<x@y.z>",
                        b"RCPT TO:<x@y.z>", b"DATA", b"VRFY <x@y.z>"):
                assert c.command(bad).startswith(b"503"), bad
            # The already-received content is retained and LAST still works.
            assert c.bdat(b" world", last=True).startswith(b"250")
            handler = plain_controller.handler
            assert isinstance(handler, ReceivingHandler)
            assert handler.box[0].content == b"hello world"

    def test_rset_discards_partial_message(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            c.bdat(b"partial")
            assert c.rset().startswith(b"250")
            # New transaction from scratch; old bytes must not appear.
            begin_binary_envelope(c)
            body = b"fresh content"
            assert c.bdat(body, last=True).startswith(b"250")
            handler = plain_controller.handler
            assert isinstance(handler, ReceivingHandler)
            assert len(handler.box) == 1
            assert handler.box[0].content == body

    def test_quit_mid_transaction_closes_without_delivery(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"partial").startswith(b"250")
            assert c.quit().startswith(b"221")
            with pytest.raises(EOFError):
                c.reply()
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box == []

    @pytest.mark.parametrize(
        "frame",
        [
            b"BDAT\r\n",
            b"BDAT xyz\r\n",
            b"BDAT -5\r\n",
            b"BDAT 5 FOO\r\nabcde",
            b"BDAT 5.5\r\nabcde",
            b"BDAT 5 LAST extra\r\nabcde",
        ],
    )
    def test_bad_length_syntax_is_501_and_closes(
        self, plain_controller, frame
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            c.send_raw(frame)
            rslt = c.reply()
            assert rslt.startswith(b"501")
            # Server must have dropped the connection.
            with pytest.raises(EOFError):
                c.reply()

    def test_half_sent_chunk_does_not_deliver(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            c.send_raw(b"BDAT 10\r\nonly5")
            # Close without sending the rest and without LAST.
            c.close()
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box == []

    def test_second_last_rejected_after_rset_state(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"one", last=True).startswith(b"250")
            # Post-LAST the transaction reset: a new envelope is required.
            rslt = c.bdat(b"orphan")
            assert rslt.startswith(b"503")


# endregion


# region #### Byte-fidelity delivery ##########################################


@controller_data(enable_CHUNKING=True)
@handler_data(class_=ReceivingHandler)
class TestChunkingDelivery:
    @pytest.mark.parametrize(
        "split_at",
        [1, 2, 3, 7, 16, 64, 1000],
    )
    def test_content_is_byte_identical_regardless_of_splits(
        self, plain_controller, split_at
    ) -> None:
        body = (
            b"From: anne@example.com\r\n"
            b"Subject: dot and binary\r\n"
            b"\r\n"
            b"line one\n"
            b".\r\n"            # smuggler-style lone dot
            b"..doubled\r\n"
            b"\n.\n"             # bare-LF end-of-data look-alike
            b"\x00\x01\xff\xfe"  # arbitrary octets
            b"\r\ntail"
        )
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            offset = 0
            while offset < len(body):
                piece = body[offset:offset + split_at]
                offset += split_at
                last = offset >= len(body)
                assert c.bdat(piece, last=last).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        envelope = handler.box[0]
        assert envelope.content == body
        assert envelope.original_content == body
        assert envelope.smtp_chunking is True

    def test_pipelined_chunks_give_same_result(
        self, plain_controller
    ) -> None:
        body = b"a" * 10000 + b"\r\n.\r\n" + b"b" * 10000
        pieces = [body[i:i + 4096] for i in range(0, len(body), 4096)]
        frames: List[bytes] = []
        for index, piece in enumerate(pieces):
            frames.append(
                bdat_frame(piece, last=index == len(pieces) - 1)
            )
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            replies = c.bdat_pipeline(frames, len(frames))
            assert all(r.startswith(b"250") for r in replies)
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box[0].content == body

    def test_zero_length_last_is_valid(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"", last=True).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box[0].content == b""

    def test_zero_length_intermediate_chunk(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"").startswith(b"250")
            assert c.bdat(b"abc", last=True).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box[0].content == b"abc"

    def test_messages_on_one_connection_are_isolated(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"first", last=True).startswith(b"250")
            begin_binary_envelope(c)
            assert c.bdat(b"second", last=True).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert [e.content for e in handler.box] == [b"first", b"second"]
        assert all(e.smtp_chunking for e in handler.box)

    def test_handler_failure_does_not_poison_next_message(
        self, get_controller
    ) -> None:
        class FlakyHandler(ReceivingHandler):
            async def handle_DATA(self, server, session, envelope):
                if envelope.content == b"boom":
                    raise RuntimeError("handler blew up")
                return await super().handle_DATA(server, session, envelope)

        controller = get_controller(
            FlakyHandler(), enable_CHUNKING=True
        )
        controller.start()
        try:
            with RawSMTPClient(controller.hostname, controller.port) as c:
                c.reply()
                begin_binary_envelope(c)
                assert c.bdat(b"boom", last=True).startswith(b"500")
                # The failed message must reset the transaction; a new one
                # on the same connection works and is delivered independently.
                begin_binary_envelope(c)
                assert c.bdat(b"fine", last=True).startswith(b"250")
            handler = controller.handler
            assert isinstance(handler, ReceivingHandler)
            assert [e.content for e in handler.box] == [b"fine"]
        finally:
            controller.stop()

    def test_command_pipelined_after_body_is_still_a_command(
        self, plain_controller
    ) -> None:
        # The whole dialog goes out in one TCP segment.  A command line
        # following a BDAT body must remain a command (not body), proving the
        # length framing wins over any byte content.
        body = b"body\r\n.\r\nMAIL FROM:<fake@evil.example>\r\n"
        blob = (
            b"EHLO example.com\r\n"
            b"MAIL FROM:<anne@example.com> BODY=BINARYMIME\r\n"
            b"RCPT TO:<bart@example.com>\r\n"
            + bdat_frame(body, last=True)
            + b"NOOP\r\n"
            + b"RSET\r\n"
        )
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            c.send_raw(blob)
            replies = [c.reply() for _ in range(6)]
        assert replies[-2].startswith(b"250")  # NOOP executed normally
        assert replies[-1].startswith(b"250")  # RSET executed normally
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert len(handler.box) == 1
        assert handler.box[0].content == body


# endregion


# region #### Smuggling #######################################################


@controller_data(enable_CHUNKING=True, data_size_limit=1024)
@handler_data(class_=ReceivingHandler)
class TestChunkingSmuggling:
    def test_dot_lines_inside_bdat_are_body_only(
        self, plain_controller
    ) -> None:
        # The classic SMTP smuggling payload: a fake end-of-data sequence
        # followed by what would be a second envelope.  Inside BDAT every
        # byte is body, so no second message can ever be executed.
        smuggled = (
            b"Subject: innocent\r\n\r\n"
            b"body\n.\r\n"
            b"MAIL FROM:<attacker@evil.example>\r\n"
            b"RCPT TO:<victim@example.com>\r\n"
            b"DATA\r\n"
            b"forged body\r\n.\r\n"
        )
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(smuggled, last=True).startswith(b"250")
            # The connection is still in normal command state.
            assert c.noop().startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert len(handler.box) == 1
        assert handler.box[0].content == smuggled

    def test_command_looking_bytes_after_552_are_discarded(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            evil = b"RSET\r\nMAIL FROM:<attacker@evil.example>\r\n"
            # 1100 bytes > the 1024 limit, announced in one LAST chunk.
            padding = 1100 - len(evil)
            frame = (
                b"BDAT " + str(len(evil) + padding).encode("ascii")
                + b" LAST\r\n" + evil + b"x" * padding
            )
            c.send_raw(frame)
            assert c.reply().startswith(b"552")
            # Waiting for RSET: a framed BDAT is length-drained then 503.
            payload = b"QUIT\r\n"  # looks like a command
            rslt = c.bdat(payload)
            assert rslt.startswith(b"503")
            # And the payload was consumed, not executed.
            assert c.rset().startswith(b"250")
            assert c.noop().startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box == []


# endregion


# region #### Size limits & memory ############################################


@controller_data(enable_CHUNKING=True, data_size_limit=1024)
@handler_data(class_=ReceivingHandler)
class TestChunkingLimits:
    def test_over_limit_waits_until_chunk_consumed_then_552(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"x" * 1000).startswith(b"250")
            # This chunk crosses the limit only when added to the first.
            c.send_raw(bdat_frame(b"y" * 100, last=True))
            assert c.reply().startswith(b"552")
            # Waiting for RSET.
            assert c.bdat(b"zz").startswith(b"503")
            assert c.rset().startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box == []

    def test_exactly_at_limit_is_accepted(
        self, plain_controller
    ) -> None:
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            assert c.bdat(b"z" * 1024, last=True).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert len(handler.box[0].content) == 1024

    def test_huge_over_limit_chunk_uses_bounded_memory(
        self, plain_controller
    ) -> None:
        # 1 MiB limit, a single 64 MiB over-limit chunk fed in 16 KiB pieces.
        limit = 2**20
        total = 2**26
        assert total > limit
        assert BDAT_READ_SEGMENT == 2**14
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as c:
            c.reply()
            begin_binary_envelope(c)
            frame = (
                b"BDAT " + str(total).encode("ascii") + b" LAST\r\n"
            )
            c.send_raw(frame)
            # Input is constructed before measurement starts (per requirement).
            piece = b"p" * BDAT_READ_SEGMENT
            remaining = total
            tracemalloc.start()
            try:
                while remaining > 0:
                    n = min(BDAT_READ_SEGMENT, remaining)
                    c.send_raw(piece if n == len(piece) else piece[:n])
                    remaining -= n
                rslt = c.reply()
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            assert rslt.startswith(b"552")
            # Receive-side incremental peak must stay well under 8 MiB.
            assert peak <= 8 * 2**20, peak
            assert c.rset().startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert handler.box == []

    def test_aborted_transaction_does_not_poison_other_connection(
        self, plain_controller
    ) -> None:
        # First connection goes over-limit and stays waiting for RSET.
        with RawSMTPClient(
            plain_controller.hostname, plain_controller.port
        ) as stuck:
            stuck.reply()
            begin_binary_envelope(stuck)
            stuck.send_raw(bdat_frame(b"x" * 2000, last=True))
            assert stuck.reply().startswith(b"552")
            # A second, independent connection is unaffected.
            with RawSMTPClient(
                plain_controller.hostname, plain_controller.port
            ) as other:
                other.reply()
                begin_binary_envelope(other)
                assert other.bdat(b"good", last=True).startswith(b"250")
        handler = plain_controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert [e.content for e in handler.box] == [b"good"]


# endregion


# region #### Proxy forwarding ################################################


class UpstreamRejectHandler(Sink):
    """Rejects every message at the DATA/BDAT-LAST handoff with 550."""

    async def handle_DATA(  # type: ignore[override]
        self, server: Server, session, envelope
    ) -> str:
        return "550 5.7.1 Relaying denied"


class DropHandler(Sink):
    """Closes the transport while handling the message (network break)."""

    async def handle_DATA(  # type: ignore[override]
        self, server: Server, session, envelope
    ) -> str:
        assert server.transport is not None
        server.transport.close()
        return "250 OK"


@pytest.fixture
def chunking_upstream(get_controller) -> Generator[Controller, None, None]:
    controller = get_controller(
        ReceivingHandler(), port=9031, enable_CHUNKING=True
    )
    controller.start()
    yield controller
    controller.stop()


@pytest.fixture
def plain_upstream(get_controller) -> Generator[Controller, None, None]:
    controller = get_controller(ReceivingHandler(), port=9032)
    controller.start()
    yield controller
    controller.stop()


@pytest.fixture
def rejecting_upstream(get_controller) -> Generator[Controller, None, None]:
    controller = get_controller(
        UpstreamRejectHandler(), port=9033, enable_CHUNKING=True
    )
    controller.start()
    yield controller
    controller.stop()


@pytest.fixture
def dropping_upstream(get_controller) -> Generator[Controller, None, None]:
    controller = get_controller(
        DropHandler(), port=9034, enable_CHUNKING=True
    )
    controller.start()
    yield controller
    controller.stop()


def _proxy_controller(
    get_controller, upstream: Controller
) -> Controller:
    proxy = Proxy(upstream.hostname, upstream.port)
    controller = get_controller(
        proxy, enable_CHUNKING=True, decode_data=False
    )
    controller.start()
    Global.set_addr_from(controller)
    return controller


class TestChunkingProxy:
    def test_relays_identical_bytes_with_bdat(
        self, get_controller, chunking_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, chunking_upstream
        )
        try:
            body = (
                b"Subject: relay\r\n\r\n"
                b"dot: .\r\nbare\nlf\r\n\x00\xffend"
            )
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                begin_binary_envelope(c)
                assert c.bdat(body[:7]).startswith(b"250")
                assert c.bdat(body[7:], last=True).startswith(b"250")
            upstream_handler = chunking_upstream.handler
            assert isinstance(upstream_handler, ReceivingHandler)
            delivered = upstream_handler.box[0]
            assert delivered.content == body
            assert delivered.smtp_chunking is True
            # No X-Peer insertion for the chunked path.
            assert b"X-Peer" not in delivered.content
        finally:
            proxy_controller.stop()

    def test_missing_extensions_554_and_no_body_sent(
        self, get_controller, plain_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, plain_upstream
        )
        try:
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                begin_binary_envelope(c)
                assert c.bdat(b"never relayed", last=True).startswith(
                    b"554"
                )
            upstream_handler = plain_upstream.handler
            assert isinstance(upstream_handler, ReceivingHandler)
            assert upstream_handler.box == []
        finally:
            proxy_controller.stop()

    def test_final_chunk_rejection_propagated(
        self, get_controller, rejecting_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, rejecting_upstream
        )
        try:
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                begin_binary_envelope(c)
                assert c.bdat(b"part").startswith(b"250")
                rslt = c.bdat(b"rest", last=True)
                assert rslt.startswith(b"550")
                assert b"Relaying denied" in rslt
        finally:
            proxy_controller.stop()

    def test_network_break_returns_451(
        self, get_controller, dropping_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, dropping_upstream
        )
        try:
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                begin_binary_envelope(c)
                rslt = c.bdat(b"will be dropped", last=True)
                assert rslt.startswith(b"451")
        finally:
            proxy_controller.stop()

    def test_failure_does_not_poison_next_connection(
        self, get_controller, rejecting_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, rejecting_upstream
        )
        try:
            # First connection fails.
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                begin_binary_envelope(c)
                assert c.bdat(b"bad", last=True).startswith(b"550")
            # A brand new connection behaves independently.
            with RawSMTPClient(
                proxy_controller.hostname, proxy_controller.port
            ) as c:
                c.reply()
                assert c.ehlo().startswith(b"250")
                assert c.noop().startswith(b"250")
        finally:
            proxy_controller.stop()

    def test_classic_data_path_unchanged_alongside_chunking(
        self, get_controller, chunking_upstream
    ) -> None:
        proxy_controller = _proxy_controller(
            get_controller, chunking_upstream
        )
        try:
            import smtplib

            with smtplib.SMTP(
                proxy_controller.hostname, proxy_controller.port
            ) as smtp:
                smtp.ehlo()
                smtp.sendmail(
                    "anne@example.com",
                    ["bart@example.com"],
                    b"Subject: classic\r\n\r\nhello\r\n",
                )
            upstream_handler = chunking_upstream.handler
            assert isinstance(upstream_handler, ReceivingHandler)
            # Legacy path still inserts X-Peer and uses DATA semantics.
            assert b"X-Peer" in upstream_handler.box[0].content
            assert upstream_handler.box[0].smtp_chunking is False
        finally:
            proxy_controller.stop()


# endregion
