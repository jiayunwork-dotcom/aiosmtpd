# Copyright 2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the ``redact_mail_trace`` switch."""

import logging
import smtplib
import socket
from typing import Any, Generator, List

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Proxy, Sink
from aiosmtpd.smtp import SMTP as Server
from aiosmtpd.testing.helpers import ReceivingHandler

from .conftest import Global
from .test_chunking import RawSMTPClient, begin_binary_envelope


SENDER = "anne@secret.example"
RECIPIENT = "bart@secret.example"
# Distinctive substrings that must never reach a redacted log, in several
# encodings/positions so a single scrubbing bypass cannot hide them.
SECRET_TOKENS = (
    "bart@secret.example",
    "anne@secret.example",
    "X-Client-Secret",
    "super-secret-body",
    "relay-denied-token",
    "custom-status secret-text",
)
BODY = (
    b"From: Anne Person <anne@secret.example>\r\n"
    b"To: Bart Person <bart@secret.example>\r\n"
    b"Subject: X-Client-Secret\r\n"
    b"\r\n"
    b"super-secret-body line one\r\n"
    b"line two\r\n"
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _records_blob(caplog: pytest.LogCaptureFixture) -> str:
    """Everything a log listener could possibly observe, concatenated."""
    chunks: List[str] = []
    for record in caplog.records:
        chunks.append(record.getMessage())
        chunks.append(repr(record.args))
        chunks.append(repr(record.exc_info))
        chunks.append(repr(getattr(record, "exc_text", None)))
        chunks.append(repr(record.__dict__.get("__notes__")))
        if record.exc_info:
            import traceback
            chunks.append(
                "".join(traceback.format_exception(*record.exc_info))
            )
    return "\n".join(chunks)


def _assert_no_secret_leak(caplog: pytest.LogCaptureFixture) -> None:
    blob = _records_blob(caplog)
    for token in SECRET_TOKENS:
        assert token not in blob, f"sensitive token leaked: {token!r}"


def _event_records(
    caplog: pytest.LogCaptureFixture, event: str
) -> List[logging.LogRecord]:
    return [
        record
        for record in caplog.records
        if getattr(record, "smtp_event", None) == event
    ]


def _start(handler: Any, **kwargs: Any) -> Controller:
    controller = Controller(
        handler, hostname="127.0.0.1", port=_free_port(), **kwargs
    )
    controller.start()
    Global.set_addr_from(controller)
    return controller


# region #### Construction & default ##########################################


class TestRedactionConfig:
    def test_defaults_to_disabled(self) -> None:
        server = Server(Sink())
        assert server.redact_mail_trace is False

    def test_enabled_flag_stored(self) -> None:
        server = Server(Sink(), redact_mail_trace=True)
        assert server.redact_mail_trace is True

    def test_controller_forwards_keyword(self) -> None:
        controller = _start(Sink(), redact_mail_trace=True)
        try:
            assert controller.smtpd is not None
            assert controller.smtpd.redact_mail_trace is True
        finally:
            controller.stop()

    def test_controller_default_keeps_logging_verbose(self, caplog) -> None:
        # With the switch off (the default) the library logs exactly as before.
        caplog.set_level(logging.DEBUG, logger="mail.log")
        controller = _start(Sink())
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.helo("example.com")
                client.sendmail(SENDER, [RECIPIENT], BODY)
        finally:
            controller.stop()
        blob = _records_blob(caplog)
        # Verbose, un-redacted logs still contain the address and content.
        assert RECIPIENT in blob
        assert "super-secret-body" in blob
        # No structured outcome records when the switch is off.
        assert _event_records(caplog, "message_result") == []


# endregion


# region #### DATA path #######################################################


class TestDataRedaction:
    def test_data_delivery_redacts_and_records_result(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        caplog.set_level(logging.DEBUG, logger="mail.debug")
        handler = ReceivingHandler()
        controller = _start(handler, redact_mail_trace=True)
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.ehlo("example.com")
                code, _ = client.docmd(
                    "MAIL", f"FROM:<{SENDER}> SIZE={len(BODY)}"
                )
                assert code == 250
                code, _ = client.rcpt(RECIPIENT)
                assert code == 250
                code, _ = client.data(BODY)
                assert code == 250
        finally:
            controller.stop()

        _assert_no_secret_leak(caplog)
        # The handler still received the real, untouched message.
        envelope = handler.box[0]
        assert envelope.content == BODY
        assert envelope.rcpt_tos == [RECIPIENT]
        events = _event_records(caplog, "message_result")
        assert len(events) == 1
        record = events[0]
        assert record.name == "mail.log"
        assert record.smtp_bytes == len(BODY)
        assert record.smtp_code == 250

    def test_command_names_bytes_and_codes_remain(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        controller = _start(Sink(), redact_mail_trace=True)
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.ehlo("example.com")
                client.sendmail(SENDER, [RECIPIENT], BODY)
        finally:
            controller.stop()
        rendered = [r.getMessage() for r in caplog.records]
        # Recognised command verb is still diagnosable ...
        assert any("MAIL" in line for line in rendered)
        assert any("RCPT" in line for line in rendered)
        assert any("DATA" in line for line in rendered)
        # ... and a numeric reply code survives, while the full response text
        # (which can carry parameters) does not.
        code_attrs = [
            r.smtp_code
            for r in caplog.records
            if hasattr(r, "smtp_code") and r.smtp_code is not None
        ]
        assert 250 in code_attrs
        _assert_no_secret_leak(caplog)

    def test_handler_failure_records_500_without_text_leak(
        self, caplog
    ) -> None:
        class BoomHandler:
            async def handle_DATA(self, server, session, envelope):
                raise RuntimeError("boom " + envelope.mail_from)

        caplog.set_level(logging.DEBUG, logger="mail.log")
        controller = _start(BoomHandler(), redact_mail_trace=True)
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.ehlo("example.com")
                with pytest.raises(smtplib.SMTPDataError) as excinfo:
                    client.sendmail(SENDER, [RECIPIENT], BODY)
                assert excinfo.value.smtp_code == 500
        finally:
            controller.stop()
        _assert_no_secret_leak(caplog)
        events = _event_records(caplog, "message_result")
        assert len(events) == 1
        assert events[0].smtp_code == 500
        assert events[0].smtp_bytes == len(BODY)

    def test_custom_handle_exception_code_is_recorded(
        self, caplog
    ) -> None:
        class CustomBoom:
            async def handle_DATA(self, server, session, envelope):
                raise RuntimeError("boom " + envelope.mail_from)

            async def handle_exception(self, error):
                # A handler is free to choose its own final reply code.
                return "599 custom-status secret-text"

        caplog.set_level(logging.DEBUG, logger="mail.log")
        controller = _start(CustomBoom(), redact_mail_trace=True)
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.ehlo("example.com")
                with pytest.raises(smtplib.SMTPDataError) as excinfo:
                    client.sendmail(SENDER, [RECIPIENT], BODY)
                assert excinfo.value.smtp_code == 599
        finally:
            controller.stop()
        _assert_no_secret_leak(caplog)
        # The custom reply text itself must not appear; only its numeric code.
        assert "custom-status secret-text" not in _records_blob(caplog)
        events = _event_records(caplog, "message_result")
        assert len(events) == 1
        assert events[0].smtp_code == 599

    def test_half_data_disconnect_is_not_delivery(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = ReceivingHandler()
        controller = _start(handler, redact_mail_trace=True)
        try:
            with RawSMTPClient(
                controller.hostname, controller.port
            ) as raw:
                raw.reply()
                assert raw.ehlo().startswith(b"250")
                assert raw.mail(f"FROM:<{SENDER}>").startswith(b"250")
                assert raw.rcpt(f"TO:<{RECIPIENT}>").startswith(b"250")
                assert raw.command(b"DATA").startswith(b"354")
                # Send part of a body then drop the TCP connection.
                raw.send_raw(b"partial " + BODY[:20])
                raw.close()
        finally:
            controller.stop()
        assert handler.box == []
        assert _event_records(caplog, "message_result") == []
        _assert_no_secret_leak(caplog)

    def test_rset_clears_without_delivery_record(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = ReceivingHandler()
        controller = _start(
            handler, redact_mail_trace=True, enable_CHUNKING=True
        )
        try:
            with RawSMTPClient(
                controller.hostname, controller.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                assert raw.bdat(b"partial").startswith(b"250")
                assert raw.rset().startswith(b"250")
                # A subsequent, complete message on the same connection works
                # and is the only one reported as delivered.
                begin_binary_envelope(raw)
                assert raw.bdat(BODY, last=True).startswith(b"250")
        finally:
            controller.stop()
        assert len(handler.box) == 1
        events = _event_records(caplog, "message_result")
        assert len(events) == 1
        assert events[0].smtp_bytes == len(BODY)
        _assert_no_secret_leak(caplog)

    def test_two_messages_one_connection_are_independent(
        self, caplog
    ) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = ReceivingHandler()
        controller = _start(handler, redact_mail_trace=True)
        try:
            with smtplib.SMTP(
                controller.hostname, controller.port
            ) as client:
                client.ehlo("example.com")
                client.sendmail(SENDER, [RECIPIENT], BODY)
                second = BODY + b"extra\r\n"
                client.sendmail(SENDER, [RECIPIENT], second)
        finally:
            controller.stop()
        events = _event_records(caplog, "message_result")
        assert [r.smtp_bytes for r in events] == [
            len(BODY), len(BODY) + len(b"extra\r\n")
        ]
        assert all(r.smtp_code == 250 for r in events)
        _assert_no_secret_leak(caplog)


# endregion


# region #### BDAT / chunking path ############################################


class TestBdatRedaction:
    def test_bdat_last_redacts_and_records_result(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        caplog.set_level(logging.DEBUG, logger="mail.debug")
        handler = ReceivingHandler()
        controller = _start(
            handler, redact_mail_trace=True, enable_CHUNKING=True
        )
        try:
            with RawSMTPClient(
                controller.hostname, controller.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                assert raw.bdat(BODY[:30]).startswith(b"250")
                assert raw.bdat(BODY[30:], last=True).startswith(b"250")
        finally:
            controller.stop()
        _assert_no_secret_leak(caplog)
        assert handler.box[0].content == BODY
        events = _event_records(caplog, "message_result")
        assert len(events) == 1
        assert events[0].smtp_bytes == len(BODY)
        assert events[0].smtp_code == 250

    def test_half_bdat_disconnect_is_not_delivery(self, caplog) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = ReceivingHandler()
        controller = _start(
            handler, redact_mail_trace=True, enable_CHUNKING=True
        )
        try:
            with RawSMTPClient(
                controller.hostname, controller.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                raw.send_raw(b"BDAT 100\r\nonly5")
                raw.close()
        finally:
            controller.stop()
        assert handler.box == []
        assert _event_records(caplog, "message_result") == []
        _assert_no_secret_leak(caplog)

    def test_bdat_handler_failure_isolated(self, caplog) -> None:
        class FlakyHandler(ReceivingHandler):
            async def handle_DATA(self, server, session, envelope):
                if envelope.content == b"boom":
                    raise RuntimeError("boom " + envelope.mail_from)
                return await super().handle_DATA(
                    server, session, envelope
                )

        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = FlakyHandler()
        controller = _start(
            handler, redact_mail_trace=True, enable_CHUNKING=True
        )
        try:
            with RawSMTPClient(
                controller.hostname, controller.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                assert raw.bdat(b"boom", last=True).startswith(b"500")
                begin_binary_envelope(raw)
                assert raw.bdat(b"fine", last=True).startswith(b"250")
        finally:
            controller.stop()
        _assert_no_secret_leak(caplog)
        events = _event_records(caplog, "message_result")
        assert [r.smtp_code for r in events] == [500, 250]
        assert [r.smtp_bytes for r in events] == [
            len(b"boom"), len(b"fine")
        ]
        assert [e.content for e in handler.box] == [b"fine"]


# endregion


# region #### Proxy relay paths ###############################################


class _UpstreamReject(ReceivingHandler):
    async def handle_DATA(self, server, session, envelope):  # type: ignore
        return "550 5.7.1 relay-denied-token"


class TestProxyRedaction:
    @pytest.fixture
    def _upstream(self) -> Generator[Controller, None, None]:
        controller = _start(
            ReceivingHandler(),
            enable_CHUNKING=True,
            redact_mail_trace=True,
        )
        yield controller
        controller.stop()

    @pytest.fixture
    def _rejecting_upstream(self) -> Generator[Controller, None, None]:
        controller = _start(
            _UpstreamReject(),
            enable_CHUNKING=True,
            redact_mail_trace=True,
        )
        yield controller
        controller.stop()

    def _proxy(self, upstream: Controller) -> Controller:
        return _start(
            Proxy(upstream.hostname, upstream.port),
            enable_CHUNKING=True,
            decode_data=False,
            redact_mail_trace=True,
        )

    def test_chunked_relay_records_relay_result(
        self, caplog, _upstream
    ) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        caplog.set_level(logging.DEBUG, logger="mail.debug")
        proxy = self._proxy(_upstream)
        try:
            with RawSMTPClient(
                proxy.hostname, proxy.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                assert raw.bdat(BODY[:25]).startswith(b"250")
                assert raw.bdat(BODY[25:], last=True).startswith(b"250")
        finally:
            proxy.stop()
        _assert_no_secret_leak(caplog)
        # Real bytes were forwarded unchanged.
        assert _upstream.handler.box[0].content == BODY
        relay = _event_records(caplog, "relay_result")
        assert len(relay) == 1
        assert relay[0].name == "mail.debug"
        assert relay[0].smtp_bytes == len(BODY)
        assert relay[0].smtp_code == 250

    def test_classic_data_relay_counts_actual_forwarded_bytes(
        self, caplog, _upstream
    ) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.debug")
        proxy = self._proxy(_upstream)
        try:
            with smtplib.SMTP(proxy.hostname, proxy.port) as client:
                client.ehlo("example.com")
                client.sendmail(SENDER, [RECIPIENT], BODY)
            forwarded = _upstream.handler.box[0].original_content
        finally:
            proxy.stop()
        _assert_no_secret_leak(caplog)
        relay = _event_records(caplog, "relay_result")
        assert len(relay) == 1
        # The classic path inserts an X-Peer header, so the relayed count is
        # the bytes actually put on the wire, not the inbound byte count.
        assert relay[0].smtp_bytes == len(forwarded)
        assert relay[0].smtp_bytes != len(BODY)
        assert relay[0].smtp_code == 250

    def test_relay_rejection_propagates_real_code(
        self, caplog, _rejecting_upstream
    ) -> None:
        caplog.set_level(logging.DEBUG, logger="mail.log")
        caplog.set_level(logging.DEBUG, logger="mail.debug")
        proxy = self._proxy(_rejecting_upstream)
        try:
            with RawSMTPClient(
                proxy.hostname, proxy.port
            ) as raw:
                raw.reply()
                begin_binary_envelope(raw)
                reply = raw.bdat(BODY, last=True)
                assert reply.startswith(b"550")
        finally:
            proxy.stop()
        _assert_no_secret_leak(caplog)
        relay = _event_records(caplog, "relay_result")
        assert len(relay) == 1
        assert relay[0].smtp_code == 550
        assert relay[0].smtp_bytes == len(BODY)

    def test_no_relay_result_when_body_never_sent(
        self, caplog, _upstream
    ) -> None:
        # Upstream without CHUNKING: the proxy refuses with 554 before any
        # body bytes are relayed, so no relay_result is allowed.
        plain_upstream = _start(
            ReceivingHandler(), redact_mail_trace=True
        )
        try:
            caplog.set_level(logging.DEBUG, logger="mail.debug")
            proxy = self._proxy(plain_upstream)
            try:
                with RawSMTPClient(
                    proxy.hostname, proxy.port
                ) as raw:
                    raw.reply()
                    begin_binary_envelope(raw)
                    assert raw.bdat(BODY, last=True).startswith(b"554")
            finally:
                proxy.stop()
            assert plain_upstream.handler.box == []
            assert _event_records(caplog, "relay_result") == []
            _assert_no_secret_leak(caplog)
        finally:
            plain_upstream.stop()


# endregion


# region #### Cross-connection isolation #######################################


class TestConnectionIsolation:
    def test_interleaved_connections_keep_separate_accounting(
        self, caplog
    ) -> None:
        import threading

        caplog.set_level(logging.DEBUG, logger="mail.log")
        handler = ReceivingHandler()
        controller = _start(handler, redact_mail_trace=True)
        ready = threading.Event()
        outcomes = {}

        def worker(name: str, body: bytes) -> None:
            raw = RawSMTPClient(controller.hostname, controller.port)
            try:
                raw.reply()
                raw.ehlo("example.com")
                raw.mail(f"FROM:<{name}@secret.example>")
                raw.rcpt(f"TO:<{RECIPIENT}>")
                ready.wait()
                assert raw.command(b"DATA").startswith(b"354")
                # The full DATA payload, dot-terminated.
                raw.send_raw(body + b"\r\n.\r\n")
                outcomes[name] = raw.reply()
            finally:
                raw.close()

        small = b"a" * 50
        large = b"b" * 500
        # Each body line gains its terminating CRLF in the delivered DATA
        # payload; smtp_bytes reports the raw bytes handed to the handler.
        delivered_small = small + b"\r\n"
        delivered_large = large + b"\r\n"
        expected = sorted([len(delivered_small), len(delivered_large)])
        threads = [
            threading.Thread(target=worker, args=("alpha", small)),
            threading.Thread(target=worker, args=("beta", large)),
        ]
        try:
            for thread in threads:
                thread.start()
            ready.set()
            for thread in threads:
                thread.join()
        finally:
            controller.stop()
        assert all(reply.startswith(b"250") for reply in outcomes.values())
        events = _event_records(caplog, "message_result")
        assert sorted(r.smtp_bytes for r in events) == expected
        assert all(r.smtp_code == 250 for r in events)
        _assert_no_secret_leak(caplog)


# endregion
