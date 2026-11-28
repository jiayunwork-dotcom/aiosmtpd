# Copyright 2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Test SMTP smuggling."""

import smtplib
import re
import socket
import typing as _t

from aiosmtpd.testing.helpers import ReceivingHandler
from aiosmtpd.testing.statuscodes import SMTP_STATUS_CODES as S

from .conftest import controller_data, handler_data


def new_data(self: object, msg: bytes) -> tuple[int, bytes]:
    self.putcmd("data")
    (code, repl) = self.getreply()
    if self.debuglevel > 0:
        self._print_debug('data:', (code, repl))
    if code != 354:
        raise smtplib.SMTPDataError(code, repl)
    else:
        q = msg
        self.send(q)
        (code, msg) = self.getreply()
        if self.debuglevel > 0:
            self._print_debug('data:', (code, msg))
        return (code, msg)


def orig_data(self: object, msg: _t.Union[str, bytes]) -> tuple[int, bytes]:
    self.putcmd("data")
    (code, repl) = self.getreply()
    if self.debuglevel > 0:
        self._print_debug('data:', (code, repl))
    if code != 354:
        raise smtplib.SMTPDataError(code, repl)
    else:
        if isinstance(msg, str):
            msg = _fix_eols(msg).encode('ascii')
        q = _quote_periods(msg)
        if q[-2:] != smtplib.bCRLF:
            q = q + smtplib.bCRLF

        q = q + b"." + smtplib.bCRLF
        self.send(q)
        (code, msg) = self.getreply()
        if self.debuglevel > 0:
            self._print_debug('data:', (code, msg))
        return (code, msg)


def _fix_eols(data: str) -> str:
    return re.sub(r'(?:\r\n|\n|\r(?!\n))', smtplib.CRLF, data)


def _quote_periods(bindata: bytes) -> bytes:
    return re.sub(br'(?m)^\.', b'..', bindata)


def return_unchanged(data: bytes) -> bytes:
    return data


class TestSmuggling:
    @handler_data(class_=ReceivingHandler)
    def test_smtp_smuggling(self: object, plain_controller: _t.Any, client: _t.Any) -> None:
        smtplib._fix_eols = return_unchanged
        smtplib._quote_periods = return_unchanged
        smtplib.SMTP.data = new_data

        handler = plain_controller.handler
        sender = "sender@example.com"
        recipients = ["rcpt1@example.com"]
        resp = client.helo("example.com")
        assert resp == S.S250_FQDN
        # Trying SMTP smuggling with a fake \n.\r\n end-of-data sequence.
        message_data = b"""\
From: Anne Person <anne@example.com>\r\n\
To: Bart Person <bart@example.com>\r\n\
Subject: A test\r\n\
Message-ID: <ant>\r\n\
\r\n\
Testing\
\n.\r\n\
NO SMUGGLING
\r\n.\r\n\
"""
        client.sendmail(sender, recipients, message_data)
        client.quit()
        smtplib._fix_eols = _fix_eols
        smtplib._quote_periods = _quote_periods
        smtplib.SMTP.data = orig_data

        assert b"NO SMUGGLING" in handler.box[0].content


class _ReplyReader:
    """Buffered reader of one complete (possibly multiline) SMTP reply."""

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
                raise EOFError
            self._buf += chunk


@controller_data(enable_CHUNKING=True)
@handler_data(class_=ReceivingHandler)
class TestChunkingSmuggling:
    """Dot lines / fake commands inside BDAT must never start a new mail."""

    def test_bdat_body_cannot_be_executed(
        self: object, plain_controller: _t.Any
    ) -> None:
        payload = (
            b"From: Anne Person <anne@example.com>\r\n"
            b"Subject: A test\r\n"
            b"\r\n"
            b"Testing\n.\r\n"
            b"MAIL FROM:<smuggler@example.com>\r\n"
            b"RCPT TO:<victim@example.com>\r\n"
            b"DATA\r\n"
            b"forged\r\n.\r\n"
        )
        with socket.create_connection(
            (plain_controller.hostname, plain_controller.port)
        ) as sock:
            reader = _ReplyReader(sock)
            assert reader.read().startswith(b"220")
            sock.sendall(b"EHLO example.com\r\n")
            assert reader.read().startswith(b"250")
            sock.sendall(
                b"MAIL FROM:<anne@example.com> BODY=BINARYMIME\r\n"
            )
            assert reader.read().startswith(b"250")
            sock.sendall(b"RCPT TO:<bart@example.com>\r\n")
            assert reader.read().startswith(b"250")
            # Split the body across two chunks to prove framing is length based.
            mid = 17
            sock.sendall(b"BDAT %d\r\n" % mid + payload[:mid])
            assert reader.read().startswith(b"250")
            sock.sendall(
                b"BDAT %d LAST\r\n" % (len(payload) - mid) + payload[mid:]
            )
            assert reader.read().startswith(b"250")
            sock.sendall(b"QUIT\r\n")

        handler = plain_controller.handler
        # Exactly one message, containing the "smuggled" commands as body.
        assert len(handler.box) == 1
        assert handler.box[0].content == payload
        assert handler.box[0].smtp_chunking is True
