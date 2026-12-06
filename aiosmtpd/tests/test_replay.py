# Copyright 2014-2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the replay-safe (XREPLAY) Mailbox handler."""

import json
import os
import socket
from mailbox import Maildir
from pathlib import Path
from smtplib import SMTP
from typing import Generator

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Mailbox
from aiosmtpd.smtp import LoginPassword

RID1 = "0123456789abcdef0123456789abcdef"
RID2 = "fedcba9876543210fedcba9876543210"
BODY = b"From: anne@example.com\r\n\r\nhello\r\n"
BODY2 = b"From: anne@example.com\r\n\r\nhi again\r\n"


def _auth_callback(mechanism, login, password):
    return login == b"alice" and password == b"secret"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture
def replay_maildir(tmp_path: Path) -> Path:
    return tmp_path / "maildir"


@pytest.fixture
def replay_handler(replay_maildir: Path) -> Mailbox:
    return Mailbox(replay_maildir, replay_safe=True)


@pytest.fixture
def replay_controller(
    replay_handler: Mailbox,
) -> Generator[Controller, None, None]:
    controller = Controller(
        replay_handler,
        hostname="127.0.0.1",
        port=_free_port(),
        auth_callback=_auth_callback,
        auth_require_tls=False,
    )
    controller.start()
    yield controller
    controller.stop()


@pytest.fixture
def authed_client(replay_controller: Controller) -> Generator[SMTP, None, None]:
    with SMTP(replay_controller.hostname, replay_controller.port) as client:
        client.login("alice", "secret")
        yield client


def _mail(client: SMTP, replay_id: str, sender: str = "a@example.com"):
    return client.docmd(f"MAIL FROM:<{sender}> XREPLAY={replay_id}")


def _deliver(
    client: SMTP,
    replay_id: str = RID1,
    body: bytes = BODY,
    recipients=("b@example.com", "c@example.com", "b@example.com"),
    sender: str = "a@example.com",
):
    code, msg = _mail(client, replay_id, sender)
    assert code == 250, msg
    for rcpt in recipients:
        code, msg = client.docmd(f"RCPT TO:<{rcpt}>")
        assert code == 250, msg
    return client.data(body)


def _count_messages(maildir: Path) -> int:
    return len(Maildir(maildir))


def _record_files(handler: Mailbox):
    return sorted(
        name for name in os.listdir(handler._records_dir) if name.endswith(".json")
    )


class TestExtensionAdvertisement:
    def test_ehlo_advertises_xreplay(
        self, replay_controller: Controller, replay_handler: Mailbox
    ):
        with SMTP(replay_controller.hostname, replay_controller.port) as c:
            c.ehlo("tester")
            assert "XREPLAY" in c.ehlo_resp.decode()

    def test_disabled_handler_does_not_advertise(self, replay_maildir: Path):
        handler = Mailbox(replay_maildir)  # replay_safe defaults to False
        controller = Controller(handler, hostname="127.0.0.1", port=_free_port())
        controller.start()
        try:
            with SMTP(controller.hostname, controller.port) as c:
                c.ehlo("tester")
                assert "XREPLAY" not in c.ehlo_resp.decode()
                # Stock behavior: unknown MAIL parameter, no AUTH needed.
                code, _ = c.docmd(f"MAIL FROM:<a@example.com> XREPLAY={RID1}")
                assert code == 555
        finally:
            controller.stop()

    def test_default_switch_is_false(self, replay_maildir: Path):
        assert Mailbox(replay_maildir).replay_safe is False


class TestMailSyntax:
    @pytest.mark.parametrize(
        "parameter",
        [
            "XREPLAY=",
            "XREPLAY",
            "XREPLAY=xyz",
            f"XREPLAY={RID1[:31]}",
            f"XREPLAY={RID1}0",
            f"XREPLAY={RID1} XREPLAY={RID2}",
        ],
    )
    def test_bad_xreplay_returns_501(self, authed_client: SMTP, parameter: str):
        code, msg = authed_client.docmd(f"MAIL FROM:<a@example.com> {parameter}")
        assert code == 501, msg

    def test_identifier_is_case_insensitive(self, authed_client: SMTP):
        code, _ = _mail(authed_client, RID1.upper())
        assert code == 250

    def test_xreplay_requires_authentication(self, replay_controller: Controller):
        with SMTP(replay_controller.hostname, replay_controller.port) as c:
            c.ehlo("tester")
            code, msg = _mail(c, RID1)
            assert code == 530, msg

    def test_xreplay_requires_login_password_auth_data(
        self,
        replay_maildir: Path,
    ):
        # AUTH succeeds but hands back auth_data that is not a LoginPassword.
        handler = Mailbox(replay_maildir, replay_safe=True)

        def authenticator(server, session, envelope, mechanism, login_data):
            from aiosmtpd.smtp import AuthResult

            return AuthResult(success=True, auth_data={"weird": True})

        controller = Controller(
            handler,
            hostname="127.0.0.1",
            port=_free_port(),
            authenticator=authenticator,
            auth_require_tls=False,
        )
        controller.start()
        try:
            with SMTP(controller.hostname, controller.port) as c:
                c.ehlo("tester")
                c.login("alice", "secret")
                code, msg = _mail(c, RID1)
                assert code == 530, msg
        finally:
            controller.stop()

    def test_empty_login_is_rejected(self, replay_maildir: Path):
        handler = Mailbox(replay_maildir, replay_safe=True)

        def authenticator(server, session, envelope, mechanism, login_data):
            from aiosmtpd.smtp import AuthResult

            return AuthResult(success=True, auth_data=LoginPassword(b"", b"secret"))

        controller = Controller(
            handler,
            hostname="127.0.0.1",
            port=_free_port(),
            authenticator=authenticator,
            auth_require_tls=False,
        )
        controller.start()
        try:
            with SMTP(controller.hostname, controller.port) as c:
                c.ehlo("tester")
                c.login("", "secret")
                code, _ = _mail(c, RID1)
                assert code == 530
        finally:
            controller.stop()


class TestReplayDelivery:
    def test_first_delivery_stores_one_readable_message(
        self,
        authed_client: SMTP,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        code, msg = _deliver(authed_client)
        assert code == 250, msg
        mdir = Maildir(replay_maildir)
        assert len(mdir) == 1
        key = next(iter(mdir.keys()))
        # Original bytes are stored verbatim and Maildir-readable.
        assert mdir.get_file(key).read() == BODY
        records = _record_files(replay_handler)
        assert len(records) == 1
        with open(os.path.join(replay_handler._records_dir, records[0])) as fh:
            record = json.load(fh)
        assert record["state"] == "delivered"
        assert record["rcpt_tos"] == [
            "b@example.com",
            "c@example.com",
            "b@example.com",
        ]

    def test_replay_with_same_envelope_is_deduped(
        self,
        authed_client: SMTP,
        replay_maildir: Path,
    ):
        assert _deliver(authed_client)[0] == 250
        # Uppercase identifier is the same identifier.
        code, msg = _deliver(authed_client, replay_id=RID1.upper())
        assert code == 250, msg
        assert _count_messages(replay_maildir) == 1
        # A third attempt still does not add a copy.
        assert _deliver(authed_client)[0] == 250
        assert _count_messages(replay_maildir) == 1

    @pytest.mark.parametrize(
        "alter",
        ["content", "sender", "recipient_order", "recipient_list"],
    )
    def test_replay_with_different_envelope_returns_550_and_keeps_message(
        self,
        authed_client: SMTP,
        replay_maildir: Path,
        alter: str,
    ):
        assert _deliver(authed_client)[0] == 250
        if alter == "content":
            code, _ = _deliver(authed_client, body=BODY2)
        elif alter == "sender":
            code, _ = _deliver(authed_client, sender="other@example.com")
        elif alter == "recipient_order":
            code, _ = _deliver(
                authed_client,
                recipients=("c@example.com", "b@example.com", "b@example.com"),
            )
        else:
            code, _ = _deliver(
                authed_client, recipients=("b@example.com", "d@example.com")
            )
        assert code == 550
        assert _count_messages(replay_maildir) == 1
        # The original message content is untouched.
        mdir = Maildir(replay_maildir)
        key = next(iter(mdir.keys()))
        assert mdir.get_file(key).read() == BODY

    def test_message_id_is_not_the_identity(
        self, authed_client: SMTP, replay_maildir: Path
    ):
        body_a = b"Message-ID: <one@host>\r\n\r\na\r\n"
        body_b = b"Message-ID: <one@host>\r\n\r\nb\r\n"
        assert _deliver(authed_client, body=body_a)[0] == 250
        # Same Message-ID but different bytes is still a mismatch.
        code, _ = _deliver(authed_client, body=body_b)
        assert code == 550
        assert _count_messages(replay_maildir) == 1

    def test_different_identifier_is_a_separate_delivery(
        self, authed_client: SMTP, replay_maildir: Path
    ):
        assert _deliver(authed_client, replay_id=RID1)[0] == 250
        assert _deliver(authed_client, replay_id=RID2, body=BODY2)[0] == 250
        assert _count_messages(replay_maildir) == 2

    def test_same_identifier_under_different_login_is_independent(
        self, replay_maildir: Path
    ):
        def auth(mechanism, login, password):
            return login in (b"alice", b"bob") and password == b"secret"

        handler = Mailbox(replay_maildir, replay_safe=True)
        controller = Controller(
            handler,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=auth,
            auth_require_tls=False,
        )
        controller.start()
        try:
            with SMTP(controller.hostname, controller.port) as c1:
                c1.login("alice", "secret")
                assert _deliver(c1)[0] == 250
            with SMTP(controller.hostname, controller.port) as c2:
                c2.login("bob", "secret")
                # Bob reusing Alice's identifier is not a replay.
                assert _deliver(c2)[0] == 250
            assert _count_messages(replay_maildir) == 2
        finally:
            controller.stop()

    def test_non_xreplay_mail_keeps_original_behavior(
        self, authed_client: SMTP, replay_maildir: Path
    ):
        authed_client.sendmail("z@example.com", ["y@example.com"], BODY)
        mdir = Maildir(replay_maildir)
        assert len(mdir) == 1
        message = next(iter(mdir))
        assert message["X-MailFrom"] == "z@example.com"
        assert message["X-RcptTo"] == "y@example.com"

    def test_rset_before_data_does_not_consume_identifier(
        self,
        authed_client: SMTP,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        assert _mail(authed_client, RID1)[0] == 250
        assert authed_client.docmd("RCPT TO:<b@example.com>")[0] == 250
        assert authed_client.docmd("RSET")[0] == 250
        # Identifier still usable for a fresh full transaction.
        assert _deliver(authed_client)[0] == 250
        assert _count_messages(replay_maildir) == 1
        assert len(_record_files(replay_handler)) == 1


class TestRecoveryAndConcurrency:
    def test_identifier_survives_process_restart(self, replay_maildir: Path):
        handler = Mailbox(replay_maildir, replay_safe=True)
        ctl = Controller(
            handler,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl.start()
        try:
            with SMTP(ctl.hostname, ctl.port) as c:
                c.login("alice", "secret")
                assert _deliver(c)[0] == 250
        finally:
            ctl.stop()

        # Reopen the Maildir with a brand new handler, as a restarted process
        # would.  The retry is recognized from the on-disk record.
        handler2 = Mailbox(replay_maildir, replay_safe=True)
        ctl2 = Controller(
            handler2,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl2.start()
        try:
            with SMTP(ctl2.hostname, ctl2.port) as c:
                c.login("alice", "secret")
                assert _deliver(c)[0] == 250
            assert _count_messages(replay_maildir) == 1
        finally:
            ctl2.stop()

    def test_pending_record_is_reconciled_on_resend(
        self,
        authed_client: SMTP,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        assert _deliver(authed_client)[0] == 250
        # Simulate a crash after the record was written but before the
        # message became readable.
        rec_path = os.path.join(
            replay_handler._records_dir, _record_files(replay_handler)[0]
        )
        record = json.load(open(rec_path))
        record["state"] = "pending"
        record["message"] = None
        with open(rec_path, "w") as fh:
            json.dump(record, fh)
        for subdir in ("new", "cur"):
            for name in os.listdir(replay_maildir / subdir):
                os.remove(replay_maildir / subdir / name)
        assert _count_messages(replay_maildir) == 0

        # The resend completes the delivery instead of failing or duplicating.
        assert _deliver(authed_client)[0] == 250
        assert _count_messages(replay_maildir) == 1
        reconciled = json.load(open(rec_path))
        assert reconciled["state"] == "delivered"
        assert reconciled["message"]
        # Further retries stay idempotent.
        assert _deliver(authed_client)[0] == 250
        assert _count_messages(replay_maildir) == 1

    def test_disconnect_during_data_does_not_consume_identifier(
        self,
        replay_controller: Controller,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        raw = socket.create_connection(
            (replay_controller.hostname, replay_controller.port)
        )
        raw.recv(1024)
        raw.sendall(b"EHLO tester\r\n")
        _read_reply(raw)
        import base64

        cred = base64.b64encode(b"\0alice\0secret")
        raw.sendall(b"AUTH PLAIN " + cred + b"\r\n")
        assert b"235" in _read_reply(raw)
        raw.sendall(f"MAIL FROM:<a@example.com> XREPLAY={RID1}\r\n".encode())
        assert b"250" in _read_reply(raw)
        raw.sendall(b"RCPT TO:<b@example.com>\r\n")
        assert b"250" in _read_reply(raw)
        raw.sendall(b"DATA\r\n")
        assert b"354" in _read_reply(raw)
        raw.sendall(b"Subject: truncated\r\n\r\nno terminating dot")
        raw.close()

        assert _record_files(replay_handler) == []
        assert _count_messages(replay_maildir) == 0
        # The identifier was never consumed.
        with SMTP(replay_controller.hostname, replay_controller.port) as c:
            c.login("alice", "secret")
            assert _deliver(c)[0] == 250
        assert _count_messages(replay_maildir) == 1

    def test_two_instances_sharing_maildir_dedupe(self, replay_maildir: Path):
        handler1 = Mailbox(replay_maildir, replay_safe=True)
        handler2 = Mailbox(replay_maildir, replay_safe=True)
        ctl1 = Controller(
            handler1,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl2 = Controller(
            handler2,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl1.start()
        ctl2.start()
        try:
            c1 = SMTP(ctl1.hostname, ctl1.port)
            c2 = SMTP(ctl2.hostname, ctl2.port)
            c1.login("alice", "secret")
            c2.login("alice", "secret")
            assert _mail(c1, RID1)[0] == 250
            assert _mail(c2, RID1)[0] == 250
            c1.docmd("RCPT TO:<b@example.com>")
            c2.docmd("RCPT TO:<b@example.com>")
            d1 = c1.data(BODY)
            d2 = c2.data(BODY)
            assert d1[0] == 250 and d2[0] == 250
            c1.quit()
            c2.quit()
            assert _count_messages(replay_maildir) == 1
            records = set(_record_files(handler1))
            assert records and records == set(_record_files(handler2))
        finally:
            ctl1.stop()
            ctl2.stop()

    def test_storage_failure_returns_451_and_redelivery_works(
        self,
        monkeypatch: pytest.MonkeyPatch,
        authed_client: SMTP,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        calls = {"n": 0}
        original = replay_handler._store_message

        def flaky(content):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("simulated disk failure")
            return original(content)

        monkeypatch.setattr(replay_handler, "_store_message", flaky)
        code, msg = _deliver(authed_client)
        assert code == 451, msg
        assert _count_messages(replay_maildir) == 0
        # The pending record lets the client retry successfully.
        monkeypatch.undo()
        code, msg = _deliver(authed_client)
        assert code == 250, msg
        assert _count_messages(replay_maildir) == 1

    def test_record_write_failure_returns_451_and_redelivery_works(
        self,
        monkeypatch: pytest.MonkeyPatch,
        authed_client: SMTP,
        replay_maildir: Path,
        replay_handler: Mailbox,
    ):
        calls = {"n": 0}
        original = replay_handler._atomic_write_json

        def flaky(record_path, record):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("simulated record write failure")
            return original(record_path, record)

        monkeypatch.setattr(replay_handler, "_atomic_write_json", flaky)
        code, msg = _deliver(authed_client)
        assert code == 451, msg
        assert _count_messages(replay_maildir) == 0
        monkeypatch.undo()
        code, msg = _deliver(authed_client)
        assert code == 250, msg
        assert _count_messages(replay_maildir) == 1
        assert len(_record_files(replay_handler)) == 1


class TestProtocolParsing:
    """Core smtp_MAIL integration for the XREPLAY parameter."""

    class _ReplaySink:
        """Minimal handler opting into XREPLAY without Maildir storage."""

        replay_safe = True

        async def handle_MAIL(self, server, session, envelope, address, options):
            from aiosmtpd.smtp import MISSING

            return MISSING

    @pytest.fixture
    def sink_controller(self):
        controller = Controller(
            self._ReplaySink(),
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        controller.start()
        yield controller
        controller.stop()

    @pytest.mark.parametrize(
        "parameter",
        [
            "XREPLAY=",
            "XREPLAY",
            "XREPLAY=xyz",
            f"XREPLAY={RID1[:31]}",
            f"XREPLAY={RID1} XREPLAY={RID2}",
        ],
    )
    def test_malformed_xreplay_is_501_even_without_auth(
        self, sink_controller, parameter
    ):
        # Syntax is checked before the handler's authentication requirement.
        with SMTP(sink_controller.hostname, sink_controller.port) as c:
            c.ehlo("tester")
            code, _ = c.docmd(f"MAIL FROM:<a@example.com> {parameter}")
            assert code == 501

    def test_valid_xreplay_reaches_envelope(self, sink_controller):
        seen = []

        async def handle_DATA(server, session, envelope):
            seen.append(
                (envelope.replay_id, envelope.mail_from, list(envelope.rcpt_tos))
            )
            return "250 OK"

        sink_controller.smtpd.event_handler.handle_DATA = handle_DATA
        with SMTP(sink_controller.hostname, sink_controller.port) as c:
            c.login("alice", "secret")
            assert _mail(c, RID1.upper())[0] == 250
            c.docmd("RCPT TO:<b@example.com>")
            assert c.data(BODY)[0] == 250
        assert seen == [(RID1, "a@example.com", ["b@example.com"])]

    def test_unknown_parameter_still_rejected_with_555(self, sink_controller):
        with SMTP(sink_controller.hostname, sink_controller.port) as c:
            c.ehlo("tester")
            code, _ = c.docmd("MAIL FROM:<a@example.com> FOO=BAR")
            assert code == 555


class TestReset:
    def test_reset_removes_messages_and_records(
        self,
        replay_controller: Controller,
        replay_handler: Mailbox,
        replay_maildir: Path,
    ):
        with SMTP(replay_controller.hostname, replay_controller.port) as c:
            c.login("alice", "secret")
            assert _deliver(c)[0] == 250
        assert _count_messages(replay_maildir) == 1
        replay_handler.reset()
        assert _count_messages(replay_maildir) == 0
        assert _record_files(replay_handler) == []

    def test_identifier_is_reusable_after_reset(self, replay_maildir: Path):
        handler = Mailbox(replay_maildir, replay_safe=True)
        ctl = Controller(
            handler,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl.start()
        try:
            with SMTP(ctl.hostname, ctl.port) as c:
                c.login("alice", "secret")
                assert _deliver(c)[0] == 250
        finally:
            ctl.stop()
        handler.reset()

        handler2 = Mailbox(replay_maildir, replay_safe=True)
        ctl2 = Controller(
            handler2,
            hostname="127.0.0.1",
            port=_free_port(),
            auth_callback=_auth_callback,
            auth_require_tls=False,
        )
        ctl2.start()
        try:
            with SMTP(ctl2.hostname, ctl2.port) as c:
                c.login("alice", "secret")
                assert _deliver(c)[0] == 250
            assert _count_messages(replay_maildir) == 1
        finally:
            ctl2.stop()


def _read_reply(sock: socket.socket) -> bytes:
    """Read one complete (possibly multi-line) SMTP reply from a raw socket."""
    buffer = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += chunk
        lines = buffer.split(b"\r\n")
        if len(lines) >= 2 and lines[-2] and lines[-2][3:4] == b" ":
            break
    return buffer
