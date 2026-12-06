# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Handlers which provide custom processing at various events.

At certain times in the SMTP protocol, various events can be processed.  These
events include the SMTP commands, and at the completion of the data receipt.
Pass in an instance of one of these classes, or derive your own, to provide
your own handling of messages.  Implement only the methods you care about.
"""

import asyncio
import fcntl
import hashlib
import json
import logging
import mailbox
import os
import re
import smtplib
import socket
import sys
import threading
import time
from abc import ABCMeta, abstractmethod
from argparse import ArgumentParser
from contextlib import contextmanager, suppress
from email.message import Message as Em_Message
from email.parser import BytesParser, Parser
from typing import Any, Iterator, List, TextIO, Type, TypeVar, Optional, Union

from public import public

from aiosmtpd import _get_or_new_eventloop
from aiosmtpd.smtp import SMTP as SMTPServer
from aiosmtpd.smtp import Envelope as SMTPEnvelope
from aiosmtpd.smtp import LoginPassword
from aiosmtpd.smtp import MISSING
from aiosmtpd.smtp import Session as SMTPSession

T = TypeVar("T")

EMPTYBYTES = b""
COMMASPACE = ", "
CRLF = b"\r\n"
NLCRE = re.compile(br"\r\n|\r|\n")
log = logging.getLogger("mail.debug")


def _format_peer(peer: str) -> str:
    # This is a separate function mostly so the test suite can craft a
    # reproducible output.
    return "X-Peer: {!r}".format(peer)


def message_from_bytes(s, *args, **kws):
    return BytesParser(*args, **kws).parsebytes(s)


def message_from_string(s, *args, **kws):
    return Parser(*args, **kws).parsestr(s)


@public
class Debugging:
    def __init__(self, stream: Optional[TextIO] = None):
        self.stream: TextIO = sys.stdout if stream is None else stream

    @classmethod
    def from_cli(cls: Type[T], parser: ArgumentParser, *args) -> T:
        # TODO(PY311): Use Self instead of T.
        error = False
        stream = None
        if len(args) == 0:
            pass
        elif len(args) > 1:
            error = True
        elif args[0] == "stdout":
            stream = sys.stdout
        elif args[0] == "stderr":
            stream = sys.stderr
        else:
            error = True
        if error:
            parser.error("Debugging usage: [stdout|stderr]")
        return cls(stream)  # type: ignore[call-arg]

    def _print_message_content(self, peer: str, data: Union[str, bytes]) -> None:
        in_headers = True
        for line in data.splitlines():
            # Dump the RFC 2822 headers first.
            if in_headers and not line:
                print(_format_peer(peer), file=self.stream)
                in_headers = False
            if isinstance(line, bytes):
                # Avoid spurious 'str on bytes instance' warning.
                line = line.decode("utf-8", "replace")
            print(line, file=self.stream)

    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        print("---------- MESSAGE FOLLOWS ----------", file=self.stream)
        # Yes, actually test for truthiness since it's possible for either the
        # keywords to be missing, or for their values to be empty lists.
        add_separator = False
        if envelope.mail_options:
            print("mail options:", envelope.mail_options, file=self.stream)
            add_separator = True
        # rcpt_options are not currently support by the SMTP class.
        rcpt_options = envelope.rcpt_options
        if any(rcpt_options):  # pragma: nocover
            print("rcpt options:", rcpt_options, file=self.stream)
            add_separator = True
        if add_separator:
            print(file=self.stream)
        assert session.peer is not None
        assert envelope.content is not None
        self._print_message_content(session.peer, envelope.content)
        print("------------ END MESSAGE ------------", file=self.stream)
        return "250 OK"


@public
class Proxy:
    def __init__(self, remote_hostname: str, remote_port: int):
        self._hostname = remote_hostname
        self._port = remote_port

    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        if isinstance(envelope.content, str):
            content = envelope.original_content
        else:
            content = envelope.content
        assert content is not None
        lines = content.splitlines(keepends=True)
        # Look for the last header
        _i = 0
        ending = CRLF
        for _i, line in enumerate(lines):  # pragma: nobranch
            if NLCRE.match(line):
                ending = line
                break
        assert session.peer is not None
        peer = session.peer[0].encode("ascii")
        lines.insert(_i, b"X-Peer: " + peer + ending)
        data = EMPTYBYTES.join(lines)
        assert envelope.mail_from is not None
        assert all(r is not None for r in envelope.rcpt_tos)
        refused = self._deliver(envelope.mail_from, envelope.rcpt_tos, data)
        # TBD: what to do with refused addresses?
        log.info("we got some refusals: %s", refused)
        return "250 OK"

    def _deliver(
        self,
        mail_from: str,
        rcpt_tos: List[str],
        data: Union[str, bytes]
    ) -> Any:
        refused = {}
        try:
            s = smtplib.SMTP()
            s.connect(self._hostname, self._port)
            try:
                refused = s.sendmail(mail_from, rcpt_tos, data)  # pytype: disable=wrong-arg-types  # noqa: E501
            finally:
                s.quit()
        except smtplib.SMTPRecipientsRefused as e:
            log.info("got SMTPRecipientsRefused")
            refused = e.recipients
        except (OSError, smtplib.SMTPException) as e:
            log.exception("got %s", e.__class__)
            # All recipients were refused.  If the exception had an associated
            # error code, use it.  Otherwise, fake it with a non-triggering
            # exception code.
            errcode = getattr(e, "smtp_code", -1)
            errmsg = getattr(e, "smtp_error", b"ignore")
            for r in rcpt_tos:
                refused[r] = (errcode, errmsg)
        return refused


@public
class Sink:
    @classmethod
    def from_cli(cls: Type[T], parser: ArgumentParser, *args) -> T:
        if len(args) > 0:
            parser.error("Sink handler does not accept arguments")
        return cls()


class MessageBase(metaclass=ABCMeta):
    def __init__(self, message_class: Optional[Type[Em_Message]] = None):
        self.message_class = message_class

    def prepare_message(
        self, session: SMTPSession, envelope: SMTPEnvelope
    ) -> Em_Message:
        # If the server was created with decode_data True, then data will be a
        # str, otherwise it will be bytes.
        data = envelope.content
        message: Em_Message
        if isinstance(data, (bytes, bytearray)):
            message = message_from_bytes(data, self.message_class)
        elif isinstance(data, str):
            message = message_from_string(data, self.message_class)
        else:
            raise TypeError(f"Expected str or bytes, got {type(data)}")
        assert isinstance(message, Em_Message)
        message["X-Peer"] = str(session.peer)
        message["X-MailFrom"] = envelope.mail_from
        message["X-RcptTo"] = COMMASPACE.join(envelope.rcpt_tos)
        return message

    @abstractmethod
    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        ...


@public
class Message(MessageBase, metaclass=ABCMeta):
    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        message = self.prepare_message(session, envelope)
        self.handle_message(message)
        return "250 OK"

    @abstractmethod
    def handle_message(self, message: Em_Message) -> None:
        ...


@public
class AsyncMessage(MessageBase, metaclass=ABCMeta):
    def __init__(
        self,
        message_class: Optional[Type[Em_Message]] = None,
        *,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ):
        super().__init__(message_class)
        self.loop = loop or _get_or_new_eventloop()

    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        message = self.prepare_message(session, envelope)
        await self.handle_message(message)
        return "250 OK"

    @abstractmethod
    async def handle_message(self, message: Em_Message) -> None:
        ...


@public
class Mailbox(Message):
    """Deliver messages into a :class:`mailbox.Maildir`.

    :param mail_dir: Path of the Maildir.  Its ``tmp``, ``new`` and ``cur``
        subdirectories are created if they do not exist yet.
    :param message_class: Class used when parsing messages, see
        :class:`Message`.  Only used for deliveries made without the
        ``XREPLAY`` parameter.
    :param replay_safe: When true, the server advertises the ``XREPLAY``
        ESMTP extension and performs replay-safe (at-least-once) delivery:
        authenticated clients may tag a message with an identifier using
        ``MAIL FROM:<...> XREPLAY=<32 hex chars>``.  Re-sending the same
        identifier under the same authenticated login with the same envelope
        sender, recipient sequence and message content never produces a
        second copy in the Maildir.
    """

    #: Subdirectory (hidden from Maildir readers) holding replay records and
    #: the cross-process lock, relative to the Maildir root.
    _replay_dirname = ".xreplay"
    _lock_filename = "lock"
    _records_dirname = "records"
    _record_version = 1
    # Record lifecycle states.
    _state_pending = "pending"
    _state_delivered = "delivered"
    # Monotonic counter to guarantee unique Maildir names inside one process,
    # mirroring mailbox.Maildir's own counter.
    _name_counter = 0

    def __init__(
        self,
        mail_dir: os.PathLike,
        message_class: Optional[Type[Em_Message]] = None,
        *,
        replay_safe: bool = False,
    ):
        self.replay_safe = replay_safe
        self.mail_dir = mail_dir
        # create=True makes mailbox.Maildir build tmp/new/cur only when the
        # root directory itself does not exist; make sure the layout exists
        # when the root is present but empty as well.
        mail_dir = os.fspath(mail_dir)
        os.makedirs(os.path.join(mail_dir, "tmp"), exist_ok=True)
        os.makedirs(os.path.join(mail_dir, "new"), exist_ok=True)
        os.makedirs(os.path.join(mail_dir, "cur"), exist_ok=True)
        self.mailbox = mailbox.Maildir(mail_dir)
        if replay_safe:
            self._replay_dir = os.path.join(mail_dir, self._replay_dirname)
            self._records_dir = os.path.join(self._replay_dir, self._records_dirname)
            self._lock_path = os.path.join(self._replay_dir, self._lock_filename)
            os.makedirs(self._records_dir, exist_ok=True)
            # Serializes threads inside this process; flock() below serializes
            # against every other process using the same Maildir.
            self._thread_lock = threading.Lock()
            self._io_executor = None
        super().__init__(message_class)

    # -- Non-replay delivery (original Mailbox behavior) ---------------------

    def handle_message(self, message: Em_Message) -> None:
        self.mailbox.add(message)

    # -- ESMTP extension advertisement --------------------------------------

    async def handle_EHLO(
        self,
        server: SMTPServer,
        session: SMTPSession,
        envelope: SMTPEnvelope,
        hostname: str,
        responses: List[str],
    ) -> List[str]:
        session.host_name = hostname
        if self.replay_safe:
            # Insert before the final "250 HELP" line.
            responses.insert(-1, "250-XREPLAY")
        return responses

    # -- MAIL FROM handling --------------------------------------------------

    async def handle_MAIL(
        self,
        server: SMTPServer,
        session: SMTPSession,
        envelope: SMTPEnvelope,
        address: str,
        mail_options: List[str],
    ) -> Any:
        # When replay safety is off the extension is not offered; keep the
        # stock behavior (the core rejects XREPLAY as an unknown parameter).
        if not self.replay_safe or envelope.replay_id is None:
            # Let the SMTP core perform its default envelope handling.
            return MISSING
        # The extension requires an authenticated login whose auth_data is a
        # LoginPassword carrying a non-empty bytes login.  Check the dynamic
        # shape first (auth_data may be any object per the Session contract).
        auth_data: Any = session.auth_data
        login = getattr(auth_data, "login", None)
        if not (
            session.authenticated
            and isinstance(login, bytes)
            and login
            and isinstance(auth_data, LoginPassword)
        ):
            return "530 5.7.0 Authentication required"
        envelope.mail_from = address
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    # -- DATA handling -------------------------------------------------------

    async def handle_DATA(
        self, server: SMTPServer, session: SMTPSession, envelope: SMTPEnvelope
    ) -> str:
        if not self.replay_safe or envelope.replay_id is None:
            # Original behavior, including the X-Peer / X-MailFrom / X-RcptTo
            # headers added by Message.prepare_message().
            return await super().handle_DATA(server, session, envelope)
        assert envelope.original_content is not None
        # handle_MAIL already validated the authenticated login.
        auth_data: Any = session.auth_data
        login = getattr(auth_data, "login", b"")
        replay_id = envelope.replay_id
        try:
            return await asyncio.get_running_loop().run_in_executor(
                self._io_executor,
                self._deliver_replay,
                login,
                replay_id,
                envelope.mail_from,
                list(envelope.rcpt_tos),
                envelope.original_content,
            )
        except ReplayMismatch as error:
            return (
                "550 5.7.10 Replay identifier reused with different "
                f"envelope: {error}"
            )
        except ReplayStorageError:
            log.exception(
                "Replay-safe delivery failed for login %r id %s",
                login,
                replay_id,
            )
            return "451 4.3.0 Local message storage failure, try again later"

    # -- Replay-safe delivery (blocking, run in an executor) -----------------

    def _deliver_replay(
        self,
        login: bytes,
        replay_id: str,
        mail_from: Optional[str],
        rcpt_tos: List[str],
        content: bytes,
    ) -> str:
        record_path = self._record_path(login, replay_id)
        content_hash = hashlib.sha256(content).hexdigest()
        with self._replay_lock():
            record = self._load_record(record_path)
            if record is not None:
                return self._handle_retry(
                    record,
                    record_path,
                    mail_from,
                    rcpt_tos,
                    content,
                    content_hash,
                )
            # First attempt with this (login, identifier) pair.
            record = {
                "version": self._record_version,
                "login": login.decode("utf-8", "surrogateescape"),
                "replay_id": replay_id,
                "mail_from": mail_from,
                "rcpt_tos": rcpt_tos,
                "content_sha256": content_hash,
                "content_size": len(content),
                "state": self._state_pending,
                "message": None,
            }
            # Persist the intent first.  If we crash before the message is
            # readable, the client may resend and the pending record will be
            # reconciled instead of producing a duplicate.
            try:
                self._atomic_write_json(record_path, record)
            except OSError:
                # Nothing was delivered; the client may retry.
                raise ReplayStorageError()
            try:
                message_name = self._store_message(content)
            except OSError:
                # Nothing was delivered; the pending record allows a retry.
                raise ReplayStorageError()
            record["state"] = self._state_delivered
            record["message"] = message_name
            try:
                self._atomic_write_json(record_path, record)
            except OSError:
                # The message itself is safely stored; a resend will reconcile
                # the still-pending record on the next attempt.
                log.warning(
                    "Message %s stored but replay record could not be "
                    "finalized; it will be reconciled on retry",
                    message_name,
                )
            return "250 OK"

    def _handle_retry(
        self,
        record: dict,
        record_path: str,
        mail_from: Optional[str],
        rcpt_tos: List[str],
        content: bytes,
        content_hash: str,
    ) -> str:
        if record["state"] == self._state_pending:
            # A previous attempt died (or got an unwritable record) before the
            # delivery became visible.  Recover it now.
            message_name = record.get("message")
            if message_name and self._is_readable_message(message_name):
                # The message made it to the Maildir but the finalization of
                # the record did not.  Make sure it really holds this content.
                if record.get("content_sha256") != content_hash or record.get(
                    "content_size"
                ) != len(content):
                    raise ReplayMismatch(
                        f"login={record.get('login')!r} "
                        f"id={record.get('replay_id')}"
                    )
            else:
                try:
                    message_name = self._store_message(content)
                except OSError:
                    raise ReplayStorageError()
                record["message"] = message_name
            record["state"] = self._state_delivered
            try:
                self._atomic_write_json(record_path, record)
            except OSError:
                log.warning(
                    "Replay record %s could not be finalized during "
                    "reconciliation",
                    record_path,
                )
        else:
            message_name = record["message"]
            if not self._is_readable_message(message_name):
                # The recorded message vanished; the Maildir is only supposed
                # to be read by other programs, so treat this as a local
                # storage failure rather than silently delivering again.
                raise ReplayStorageError()
        # Replay identity check: authenticated login is part of the record
        # key; compare envelope sender, ordered recipients and raw content.
        if (
            record.get("mail_from") != mail_from
            or list(record.get("rcpt_tos", ())) != rcpt_tos
            or record.get("content_sha256") != content_hash
            or record.get("content_size") != len(content)
        ):
            raise ReplayMismatch(
                f"login={record.get('login')!r} " f"id={record.get('replay_id')}"
            )
        # Everything matches: acknowledge without adding another message.
        return "250 OK"

    def _store_message(self, content: bytes) -> str:
        """Write raw message bytes into the Maildir atomically.

        Returns the unique message name (basename under ``new``/``cur``).
        """
        tmp_dir = os.path.join(os.fspath(self.mail_dir), "tmp")
        new_dir = os.path.join(os.fspath(self.mail_dir), "new")
        unique = self._unique_name()
        tmp_path = os.path.join(tmp_dir, unique)
        new_path = os.path.join(new_dir, unique)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.rename(tmp_path, new_path)
            self._fsync_dir(new_dir)
        except BaseException:
            with suppress(OSError):
                os.remove(tmp_path)
            raise
        return unique

    @classmethod
    def _unique_name(cls) -> str:
        # Mirror the naming used by mailbox.Maildir so every message in the
        # Maildir remains readable with the standard library.
        now = time.time()
        cls._name_counter += 1
        hostname = socket.gethostname().replace("/", r"\057").replace(":", r"\072")
        return (
            f"{int(now)}.M{int((now % 1) * 1_000_000)}P{os.getpid()}"
            f"Q{cls._name_counter}.{hostname}"
        )

    def _is_readable_message(self, message_name: Optional[str]) -> bool:
        if not message_name:
            return False
        root = os.fspath(self.mail_dir)
        return any(
            os.path.isfile(os.path.join(root, subdir, message_name))
            for subdir in ("new", "cur")
        )

    # -- Replay records ------------------------------------------------------

    def _record_path(self, login: bytes, replay_id: str) -> str:
        digest = hashlib.sha256()
        digest.update(login)
        digest.update(b"\x00")
        digest.update(replay_id.encode("ascii"))
        return os.path.join(self._records_dir, digest.hexdigest() + ".json")

    def _load_record(self, record_path: str) -> Optional[dict]:
        try:
            with open(record_path, "r", encoding="utf-8") as fh:
                record = json.load(fh)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            log.warning(
                "Unreadable replay record %s; refusing to overwrite it",
                record_path,
            )
            raise ReplayStorageError()
        if not isinstance(record, dict) or "state" not in record:
            raise ReplayStorageError()
        return record

    def _atomic_write_json(self, record_path: str, record: dict) -> None:
        # Include pid + thread id so concurrent processes/threads writing the
        # same record never clobber each other's temporary file.
        tmp_path = (
            f"{record_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp_path, record_path)
        self._fsync_dir(self._records_dir)

    # -- Locking -------------------------------------------------------------

    @contextmanager
    def _replay_lock(self) -> Iterator[None]:
        # In-process serialization first, then cross-process flock().
        with self._thread_lock:
            lock_fh = open(self._lock_path, "a+")
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_fh.close()

    @staticmethod
    def _fsync_dir(path: str) -> None:
        if not os.path.isdir(path):
            return
        with suppress(OSError):
            fd = os.open(path, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    # -- Maintenance ---------------------------------------------------------

    def reset(self) -> None:
        """Remove every delivered message and every replay record.

        After resetting, previously used XREPLAY identifiers become available
        again.  Only call this after every instance receiving mail into this
        Maildir has been stopped.
        """
        self.mailbox.clear()
        if not self.replay_safe:
            return
        with self._replay_lock():
            for entry in os.listdir(self._records_dir):
                os.remove(os.path.join(self._records_dir, entry))

    @classmethod
    def from_cli(cls: Type[T], parser: ArgumentParser, *args) -> T:
        # TODO(PY311): Use Self instead of T.
        if len(args) < 1:
            parser.error("The directory for the maildir is required")
        elif len(args) > 1:
            parser.error("Too many arguments for Mailbox handler")
        return cls(args[0])  # type: ignore[call-arg]


class ReplayStorageError(Exception):
    """Raised when replay-safe local storage fails and delivery did not occur."""


class ReplayMismatch(Exception):
    """Raised when an identifier is reused with a different envelope."""
