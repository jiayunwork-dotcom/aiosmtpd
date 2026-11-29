.. _auth:

=======================
 Authentication System
=======================

``aiosmtpd`` provides a framework for SMTP Authentication that fully complies with :rfc:`4954`.


Activating Authentication
=========================

``aiosmtpd`` authentication is always activated,
but attempts to authenticate will always be rejected
unless the :attr:`~aiosmtpd.smtp.SMTP.authenticator` parameter of :class:`~aiosmtpd.smtp.SMTP`
is set to a valid & working :ref:`authcallback`.


AUTH API
========

The ``aiosmtpd`` Authentication Framework comprises several components,
who are collectivelly called the "AUTH API".

.. _authhandler:

AUTH Handler Hook
-----------------

.. py:method:: handle_AUTH(server: SMTP, session: Session, envelope: Envelope, args)
   :async:

   Called to handle ``AUTH`` command, if you need custom AUTH behavior.

   Most of the time, you will NOT *need* to implement this hook;
   :ref:`authmech` are provided to override/implement selective
   SMTP AUTH mechanisms (see below).

   If you do implement this hook:

   You *MUST* comply with :rfc:`4954`.

   ``args`` will contain the list of words following the ``AUTH`` command.

   You will have to leverage the :meth:`~aiosmtpd.smtp.SMTP.push` and :meth:`~aiosmtpd.smtp.SMTP.challenge_auth` methods
   to interact with the clients.

   You will need to modify the :attr:`session.auth_data <Session.auth_data>`
   and :attr:`session.authenticated <Session.authenticated>` attributes.

   You may ignore the ``envelope``.

.. _authmech:

AUTH Mechanism Hooks
--------------------

Separately from :ref:`authhandler`,
``aiosmtpd`` also implement support for "AUTH Mechanism Hooks".
These **async** hooks will implement the logic for SMTP Authentication Mechanisms.

Every AUTH Mechanism Hook is named ``auth_MECHANISM``
where ``MECHANISM`` is the all-uppercase name of the mechanism
that the hook will implement.

(Mechanism is the word following the ``AUTH`` command sent by client.)

.. important::

   If ``MECHANISM`` has a dash within its name,
   use **double-underscore** to represent the dash.
   For example, to implement a ``MECH-WITH-DASHES`` mechanism,
   name the AUTH hook as ``auth_MECH__WITH__DASHES``.

   Single underscores will not be modified.
   So a hook named ``auth_MECH_WITH_UNDERSCORE``
   will implement the ``MECH_WITH_UNDERSCORE`` mechanism.

   (If in the future a SASL mechanism with double underscores in its name gets defined,
   this name-mangling mechanism will be revisited.
   That is very unlikely to happen, though.)

   Alternatively, you can also use the :func:`~aiosmtpd.smtp.auth_mechanism` decorator,
   which you can import from the :mod:`aiosmtpd.smtp` module.

The SMTP class provides built-in AUTH hooks for the ``LOGIN`` and ``PLAIN``
mechanisms, named ``auth_LOGIN`` and ``auth_PLAIN``, respectively.
If the handler class implements ``auth_LOGIN`` and/or ``auth_PLAIN``, then
the methods of the handler instance will override the built-in methods.

.. py:method:: auth_MECHANISM(server: SMTP, args: List[str]) -> aiosmtpd.smtp.AuthResult
   :async:

   :param server: The instance of the :class:`~aiosmtpd.smtp.SMTP` class invoking the AUTH Mechanism hook
   :param args: A list of string split from the characters following the ``AUTH`` command.
      ``args[0]`` is usually equal to ``MECHANISM``
      (unless the :func:`~aiosmtpd.smtp.auth_mechanism` decorator has been used).

   The AUTH hook MUST perform the actual validation of AUTH credentials.

   In the built-in AUTH hooks,
   this is done by invoking the function specified
   by the :attr:`~aiosmtpd.smtp.SMTP.authenticator` initialization argument.

   AUTH Mechanism Hooks in handlers are NOT required to do the same,
   and MAY implement their own authenticator system.

   The AUTH Mechanism Hook MUST return an instance of :class:`AuthResult`
   containing the result of the Authentication process.

.. important::

   Defining *additional* AUTH hooks in your handler
   will NOT disable the built-in LOGIN and PLAIN hooks;
   if you do not want to offer the LOGIN and PLAIN mechanisms,
   specify them in the :attr:`~aiosmtpd.smtp.SMTP.auth_exclude_mechanism` parameter
   of the :class:`~aiosmtpd.smtp.SMTP` class.


.. _authcallback:

Authenticator Callback
----------------------

.. py:function:: Authenticator(server, session, envelope, mechanism, auth_data) -> AuthResult

   :param server: The :class:`~aiosmtpd.smtp.SMTP` instance that invoked the authenticator
   :param session: A :class:`Session` instance containing session data *so far*
   :param envelope: An :class:`Envelope` instance containing transaction data *so far*
   :param mechanism: name of the AUTH Mechanism chosen by the client
   :type mechanism: str
   :param auth_data: A data structure containing authentication data gathered by the AUTH Mechanism
   :return: Result of authentication
   :rtype: AuthResult

   This function would be invoked during or at the end of an Authentication Process by
   AUTH Mechanisms.
   Based on ``mechanism`` and ``auth_data``,
   this function should return a decision on whether Authentication has been successful or not.

   This function SHOULD NOT modify the attributes of ``session`` and ``envelope``.

   The type and contents of the ``auth_data`` parameter is wholly at the discretion of the
   calling AUTH Mechanism. For the built-in ``LOGIN`` and ``PLAIN`` Mechanisms, the type
   of data will be :class:`aiosmtpd.smtp.LoginPassword`

   .. versionadded:: 1.3

AuthResult API
--------------

.. class:: AuthResult(*, success, handled, message, auth_data)

   .. py:attribute:: success
      :type: bool

      This attribute indicates whether Authentication is successful or not.

   .. py:attribute:: handled
      :type: bool
      :value: True

      This attribute indicates whether Authenticator Decision process
      (e.g., sending of status codes)
      have been carried out by Authenticator or not.

      If set to ``True``, :meth:`~aiosmtpd.smtp.SMTP.smtp_AUTH` will not perform additional processing
      and will simply exits.

      Applicable only if ``success=False``

   .. py:attribute:: message
      :type: Optional[str]
      :value: None

      The message to send back to client, regardless of success status.

      This message will be sent as-is;
      as such, it MUST be prefixed with the correct SMTP Status Code
      and optionally, SMTP Extended Status Code.

      If not given (set/kept to ``None``),
      :meth:`~aiosmtpd.smtp.SMTP.smtp_AUTH` will use standard SMTP Status Code & Message.

   .. py:attribute:: auth_data
      :type: Any
      :value: None

      Optional free-form authentication data.
      This will be saved by :meth:`~aiosmtpd.smtp.SMTP.smtp_AUTH` into the ``session.auth_data`` attribute.

      If ``auth_data`` has the attribute ``login``,
      then :meth:`~aiosmtpd.smtp.SMTP.smtp_AUTH` will save ``auth_data.login`` into ``session.login_data`` as well.
      This is to cater for possible backward-compatibility requirements,
      where legacy handlers might be looking for ``session.login_data`` for some reasons.


Security Considerations
=======================

We have taken steps to prevent leakage of sensitive information (i.e., password) through logging
by overriding the ``__repr__`` and ``__str__`` methods of the :class:`~aiosmtpd.smtp.AuthResult` and
:class:`~aiosmtpd.smtp.LoginPassword` classes.

However, we have no control on the (logging) output of your custom hooks.
Please be very careful emitting/recording AUTH information to prevent leakage.


.. _auth_rate_limit:

Rate-limiting AUTH attempts
===========================

To slow down credential-guessing and brute-force AUTH floods,
the TCP controllers (:class:`~aiosmtpd.controller.Controller` and
:class:`~aiosmtpd.controller.UnthreadedController`) accept an optional
``auth_rate_limit=(N, W)`` argument,
where ``N`` and ``W`` are two positive integers:

* ``N`` is the number of "slots" each source IP address gets.
* ``W`` is how long, in seconds, one failed attempt keeps holding its slot.

A slot is held by an AUTH attempt that is **currently being processed**
and by each **not-yet-expired** ``535`` failure,
so the total for one source can never exceed ``N``,
no matter how many connections the source opens concurrently.

Once a connection's source has been determined,
it cannot be changed by ``EHLO``, ``RSET``, or ``STARTTLS``
(``STARTTLS`` still resets the rest of the session state, as before):

* For direct connections, the source is the IP address of the socket peer;
  the port is irrelevant and does not open a separate quota.
* If :ref:`PROXY Protocol <proxyprotocol>` is enabled and the handshake was
  accepted by :meth:`handle_PROXY` *and* carries a source IP address,
  that address is the source instead.

All connections accepted within one listening session share the same quota;
different controllers each have their own quota,
and restarting a listener (``stop()``/``end()`` then starting it again)
resets its quota to zero.
When ``auth_rate_limit`` is not given, AUTH is processed exactly as before.

After the usual ``AUTH`` pre-checks (``EHLO`` first, TLS required,
not already authenticated, well-formed arguments, known mechanism),
the attempt must take a slot before the :ref:`AUTH handler hook <authhandler>`
or any built-in/custom :ref:`AUTH mechanism <authmech>` is allowed to run.
If no slot is available, the server immediately replies
``454 4.7.0 Too many authentication attempts`` and neither the hook nor the
mechanism is invoked.

The slot is then accounted for as follows:

* If the attempt's **final reply is** ``535``, the slot stays occupied for
  ``W`` seconds, starting at the moment the ``535`` reply is handed to the
  transport layer. This also applies when the handler/mechanism pushes the
  final ``535`` itself; one attempt records at most one failure.
  Exactly ``W`` seconds later, the slot is usable again.
* If the attempt **succeeds** or ends with **any other final reply**, the
  slot is returned immediately (a success does *not* clear earlier
  failures).
* If the attempt **dies before a final reply** could be sent (exception,
  timeout, or disconnect), the slot is likewise returned immediately.
* An attempt that has already ended can no longer deduct quota, even if a
  misbehaving hook produces more output afterwards -- and it can never leak
  into the quota of a restarted listener.

Here is a terminal session demonstrating the behavior with
``auth_rate_limit=(1, 2)`` -- one slot per source IP, held for two seconds
per failure. A deliberately slow mechanism keeps an attempt in progress so
we can watch the slot being taken:

.. doctest::

    >>> import asyncio, threading, time
    >>> from base64 import b64encode
    >>> from smtplib import SMTP as Client
    >>> from aiosmtpd.controller import Controller

    >>> entered = threading.Event()
    >>> class DemoHandler:
    ...     async def auth_SLOW(self, server, args):
    ...         entered.set()
    ...         await asyncio.sleep(1.5)
    ...         return False  # -> 535
    >>> def always_fail(mechanism, login, password):
    ...     return False

    >>> controller = Controller(
    ...     DemoHandler(),
    ...     auth_require_tls=False,
    ...     auth_callback=always_fail,
    ...     auth_rate_limit=(1, 2),
    ... )
    >>> controller.start()

While the slow attempt is in progress, the only slot is taken,
so a second connection is refused immediately with ``454``:

    >>> cred = b64encode(b"\0user\0wrong").decode()
    >>> client1 = Client(controller.hostname, controller.port)
    >>> _ = client1.ehlo("example.com")
    >>> result = {}
    >>> def attempt_in_background():
    ...     result["slow"] = client1.docmd("AUTH SLOW")
    >>> worker = threading.Thread(target=attempt_in_background)
    >>> worker.start()
    >>> _ = entered.wait(5.0)  # the server is now inside auth_SLOW
    >>> client2 = Client(controller.hostname, controller.port)
    >>> _ = client2.ehlo("example.com")
    >>> client2.docmd("AUTH PLAIN " + cred)
    (454, b'4.7.0 Too many authentication attempts')

When the first attempt finally fails, its ``535`` keeps the slot
for the configured window:

    >>> worker.join()
    >>> result["slow"]
    (535, b'5.7.8 Authentication credentials invalid')
    >>> client2.docmd("AUTH PLAIN " + cred)
    (454, b'4.7.0 Too many authentication attempts')

And once the window has elapsed, the slot is usable again
(the next failure, of course, holds it anew):

    >>> time.sleep(2.5)
    >>> client2.docmd("AUTH PLAIN " + cred)
    (535, b'5.7.8 Authentication credentials invalid')
    >>> client2.docmd("AUTH PLAIN " + cred)
    (454, b'4.7.0 Too many authentication attempts')

    >>> _ = client1.quit()
    >>> _ = client2.quit()
    >>> controller.stop()

If you run the :class:`~aiosmtpd.smtp.SMTP` class directly instead of a
controller, you can achieve the same sharing by constructing one
:class:`~aiosmtpd.smtp.AuthRateLimiter` yourself and passing it to every
``SMTP`` instance via the :attr:`~aiosmtpd.smtp.SMTP.auth_rate_limiter`
parameter (e.g., with :func:`functools.partial`).


Example
=======

An example is provided in ``examples/authenticated_relayer``.
