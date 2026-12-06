# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Examples for hot TLS context rotation with ``Controller(rotate_tls=True)``.

* ``smtps_server.py``    -- implicit SMTPS (``ssl_context``).
* ``starttls_server.py``  -- STARTTLS (``tls_context``).
* ``client.py``           -- sends a test message over either mode.

Both servers rotate to the bundled ``server_alt`` certificate on
``SIGUSR1`` (or automatically after ``--rotate-after`` seconds), while the
listener keeps accepting connections and sessions already in progress are
never interrupted.
"""
