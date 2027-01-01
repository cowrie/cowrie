# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2021 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Logs the attacker in to the SSH proxy and records the password they
# ABOUTME: tried, then starts the proxy's own login to the backend.

from __future__ import annotations

from typing import Any

from twisted.conch.ssh.common import getNS

from cowrie.ssh import userauth


# object is added for Python 2.7 compatibility (#1198) - as is super with args
class ProxySSHAuthServer(userauth.HoneyPotSSHUserAuthServer):
    transport: Any

    def __init__(self):
        super().__init__()
        self.triedPassword = None

    def auth_password(self, packet):
        """
        Overridden to get password
        """
        self.triedPassword = getNS(packet[1:])[0]

        return super().auth_password(packet)

    def _cbFinishedAuth(self, result):
        """
        We only want to return a success to the user, no service needs to be set.
        Those will be proxied back to the backend.
        """
        self.transport.sendPacket(52, b"")
        self.transport.frontendAuthenticated = True
        self.transport.frontendTriedUsername = getattr(self, "user", None)
        self.transport.frontendTriedPassword = self.triedPassword
        # send backend packets that were waiting for the attacker to log in
        self.transport.to_frontend.release()

        # TODO store this somewhere else, and do not call from here
        if self.transport.sshParse.client:
            self.transport.sshParse.client.authenticateBackend(
                self.transport.frontendTriedUsername, self.triedPassword
            )
