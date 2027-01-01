# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2021-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The SSH proxy's side facing the backend: logs in with the configured
# ABOUTME: account and hands backend packets to the attacker's side.

from __future__ import annotations

from typing import Any

from twisted.conch.ssh import transport
from twisted.internet import defer, protocol
from twisted.logger import Logger
from twisted.protocols.policies import TimeoutMixin

from cowrie.core.auth import proxy_backend_username
from cowrie.core.config import CowrieConfig
from cowrie.ssh_proxy.util import bin_string_to_hex, string_to_hex


def get_int(data: bytes, length: int = 4) -> int:
    return int.from_bytes(data[:length], byteorder="big")


def get_bool(data: bytes) -> bool:
    return bool(get_int(data, length=1))


def get_string(data: bytes) -> tuple[int, bytes]:
    length = get_int(data, 4)
    value = data[4 : length + 4]
    return length + 4, value


class BackendSSHFactory(protocol.ClientFactory):
    server: Any

    def buildProtocol(self, addr):
        return BackendSSHTransport(self)


class BackendSSHTransport(transport.SSHClientTransport, TimeoutMixin):
    """
    This class represents the transport layer from Cowrie's proxy to the backend SSH server. It is responsible for
    authentication to that server, and sending messages it gets to the handler.
    """

    _log = Logger()
    transport: Any

    def __init__(self, factory: BackendSSHFactory):
        self.factory: BackendSSHFactory = factory
        self.canAuth: bool = False
        self.authDone: bool = False
        self.authSent: bool = False

        # keep these from when frontend authenticates
        self.frontendTriedUsername = None
        self.frontendTriedPassword = None

    def connectionMade(self):
        self._log.info(
            "Connected to SSH backend at {host}", host=self.transport.getPeer().host
        )
        self.factory.server.client = self
        self.factory.server.sshParse.set_client(self)
        transport.SSHClientTransport.connectionMade(self)

    def verifyHostKey(self, hostKey, fingerprint):
        return defer.succeed(True)

    def connectionSecure(self):
        self._log.info("Backend Connection Secured")
        self.canAuth = True
        self.authenticateBackend()

    def authenticateBackend(self, tried_username=None, tried_password=None):
        """
        This is called when the frontend is authenticated, so as to give us the option to authenticate with the
        username and password given by the attacker.
        """

        # we keep these here in case frontend has authenticated and backend hasn't established the secure channel yet;
        # in that case, tried credentials are stored to be used whenever usearauth with backend can be performed
        if tried_username is not None:
            self.frontendTriedUsername = tried_username
            self.frontendTriedPassword = tried_password
        elif self.frontendTriedUsername is None:
            self.frontendTriedUsername = getattr(
                self.factory.server, "frontendTriedUsername", None
            )
            self.frontendTriedPassword = getattr(
                self.factory.server, "frontendTriedPassword", None
            )

        # do nothing if frontend is not authenticated, or backend has not established a secure channel
        if (
            not self.factory.server.frontendAuthenticated
            or not self.canAuth
            or self.authSent
        ):
            return

        # we authenticate with the backend using the credentials provided
        # TODO create the account in the backend before (contact the pool of VMs for example)
        # so these credentials from the config may not be needed after all
        username = proxy_backend_username(self.frontendTriedUsername)
        password = CowrieConfig.get("proxy", "backend_pass")
        self._log.info(
            "Will auth with backend as {username}",
            username=username.decode("utf-8", errors="replace"),
        )

        self.sendPacket(5, bin_string_to_hex(b"ssh-userauth"))
        payload = (
            bin_string_to_hex(username)
            + string_to_hex("ssh-connection")
            + string_to_hex("password")
            + b"\x00"
            + bin_string_to_hex(password.encode())
        )
        self.authSent = True
        self.sendPacket(50, payload)

    def connectionLost(self, reason=None):
        events = self.factory.server.events
        if events:
            if self.factory.server.pool_interface:
                events.dispatch(
                    "cowrie.proxy.client_disconnect",
                    "Lost connection with the pool backend: id %(vm_id)s",
                    vm_id=self.factory.server.pool_interface.vm_id,
                )
            else:
                events.dispatch(
                    "cowrie.proxy.client_disconnect",
                    "Lost connection with the proxy's backend: %(honey_ip)s:%(honey_port)s",
                    honey_ip=self.factory.server.backend_ip,
                    honey_port=self.factory.server.backend_port,
                )

        self.transport.connectionLost(reason)
        self.transport = None

        # if connection from frontend is not closed, do it here
        if self.factory.server.transport:
            self.factory.server.transport.loseConnection()

    def timeoutConnection(self):
        """
        Make sure all sessions time out eventually.
        Timeout is reset when authentication succeeds.
        """
        self._log.info("Timeout reached in BackendSSHTransport")
        self.transport.loseConnection()
        self.factory.server.transport.loseConnection()

    def dispatchMessage(self, messageNum, payload):
        if messageNum == 6:  # SSH_MSG_SERVICE_ACCEPT
            return
        if messageNum == 52 and self.authSent:  # SSH_MSG_USERAUTH_SUCCESS
            self.authDone = True
            self.factory.server.to_backend.release()
            return
        if messageNum == 51 and self.authSent:  # SSH_MSG_USERAUTH_FAILURE
            self._log.info("Backend authentication failed")
            self.transport.loseConnection()
            return

        if messageNum == 98:
            # looking for RFC 4254 - 6.10. Returning Exit Status
            pointer = 4  # ignore recipient_channel
            leng, message = get_string(payload[pointer:])

            if message == b"exit-status":
                pointer += leng + 1  # also boolean ignored
                exit_status = get_int(payload[pointer:])
                self._log.debug("exitCode: {exit_status}", exit_status=exit_status)

        if transport.SSHClientTransport.isEncrypted(self, "both"):
            self.packet_buffer(messageNum, payload)
        else:
            transport.SSHClientTransport.dispatchMessage(self, messageNum, payload)

    def packet_buffer(self, message_num: int, payload: bytes) -> None:
        """
        Send a backend packet to the frontend, holding it until the attacker
        has logged in to the proxy.
        """
        self.factory.server.to_frontend.put((message_num, payload))
