# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2021-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from twisted.conch.ssh import channel, common, connection, transport, userauth
from twisted.internet import defer, protocol, reactor

if TYPE_CHECKING:
    from twisted.internet.interfaces import IAddress


class PasswordAuth(userauth.SSHUserAuthClient):
    def __init__(self, user, password, conn):
        super().__init__(user, conn)
        self.password = password

    def getPassword(self, prompt=None):
        return defer.succeed(self.password)


class CommandChannel(channel.SSHChannel):
    name = b"session"

    def __init__(self, command, done_deferred, callback, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.command = command
        self.done_deferred = done_deferred
        self.callback = callback

        self.output = b""

    def channelOpen(self, specificData: bytes) -> None:
        assert self.conn is not None
        self.conn.sendRequest(self, "exec", common.NS(self.command), wantReply=True)

    def dataReceived(self, data: bytes) -> None:
        self.output += data

    def extReceived(self, dataType: int, data: bytes) -> None:
        self.output += data

    def closeReceived(self) -> None:
        assert self.conn is not None and self.conn.transport is not None
        self.conn.transport.loseConnection()
        self.done_deferred.callback(self.output)

        # call the request client callback, if any
        if self.callback:
            self.callback(self.output)


class ClientConnection(connection.SSHConnection):
    def __init__(self, cmd, done_deferred, callback):
        super().__init__()
        self.command = cmd
        self.done_deferred = done_deferred
        self.callback = callback

    def serviceStarted(self) -> None:
        self.openChannel(
            CommandChannel(self.command, self.done_deferred, self.callback, conn=self)
        )


class ClientCommandTransport(transport.SSHClientTransport):
    def __init__(self, username, password, command, done_deferred, callback):
        self.username = username
        self.password = password
        self.command = command
        self.done_deferred = done_deferred
        self.callback = callback

    def verifyHostKey(self, hostKey, fingerprint):
        return defer.succeed(True)

    def connectionSecure(self) -> None:
        self.requestService(
            PasswordAuth(
                self.username,
                self.password,
                ClientConnection(self.command, self.done_deferred, self.callback),
            )
        )


class ClientCommandFactory(protocol.ClientFactory):
    def __init__(self, username, password, command, done_deferred, callback):
        self.username = username
        self.password = password
        self.command = command
        self.done_deferred = done_deferred
        self.callback = callback

    def buildProtocol(self, addr: IAddress | None) -> ClientCommandTransport:
        return ClientCommandTransport(
            self.username,
            self.password,
            self.command,
            self.done_deferred,
            self.callback,
        )


def execute_ssh(host, port, username, password, command, callback=None):
    done_deferred: defer.Deferred[Any] = defer.Deferred()

    factory = ClientCommandFactory(username, password, command, done_deferred, callback)
    reactor.connectTCP(host, port, factory)

    return done_deferred
