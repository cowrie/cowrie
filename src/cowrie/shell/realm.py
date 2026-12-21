# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from twisted.conch.interfaces import IConchUser
from twisted.conch.telnet import ITelnetProtocol
from twisted.cred.portal import IRealm
from zope.interface import implementer

from cowrie.shell import avatar as shellavatar
from cowrie.shell import server as shellserver
from cowrie.shell import telnet


@implementer(IRealm)
class HoneyPotRealm:
    def __init__(self) -> None:
        pass

    def requestAvatar(self, avatarId, _mind, *interfaces):
        if IConchUser in interfaces:
            serv = shellserver.CowrieServer(self)
            conch_user = shellavatar.CowrieUser(avatarId, serv)
            return interfaces[0], conch_user, conch_user.logout
        if ITelnetProtocol in interfaces:
            serv = shellserver.CowrieServer(self)
            telnet_user = telnet.HoneyPotTelnetSession(avatarId, serv)
            return interfaces[0], telnet_user, telnet_user.logout
        raise NotImplementedError
