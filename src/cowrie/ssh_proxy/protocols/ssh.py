# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2016 Thomas Nicholson <tnnich@googlemail.com>
# SPDX-FileCopyrightText: 2021-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import uuid
from typing import Any

from twisted.conch.ssh import connection, transport, userauth
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.core.utils import escape_nonprintable
from cowrie.ssh_proxy.protocols import (
    base_protocol,
    exec_term,
    port_forward,
    sftp,
    term,
)
from cowrie.ssh_proxy.util import int_to_hex, string_to_hex

PACKETLAYOUT = (
    transport.messages
    | connection.messages
    | userauth.SSHUserAuthServer.protocolMessages
)

# PACKETLAYOUT = {
#     1: "SSH_MSG_DISCONNECT",  # ['uint32', 'reason_code'], ['string', 'reason'], ['string', 'language_tag']
#     2: "SSH_MSG_IGNORE",  # ['string', 'data']
#     3: "SSH_MSG_UNIMPLEMENTED",  # ['uint32', 'seq_no']
#     4: "SSH_MSG_DEBUG",  # ['boolean', 'always_display']
#     5: "SSH_MSG_SERVICE_REQUEST",  # ['string', 'service_name']
#     6: "SSH_MSG_SERVICE_ACCEPT",  # ['string', 'service_name']
#     7: "SSH_MSG_EXT_INFO",  # ['TODO', 'TODO']
#     20: "SSH_MSG_KEXINIT",  # ['string', 'service_name']
#     21: "SSH_MSG_NEWKEYS",
#     50: "SSH_MSG_USERAUTH_REQUEST",  # ['string', 'username'], ['string', 'service_name'], ['string', 'method_name']
#     51: "SSH_MSG_USERAUTH_FAILURE",  # ['name-list', 'authentications'], ['boolean', 'partial_success']
#     52: "SSH_MSG_USERAUTH_SUCCESS",  #
#     53: "SSH_MSG_USERAUTH_BANNER",  # ['string', 'message'], ['string', 'language_tag']
#     60: "SSH_MSG_USERAUTH_INFO_REQUEST",  # ['string', 'name'], ['string', 'instruction'],
#     # ['string', 'language_tag'], ['uint32', 'num-prompts'],
#     # ['string', 'prompt[x]'], ['boolean', 'echo[x]']
#     61: "SSH_MSG_USERAUTH_INFO_RESPONSE",  # ['uint32', 'num-responses'], ['string', 'response[x]']
#     80: "SSH_MSG_GLOBAL_REQUEST",  # ['string', 'request_name'], ['boolean', 'want_reply']  #tcpip-forward
#     81: "SSH_MSG_REQUEST_SUCCESS",
#     82: "SSH_MSG_REQUEST_FAILURE",
#     90: "SSH_MSG_CHANNEL_OPEN",  # ['string', 'channel_type'], ['uint32', 'sender_channel'],
#     # ['uint32', 'initial_window_size'], ['uint32', 'maximum_packet_size'],
#     91: "SSH_MSG_CHANNEL_OPEN_CONFIRMATION",  # ['uint32', 'recipient_channel'], ['uint32', 'sender_channel'],
#     # ['uint32', 'initial_window_size'], ['uint32', 'maximum_packet_size']
#     92: "SSH_MSG_CHANNEL_OPEN_FAILURE",  # ['uint32', 'recipient_channel'], ['uint32', 'reason_code'],
#     # ['string', 'reason'], ['string', 'language_tag']
#     93: "SSH_MSG_CHANNEL_WINDOW_ADJUST",  # ['uint32', 'recipient_channel'], ['uint32', 'additional_bytes']
#     94: "SSH_MSG_CHANNEL_DATA",  # ['uint32', 'recipient_channel'], ['string', 'data']
#     95: "SSH_MSG_CHANNEL_EXTENDED_DATA",  # ['uint32', 'recipient_channel'],
#     # ['uint32', 'data_type_code'], ['string', 'data']
#     96: "SSH_MSG_CHANNEL_EOF",  # ['uint32', 'recipient_channel']
#     97: "SSH_MSG_CHANNEL_CLOSE",  # ['uint32', 'recipient_channel']
#     98: "SSH_MSG_CHANNEL_REQUEST",  # ['uint32', 'recipient_channel'], ['string', 'request_type'],
#     # ['boolean', 'want_reply']
#     99: "SSH_MSG_CHANNEL_SUCCESS",
#     100: "SSH_MSG_CHANNEL_FAILURE",
# }


class SSH(base_protocol.BaseProtocol):
    _log = Logger()

    def __init__(self, server):
        super().__init__()

        self.channels: list[dict[str, Any]] = []
        self.username: bytes = b""
        self.password: bytes = b""
        self.auth_type: bytes = b""
        self.service: bytes = b""

        self.sendOn: bool = False
        self.expect_password = 0
        self.server = server
        self.client = None
        self.log_raw = CowrieConfig.getboolean("proxy", "log_raw", fallback=False)

    def set_client(self, client):
        self.client = client

    def parse_num_packet(self, parent: str, message_num: int, payload: bytes) -> None:
        self.data = payload
        self.packetSize = len(payload)
        self.sendOn = True

        if parent == "[SERVER]":
            direction = "PROXY -> BACKEND"
        else:
            direction = "BACKEND -> PROXY"

        if self.log_raw and self.server.events:
            self.server.events.dispatch(
                "cowrie.proxy.ssh",
                "%(direction)s - %(packet)s - %(payload)s",
                direction=direction,
                packet=PACKETLAYOUT[message_num].ljust(37),
                payload=repr(payload),
            )

        if message_num == transport.MSG_SERVICE_REQUEST:
            service = self.extract_string()
            if service == b"ssh-userauth":
                self.sendOn = False

        elif message_num == userauth.MSG_USERAUTH_BANNER:
            self.sendOn = False

        elif message_num == transport.MSG_EXT_INFO:
            extensioncount: int = self.extract_int(4)
            for _ in range(extensioncount):
                self._log.debug(
                    "SSH_MSG_EXT_INFO: {name!r}={value!r}",
                    name=self.extract_string(),
                    value=self.extract_string(),
                )
            self.sendOn = False

        # - UserAuth
        elif message_num == userauth.MSG_USERAUTH_REQUEST:
            self.sendOn = False
            self.username = self.extract_string()
            self.extract_string()  # service
            self.auth_type = self.extract_string()

            if self.auth_type == b"password":
                self.extract_bool()
                self.password = self.extract_string()
                # self.server.sendPacket(52, b'')

            elif self.auth_type == b"publickey":
                self.sendOn = False
                self.server.sendPacket(51, string_to_hex("password") + chr(0).encode())

        elif message_num == userauth.MSG_USERAUTH_FAILURE:
            self.sendOn = False
            auth_list = self.extract_string()

            if b"publickey" in auth_list:
                self._log.info("[SSH] Detected Public Key Auth - Disabling!")
                payload = string_to_hex("password") + chr(0).encode()
                # self.server.sendPacket(51, payload)

        elif message_num == userauth.MSG_USERAUTH_SUCCESS:
            self.sendOn = False

        elif message_num == userauth.MSG_USERAUTH_INFO_REQUEST:
            self.sendOn = False
            self.auth_type = b"keyboard-interactive"
            self.extract_string()
            self.extract_string()
            self.extract_string()
            num_prompts = self.extract_int(4)
            for i in range(0, num_prompts):
                request = self.extract_string()
                self.extract_bool()

                if b"password" in request.lower():
                    self.expect_password = i

        elif message_num == userauth.MSG_USERAUTH_INFO_RESPONSE:
            self.sendOn = False
            num_responses = self.extract_int(4)
            for i in range(0, num_responses):
                response = self.extract_string()
                if i == self.expect_password:
                    self.password = response

        # - End UserAuth
        # - Channels
        elif message_num == connection.MSG_CHANNEL_OPEN:
            channel_type = self.extract_string()
            channel_id = self.extract_int(4)

            self._log.debug(
                "got channel {channel_type!r} request", channel_type=channel_type
            )

            if channel_type == b"session":
                # if using an interactive session reset frontend timeout
                self.server.setTimeout(
                    CowrieConfig.getint("honeypot", "interactive_timeout", fallback=300)
                )

                self.create_channel(parent, channel_id, channel_type)

            elif channel_type == b"direct-tcpip" or channel_type == b"forwarded-tcpip":
                self.extract_int(4)
                self.extract_int(4)

                dst_ip = self.extract_string()
                dst_port = self.extract_int(4)

                src_ip = self.extract_string()
                src_port = self.extract_int(4)

                if CowrieConfig.getboolean("ssh", "forwarding"):
                    if self.server.events:
                        self.server.events.dispatch(
                            "cowrie.direct-tcpip.request",
                            "direct-tcp connection request to %(dst_ip)s:%(dst_port)s "
                            "from %(orig_ip)s:%(orig_port)s",
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                            orig_ip=src_ip,
                            orig_port=src_port,
                        )

                    the_uuid = uuid.uuid4().hex
                    self.create_channel(parent, channel_id, channel_type)

                    if parent == "[SERVER]":
                        other_parent = "[CLIENT]"
                        the_name = "[LPRTF" + str(channel_id) + "]"
                    else:
                        other_parent = "[SERVER]"
                        the_name = "[RPRTF" + str(channel_id) + "]"

                    channel = self.get_channel(channel_id, other_parent)
                    channel["name"] = the_name
                    channel["session"] = port_forward.PortForward(
                        the_uuid, channel["name"], self
                    )

                else:
                    self._log.info(
                        "[SSH] Detected Port Forwarding Channel - Disabling!"
                    )
                    if self.server.events:
                        self.server.events.dispatch(
                            "cowrie.direct-tcpip.data",
                            "discarded direct-tcp forward request %(id)s to %(dst_ip)s:%(dst_port)s ",
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                        )

                    self.sendOn = False
                    self.send_back(
                        parent,
                        92,
                        int_to_hex(channel_id)
                        + int_to_hex(1)
                        + string_to_hex("open failed")
                        + int_to_hex(0),
                    )
            else:
                # UNKNOWN CHANNEL TYPE
                if channel_type not in [b"exit-status"]:
                    self._log.info(
                        "[SSH Unknown Channel Type Detected - {channel_type!r}",
                        channel_type=channel_type,
                    )

        elif message_num == connection.MSG_CHANNEL_OPEN_CONFIRMATION:
            channel = self.get_channel(self.extract_int(4), parent)
            # SENDER
            sender_id = self.extract_int(4)

            if parent == "[SERVER]":
                channel["serverID"] = sender_id
            elif parent == "[CLIENT]":
                channel["clientID"] = sender_id
                # CHANNEL OPENED

        elif message_num == connection.MSG_CHANNEL_OPEN_FAILURE:
            channel = self.get_channel(self.extract_int(4), parent)
            self.channels.remove(channel)
            # CHANNEL FAILED TO OPEN

        elif message_num == connection.MSG_CHANNEL_REQUEST:
            channel = self.get_channel(self.extract_int(4), parent)
            channel_type = self.extract_string()
            the_uuid = uuid.uuid4().hex

            if channel_type == b"shell":
                channel["name"] = "[TERM" + str(channel["serverID"]) + "]"
                channel["session"] = term.Term(
                    the_uuid, channel["name"], self, channel["clientID"]
                )
                self._log.debug(
                    "MSG_CHANNEL_REQUEST: {channel_type!r}", channel_type=channel_type
                )

            elif channel_type == b"exec":
                channel["name"] = "[EXEC" + str(channel["serverID"]) + "]"
                self.extract_bool()
                command = self.extract_string()
                channel["session"] = exec_term.ExecTerm(
                    the_uuid, channel["name"], self, channel["serverID"], command
                )
                self._log.debug(
                    "MSG_CHANNEL_REQUEST: {channel_type!r}: {command!r}",
                    channel_type=channel_type,
                    command=command,
                )

            elif channel_type == b"subsystem":
                self.extract_bool()
                subsystem = self.extract_string()
                self._log.debug(
                    "MSG_CHANNEL_REQUEST: {channel_type!r}: {subsystem!r}",
                    channel_type=channel_type,
                    subsystem=subsystem,
                )

                if subsystem == b"sftp":
                    if CowrieConfig.getboolean("ssh", "sftp_enabled"):
                        channel["name"] = "[SFTP" + str(channel["serverID"]) + "]"
                        # self.out.channel_opened(the_uuid, channel['name'])
                        channel["session"] = sftp.SFTP(the_uuid, channel["name"], self)
                    else:
                        # log.msg(log.LPURPLE, '[SSH]', 'Detected SFTP Channel Request - Disabling!')
                        self.sendOn = False
                        self.send_back(parent, 100, int_to_hex(channel["serverID"]))
                else:
                    # UNKNOWN SUBSYSTEM
                    self._log.debug(
                        "MSG_CHANNEL_REQUEST: {channel_type!r}: {subsystem!r}",
                        channel_type=channel_type,
                        subsystem=subsystem,
                    )
                    self._log.info(
                        "[SSH] Unknown Subsystem Type Detected - {subsystem}",
                        subsystem=escape_nonprintable(subsystem),
                    )
            elif channel_type == b"env":
                _ = self.extract_bool()
                var = self.extract_string()
                value = self.extract_string()
                # Attacker-supplied environment variables are a signal,
                # not protocol trace; keep visible at the default level.
                self._log.info(
                    "MSG_CHANNEL_REQUEST: env: {var}={value}",
                    var=escape_nonprintable(var),
                    value=escape_nonprintable(value),
                )

            else:
                # UNKNOWN CHANNEL REQUEST TYPE
                if channel_type not in [
                    b"window-change",
                    b"pty-req",
                    b"exit-status",
                    b"exit-signal",
                ]:
                    self._log.info(
                        "[SSH] Unknown Channel Request Type Detected - {channel_type}",
                        channel_type=escape_nonprintable(channel_type),
                    )

        elif message_num == connection.MSG_CHANNEL_FAILURE:
            pass

        elif message_num == connection.MSG_CHANNEL_CLOSE:
            channel = self.get_channel(self.extract_int(4), parent)
            # Is this needed?!
            channel[parent] = True

            if "[SERVER]" in channel and "[CLIENT]" in channel:
                # CHANNEL CLOSED
                if channel["session"] is not None:
                    self._log.debug("remote close")
                    channel["session"].channel_closed()

                self.channels.remove(channel)
        # - END Channels
        # - ChannelData
        elif message_num == connection.MSG_CHANNEL_DATA:
            channel = self.get_channel(self.extract_int(4), parent)
            channel["session"].parse_packet(parent, self.extract_string())

        elif message_num == connection.MSG_CHANNEL_EXTENDED_DATA:
            channel = self.get_channel(self.extract_int(4), parent)
            self.extract_int(4)
            channel["session"].parse_packet(parent, self.extract_string())
        # - END ChannelData

        elif message_num == connection.MSG_GLOBAL_REQUEST:
            channel_type = self.extract_string()
            if channel_type == b"tcpip-forward":
                if not CowrieConfig.getboolean("ssh", "forwarding"):
                    self.sendOn = False
                    self.send_back(parent, 82, b"")
            elif channel_type == b"hostkeys-00@openssh.com":
                # The backend advertises its host keys for OpenSSH host-key
                # rotation (UpdateHostKeys). The proxy cannot relay this: the
                # prove-ownership signatures are bound to the backend's session
                # id, which differs from the frontend's, so the attacker's
                # client reports "bad signature" for each host key. Drop the
                # advertisement so rotation is never attempted.
                self.sendOn = False
            elif channel_type == b"hostkeys-prove-00@openssh.com":
                # A client that still asks the server to prove key ownership:
                # drop it and fail the request if a reply was expected, so the
                # client does not wait on a proof the proxy cannot produce.
                want_reply = self.extract_bool()
                self.sendOn = False
                if want_reply:
                    self.send_back(parent, 82, b"")

        else:
            self._log.debug(
                "Unhandled SSH packet: {message_num}", message_num=message_num
            )

        if self.sendOn:
            if parent == "[SERVER]":
                if self.client is not None:
                    self.client.sendPacket(message_num, payload)
            else:
                self.server.sendPacket(message_num, payload)

    def send_back(self, parent: str, message_num: int, payload: bytes) -> None:
        if parent == "[SERVER]":
            direction = "PROXY -> FRONTEND"
        else:
            direction = "PROXY -> BACKEND"

            if self.server.events:
                self.server.events.dispatch(
                    "cowrie.proxy.ssh",
                    "%(direction)s - %(packet)s - %(payload)s",
                    direction=direction,
                    packet=PACKETLAYOUT[message_num].ljust(37),
                    payload=repr(payload),
                )

        if parent == "[SERVER]":
            self.server.sendPacket(message_num, payload)
        elif parent == "[CLIENT]" and self.client is not None:
            self.client.sendPacket(message_num, payload)

    def create_channel(self, parent, channel_id, channel_type, session=None):
        if parent == "[SERVER]":
            self.channels.append(
                {"serverID": channel_id, "type": channel_type, "session": session}
            )
        elif parent == "[CLIENT]":
            self.channels.append(
                {"clientID": channel_id, "type": channel_type, "session": session}
            )

    def get_channel(self, channel_num: int, parent: str) -> dict[str, Any]:
        the_channel = None
        for channel in self.channels:
            if parent == "[CLIENT]":
                search = "serverID"
            else:
                search = "clientID"

            if channel[search] == channel_num:
                the_channel = channel
                break
        if the_channel is None:
            raise KeyError
        else:
            return the_channel
