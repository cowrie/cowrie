# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2016 Thomas Nicholson <tnnich@googlemail.com>
# SPDX-FileCopyrightText: 2021-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import hashlib
import os

from twisted.conch.ssh import filetransfer
from twisted.logger import Logger

from cowrie.core.artifact import report_upload_discarded, reserve_quota
from cowrie.core.config import CowrieConfig
from cowrie.core.utils import escape_nonprintable
from cowrie.ssh_proxy.protocols import base_protocol

# Longest SFTP message the parser waits for, OpenSSH's SFTP_MAX_MSG_LENGTH:
# its sftp-server refuses anything longer. The length is the client's to
# choose, up to 4 GiB, and the message is buffered until it is complete.
MAX_MESSAGE_LENGTH = 256 * 1024

# PACKETLAYOUT = {
#     1: "SSH_FXP_INIT",
#     # ['uint32', 'version'], [['string', 'extension_name'], ['string', 'extension_data']]]
#     2: "SSH_FXP_VERSION",
#     # [['uint32', 'version'], [['string', 'extension_name'], ['string', 'extension_data']]]
#     3: "SSH_FXP_OPEN",
#     # [['uint32', 'id'], ['string', 'filename'], ['uint32', 'pflags'], ['ATTRS', 'attrs']]
#     4: "SSH_FXP_CLOSE",  # [['uint32', 'id'], ['string', 'handle']]
#     5: "SSH_FXP_READ",  # [['uint32', 'id'], ['string', 'handle'], ['uint64', 'offset'], ['uint32', 'len']]
#     6: "SSH_FXP_WRITE",
#     # [['uint32', 'id'], ['string', 'handle'], ['uint64', 'offset'], ['string', 'data']]
#     7: "SSH_FXP_LSTAT",  # [['uint32', 'id'], ['string', 'path']]
#     8: "SSH_FXP_FSTAT",  # [['uint32', 'id'], ['string', 'handle']]
#     9: "SSH_FXP_SETSTAT",  # [['uint32', 'id'], ['string', 'path'], ['ATTRS', 'attrs']]
#     10: "SSH_FXP_FSETSTAT",  # [['uint32', 'id'], ['string', 'handle'], ['ATTRS', 'attrs']]
#     11: "SSH_FXP_OPENDIR",  # [['uint32', 'id'], ['string', 'path']]
#     12: "SSH_FXP_READDIR",  # [['uint32', 'id'], ['string', 'handle']]
#     13: "SSH_FXP_REMOVE",  # [['uint32', 'id'], ['string', 'filename']]
#     14: "SSH_FXP_MKDIR",  # [['uint32', 'id'], ['string', 'path'], ['ATTRS', 'attrs']]
#     15: "SSH_FXP_RMDIR",  # [['uint32', 'id'], ['string', 'path']]
#     16: "SSH_FXP_REALPATH",  # [['uint32', 'id'], ['string', 'path']]
#     17: "SSH_FXP_STAT",  # [['uint32', 'id'], ['string', 'path']]
#     18: "SSH_FXP_RENAME",  # [['uint32', 'id'], ['string', 'oldpath'], ['string', 'newpath']]
#     19: "SSH_FXP_READLINK",  # [['uint32', 'id'], ['string', 'path']]
#     20: "SSH_FXP_SYMLINK",  # [['uint32', 'id'], ['string', 'linkpath'], ['string', 'targetpath']]
#     101: "SSH_FXP_STATUS",
#     # [['uint32', 'id'], ['uint32', 'error_code'], ['string', 'error_message'], ['string', 'language']]
#     102: "SSH_FXP_HANDLE",  # [['uint32', 'id'], ['string', 'handle']]
#     103: "SSH_FXP_DATA",  # [['uint32', 'id'], ['string', 'data']]
#     104: "SSH_FXP_NAME",
#     # [['uint32', 'id'], ['uint32', 'count'], [['string', 'filename'], ['string', 'longname'], ['ATTRS', 'attrs']]]
#     105: "SSH_FXP_ATTRS",  # [['uint32', 'id'], ['ATTRS', 'attrs']]
#     200: "SSH_FXP_EXTENDED",  # []
#     201: "SSH_FXP_EXTENDED_REPLY",  # []
# }


class SFTP(base_protocol.BaseProtocol):
    _log = Logger()
    prevID: int = 0
    packetID: int = 0
    handle: bytes = b""
    path: bytes = b""
    command: bytes = b""
    payloadSize: int = 0
    payloadOffset: int = 0
    theFile: bytearray
    parentPacket: base_protocol.BaseProtocol
    # An upload larger than download_limit_size is not captured.
    uploadLimit: int = CowrieConfig.getint(
        "honeypot", "download_limit_size", fallback=0
    )
    uploadTooLarge: bool = False

    def __init__(self, uuid, chan_name, ssh):
        super().__init__(uuid, chan_name, ssh)

        self.events = ssh.server.events
        self.downloadPath: str = CowrieConfig.get("honeypot", "download_path")

        self.clientPacket = base_protocol.BaseProtocol()
        self.serverPacket = base_protocol.BaseProtocol()

        self.parent: str
        self.offset: int = 0
        self.theFile = bytearray()
        # Directions whose stream the parser has given up on.
        self.stopped: set[str] = set()

    def parse_packet(self, parent: str, data: bytes) -> None:
        self.parent = parent

        if parent == "[SERVER]":
            self.parentPacket = self.serverPacket
        elif parent == "[CLIENT]":
            self.parentPacket = self.clientPacket
        else:
            raise ValueError

        # An SFTP message is a 4-byte big-endian length followed by that many
        # bytes. The channel splits and joins messages wherever it likes, so
        # accumulate until a whole one is present and then take every whole
        # message the buffer holds. Anything left over stays for the next call
        # rather than being read as though it belonged to this message.
        if parent in self.stopped:
            return
        packet = self.parentPacket
        packet.buffer += data

        while len(packet.buffer) >= 4:
            length = int.from_bytes(packet.buffer[:4], byteorder="big")
            if length > MAX_MESSAGE_LENGTH:
                # No SFTP server takes this message; the stream cannot be
                # followed any further, and waiting for it would buffer
                # whatever the client sends.
                self._log.info(
                    "{parent}[SFTP] Message of {length} bytes is too long, "
                    "no longer parsing this direction",
                    parent=parent,
                    length=length,
                )
                self.stopped.add(parent)
                packet.buffer = b""
                return
            if len(packet.buffer) - 4 < length:
                # The body has not all arrived yet.
                return

            packet.data = packet.buffer[4 : 4 + length]
            packet.packetSize = length
            packet.buffer = packet.buffer[4 + length :]
            self.handle_packet(parent)

    def _capture_write(self, offset: int, chunk: bytes) -> None:
        """Copy one SFTP write into the captured upload, in place, so each
        write costs its own length rather than the length of the file so far.
        A write past download_limit_size ends the capture."""
        if self.uploadTooLarge:
            return
        end = offset + len(chunk)
        if self.uploadLimit and end > self.uploadLimit:
            self.uploadTooLarge = True
            self.theFile = bytearray()
            return
        if offset >= len(self.theFile):
            # A write at or past the end is appended, as it always was here;
            # padding a gap would cost memory the client never sent.
            self.theFile += chunk
        else:
            self.theFile[offset:end] = chunk

    def handle_packet(self, parent: str) -> None:
        self.packetSize: int = self.parentPacket.packetSize
        self.data: bytes = self.parentPacket.data
        self.command: bytes

        sftp_num: int = self.extract_int(1)

        self.prevID = self.packetID
        self.packetID = self.extract_int(4)

        self.path: bytes = b""

        if sftp_num == filetransfer.FXP_OPENDIR:
            self.path = self.extract_string()

        elif sftp_num == filetransfer.FXP_REALPATH:
            self.path = self.extract_string()
            self.command = b"cd " + self.path
            self._log.info(
                "{parent}[SFTP] Entered Command: {command}",
                parent=parent,
                command=escape_nonprintable(self.command),
            )

        elif sftp_num == filetransfer.FXP_OPEN:
            self.path = self.extract_string()
            pflags = f"{self.extract_int(4):08b}"

            if pflags[6] == "1":
                self.command = b"put " + self.path
                self.theFile = bytearray()
                self.uploadTooLarge = False
                # self.out.download_started(self.uuid, self.path)
            elif pflags[7] == "1":
                self.command = b"get " + self.path
            else:
                # Unknown PFlag: novel attacker behaviour, keep visible
                # at the default log level.
                self._log.info(
                    "{parent}[SFTP] New SFTP pflag detected: {pflags!r} {data!r}",
                    parent=parent,
                    pflags=pflags,
                    data=self.data,
                )

            self._log.info(
                "{parent} [SFTP] Entered Command: {command}",
                parent=parent,
                command=escape_nonprintable(self.command),
            )

        elif sftp_num == filetransfer.FXP_READ:
            pass

        elif sftp_num == filetransfer.FXP_WRITE:
            if self.handle == self.extract_string():
                self.offset = self.extract_int(8)
                self._capture_write(self.offset, self.extract_data())

        elif sftp_num == filetransfer.FXP_HANDLE:
            if self.packetID == self.prevID:
                self.handle = self.extract_string()

        elif sftp_num == filetransfer.FXP_READDIR:
            if self.handle == self.extract_string():
                self.command = b"ls " + self.path

        elif sftp_num == filetransfer.FXP_SETSTAT:
            self.path = self.extract_string()
            self.command = self.extract_attrs() + b" " + self.path

        elif sftp_num == filetransfer.FXP_EXTENDED:
            cmd = self.extract_string()
            self.path = self.extract_string()

            if cmd == b"statvfs@openssh.com":
                self.command = b"df " + self.path
            elif cmd == b"hardlink@openssh.com":
                self.command = b"ln " + self.path + b" " + self.extract_string()
            elif cmd == b"posix-rename@openssh.com":
                self.command = b"mv " + self.path + b" " + self.extract_string()
            else:
                # UNKNOWN COMMAND: novel attacker behaviour, keep visible
                # at the default log level.
                self._log.info(
                    "{parent}[SFTP] New SFTP Extended Command detected: {cmd!r} {data!r}",
                    parent=parent,
                    cmd=cmd,
                    data=self.data,
                )

        elif sftp_num == filetransfer.FXP_EXTENDED_REPLY:
            self._log.info(
                "{parent} [SFTP] Entered Command: {command}",
                parent=parent,
                command=escape_nonprintable(self.command),
            )
            # self.out.command_entered(self.uuid, self.command)

        elif sftp_num == filetransfer.FXP_CLOSE:
            if self.handle == self.extract_string():
                if b"get" in self.command:
                    self._log.info(
                        "{parent} [SFTP] Finished Downloading: {path}",
                        parent=parent,
                        path=escape_nonprintable(self.path),
                    )
                elif b"put" in self.command:
                    self._log.info(
                        "{parent} [SFTP] Finished Uploading: {path}",
                        parent=parent,
                        path=escape_nonprintable(self.path),
                    )

                    if self.uploadTooLarge:
                        self._log.info(
                            "{parent} [SFTP] Upload larger than "
                            "download_limit_size, not stored: {path}",
                            parent=parent,
                            path=escape_nonprintable(self.path),
                        )
                        return

                    # TODO: should use artifact functions
                    shasum = hashlib.sha256(self.theFile).hexdigest()
                    outfile = os.path.join(self.downloadPath, shasum)
                    # The command line is client bytes and need not be valid
                    # UTF-8.
                    fname = self.command.decode(errors="replace").split(" ")[-1]
                    duplicate = os.path.exists(outfile)
                    stored = duplicate or reserve_quota(
                        self.downloadPath, len(self.theFile)
                    )

                    if stored and not duplicate:
                        f = open(outfile, "wb")
                        f.write(self.theFile)
                        f.close()

                    if self.events and not stored:
                        report_upload_discarded(
                            self.events,
                            shasum,
                            len(self.theFile),
                            filename=fname,
                            destfile=fname,
                        )
                    elif self.events:
                        self.events.dispatch(
                            "cowrie.session.file_upload",
                            'SFTP Uploaded file "%(filename)s" to %(outfile)s',
                            filename=fname,
                            duplicate=duplicate,
                            url=fname,
                            outfile=outfile,
                            shasum=shasum,
                            destfile=fname,
                        )

                    # if self.out.cfg.getboolean(['download', 'passive']):
                    #     # self.out.make_downloads_folder()
                    #     outfile = self.out.downloadFolder + datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")\
                    #     + "-" + self.path.split('/')[-1]
                    #     f = open(outfile, 'wb')
                    #     f.write(self.theFile)
                    #     f.close()
                    #     #self.out.file_downloaded((self.uuid, True, self.path, outfile, None))

        elif sftp_num == filetransfer.FXP_SYMLINK:
            self.command = (
                b"ln -s " + self.extract_string() + b" " + self.extract_string()
            )

        elif sftp_num == filetransfer.FXP_MKDIR:
            self.command = b"mkdir " + self.extract_string()

        elif sftp_num == filetransfer.FXP_REMOVE:
            self.command = b"rm " + self.extract_string()

        elif sftp_num == filetransfer.FXP_RMDIR:
            self.command = b"rmdir " + self.extract_string()

        elif sftp_num == filetransfer.FXP_STATUS:
            if self.packetID == self.prevID:
                code = self.extract_int(4)
                if code in [0, 1]:
                    if b"get" not in self.command and b"put" not in self.command:
                        self._log.info(
                            "{parent} [SFTP] Entered Command: {command}",
                            parent=parent,
                            command=escape_nonprintable(self.command),
                        )
                else:
                    reason = self.extract_string()
                    self._log.info(
                        "{parent} [SFTP] Failed Command: {command} Reason: {reason}",
                        parent=parent,
                        command=escape_nonprintable(self.command),
                        reason=escape_nonprintable(reason),
                    )
        else:
            self._log.debug("[SFTP] Unhandled packet: {sftp_num}", sftp_num=sftp_num)

    def extract_attrs(self) -> bytes:
        cmd: str = ""
        flags: str = f"{self.extract_int(4):08b}"

        if flags[5] == "1":
            perms = f"{self.extract_int(4):09b}"
            # log.msg(log.LPURPLE, self.parent + '[SFTP]', 'PERMS:' + perms)
            chmod = (
                str(int(perms[:3], 2))
                + str(int(perms[3:6], 2))
                + str(int(perms[6:], 2))
            )
            cmd = "chmod " + chmod
        elif flags[6] == "1":
            user = str(self.extract_int(4))
            group = str(self.extract_int(4))
            cmd = "chown " + user + ":" + group
        else:
            pass
            # Unknown attribute
            # log.msg(log.LRED, self.parent + '[SFTP]',
            #         'New SFTP Attribute detected - Please raise a HonSSH issue on github with the details: %s %s' %
            #         (flags, self.data))
        return cmd.encode()


"""
CLIENT                              SERVER

    SSH_FXP_INIT    -->
                    <--    SSH_FXP_VERSION

    SSH_FXP_OPEN    -->
                    <--    SSH_FXP_HANDLE (or SSH_FXP_STATUS if fail)

    SSH_FXP_READ    -->
                    <--    SSH_FXP_DATA (or SSH_FXP_STATUS if fail)

    SSH_FXP_WRITE   -->
                    <--    SSH_FXP_STATUS

    SSH_FXP_REMOVE  -->
                    <--    SSH_FXP_STATUS

    SSH_FXP_RENAME  -->
                    <--    SSH_FXP_STATUS

    SSH_FXP_MKDIR   -->
                    <--    SSH_FXP_STATUS

    SSH_FXP_RMDIR   -->
                    <--    SSH_FXP_STATUS

    SSH_FXP_OPENDIR -->
                    <--    SSH_FXP_HANDLE (or SSH_FXP_STATUS if fail)

    SSH_FXP_READDIR -->
                    <--    SSH_FXP_NAME (or SSH_FXP_STATUS if fail)

    SSH_FXP_STAT    -->         //Follows symlinks
                    <--    SSH_FXP_ATTRS (or SSH_FXP_STATUS if fail)

    SSH_FXP_LSTAT    -->         //Does not follow symlinks
                    <--    SSH_FXP_ATTRS (or SSH_FXP_STATUS if fail)

    SSH_FXP_FSTAT    -->         //Works on an open file/handle not a file path like (L)STAT
                    <--    SSH_FXP_ATTRS (or SSH_FXP_STATUS if fail)

    SSH_FXP_SETSTAT -->          //Sets file attributes on path
                    <--    SSH_FXP_STATUS

    SSH_FXP_FSETSTAT-->          //Sets file attributes on a handle
                    <--    SSH_FXP_STATUS

    SSH_FXP_READLINK -->        //Used to find the target of a symlink
                    <--    SSH_FXP_NAME (or SSH_FXP_STATUS if fail)

    SSH_FXP_SYMLINK  -->        //Used to create a symlink
                    <--    SSH_FXP_NAME (or SSH_FXP_STATUS if fail)

    SSH_FXP_REALPATH -->          //Relative path
                    <--    SSH_FXP_NAME (or SSH_FXP_STATUS if fail)

    SSH_FXP_CLOSE   -->                     //Closes handle not session
                    <--    SSH_FXP_STATUS
"""
