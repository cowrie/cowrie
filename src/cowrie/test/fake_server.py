# SPDX-FileCopyrightText: 2016 Dave Germiquet
# SPDX-FileCopyrightText: 2016-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from cowrie.shell import fs
from cowrie.shell.server import BackgroundJobs, CpuAllowance, ExpansionAllowance


class FakeServer:
    """FakeServer class.

    @ivar hostname Servers Host Name
    @ivar fs File System for cowrie to use
    """

    def __init__(self):
        self.arch = "linux-x64-lsb"
        self.hostname = "unitTest"

        self.fs = fs.HoneyPotFilesystem("arch", "/root")
        self.cpu = CpuAllowance()
        self.expansion = ExpansionAllowance()
        self.jobs = BackgroundJobs()
        self.process = None

    def initFileSystem(self, home: str) -> None:
        """The filesystem is already created in __init__; sessions call this
        before use."""


class FakeAvatar:
    """FakeAvatar class.

    @var avatar itself
    @ivar server server configuration
    @var fs File System for cowrie to use
    @var environ for user
    @var uid for user
    """

    def __init__(self, server):
        self.avatar = self
        self.server = server

        self.uid = 0
        self.gid = 0
        self.home = "/root"
        self.username = "root"
        self.environ = {
            "LOGNAME": self.username,
            "USER": self.username,
            "HOME": self.home,
            "TMOUT": "1800",
        }
        if self.uid == 0:
            self.environ["PATH"] = (
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            )
        else:
            self.environ["PATH"] = (
                "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
            )
        self.windowSize = [25, 80]
