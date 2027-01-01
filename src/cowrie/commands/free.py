# SPDX-FileCopyrightText: 2015-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The free command: reports memory and swap use from the emulated
# ABOUTME: machine's /proc/meminfo.

"""
This module ...
"""

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

HEADER = (
    "               total        used        free      shared  buff/cache   available\n"
)

USAGE = """
Usage:
 free [options]

Options:
 -b, --bytes         show output in bytes
     --kilo          show output in kilobytes
     --mega          show output in megabytes
     --giga          show output in gigabytes
     --tera          show output in terabytes
     --peta          show output in petabytes
 -k, --kibi          show output in kibibytes
 -m, --mebi          show output in mebibytes
 -g, --gibi          show output in gibibytes
     --tebi          show output in tebibytes
     --pebi          show output in pebibytes
 -h, --human         show human-readable output
     --si            use powers of 1000 not 1024
 -l, --lohi          show detailed low and high memory statistics
 -t, --total         show total for RAM + swap
 -s N, --seconds N   repeat printing every N seconds
 -c N, --count N     repeat printing N times, then exit
 -w, --wide          wide output

     --help     display this help and exit
 -V, --version  output version information and exit

For more details see free(1).
"""

# Unit options and the power of the base that a byte count is divided by.
# The decimal options also switch the base to 1000.
UNIT_EXPONENTS = {
    "-b": (1024, 0),
    "--bytes": (1024, 0),
    "-k": (1024, 1),
    "--kibi": (1024, 1),
    "-m": (1024, 2),
    "--mebi": (1024, 2),
    "-g": (1024, 3),
    "--gibi": (1024, 3),
    "--tebi": (1024, 4),
    "--pebi": (1024, 5),
    "--kilo": (1000, 1),
    "--mega": (1000, 2),
    "--giga": (1000, 3),
    "--tera": (1000, 4),
    "--peta": (1000, 5),
}

HUMAN_UNITS = "KMGTP"


def scale_size(kib: int, exponent: int, human: bool, base: int = 1024) -> str:
    """
    Format a size given in kB the way procps 4.0.2's free does: a whole number
    of the chosen unit, or with -h the shortest of "1.5Gi" or "974Mi" that
    fits in five characters. With --si the units are powers of 1000 and
    lose the i, as in "8.4G".
    """
    size = kib * 1024
    if not human:
        return str(size // base**exponent)
    if len(f"{size}B") <= 4:
        return f"{size}B"
    suffix = "i" if base == 1024 else ""
    max_len = 5 if base == 1024 else 4
    text = ""
    for power, unit in enumerate(HUMAN_UNITS, start=1):
        value = size / base**power
        text = f"{value:.1f}{unit}{suffix}"
        if len(text) <= max_len:
            return text
        text = f"{int(value)}{unit}{suffix}"
        if len(text) <= max_len:
            return text
    return text


class Command_free(HoneyPotCommand):
    """
    free
    """

    def call(self) -> None:
        try:
            opts, args = getopt.gnu_getopt(
                self.args,
                "bkmghtlwV",
                [
                    "bytes",
                    "kilo",
                    "mega",
                    "giga",
                    "tera",
                    "peta",
                    "kibi",
                    "mebi",
                    "gibi",
                    "tebi",
                    "pebi",
                    "human",
                    "si",
                    "total",
                    "lohi",
                    "wide",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            self.usage_error(self.describe(err))
            return
        if args:
            # free takes no operand; procps prints the usage and fails.
            self.errorWrite(USAGE)
            self.exit_code = 1
            return

        base = 1024
        si = False
        exponent = 1
        human = False
        total = False
        lohi = False
        wide = False
        for name, _value in opts:
            if name == "--help":
                self.write(USAGE)
                return
            if name in ("-V", "--version"):
                self.write("free from procps-ng 4.0.2\n")
                return
            if name in ("-h", "--human"):
                human = True
            elif name == "--si":
                si = True
            elif name in ("-t", "--total"):
                total = True
            elif name in ("-l", "--lohi"):
                lohi = True
            elif name in ("-w", "--wide"):
                wide = True
            else:
                base, exponent = UNIT_EXPONENTS[name]
        if si:
            base = 1000
        self.do_free(exponent, human, base, total, lohi, wide)

    def describe(self, err: getopt.GetoptError) -> str:
        long_option = err.msg.startswith("option --")
        if err.msg.endswith("must not have an argument"):
            return f"option '--{err.opt}' doesn't allow an argument"
        if "not a unique prefix" in err.msg:
            return f"option '--{err.opt}' is ambiguous"
        if long_option:
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage_error(self, message: str) -> None:
        self.errorWrite(f"free: {message}\n{USAGE}")
        self.exit_code = 1

    def do_free(
        self,
        exponent: int = 1,
        human: bool = False,
        base: int = 1024,
        total: bool = False,
        lohi: bool = False,
        wide: bool = False,
    ) -> None:
        """
        print free statistics
        """

        # Get the emulated machine's memstats
        try:
            stats = self.get_free_stats()
        except FileNotFound:
            self.errorWrite(
                "free: Memory information file /proc/meminfo does not exist\n"
            )
            self.exit_code = 1
            return

        # Derived figures as procps 4.0.2 computes them
        available = stats["MemAvailable"]
        if available > stats["MemTotal"]:
            available = stats["MemFree"]
        used = stats["MemTotal"] - available
        if used < 0:
            used = stats["MemTotal"] - stats["MemFree"]
        buff_cache = stats["Buffers"] + stats["Cached"] + stats["SReclaimable"]
        swap_used = stats["SwapTotal"] - stats["SwapFree"]

        def row(label: str, sizes: list[int]) -> str:
            cells = [scale_size(size, exponent, human, base) for size in sizes]
            return f"{label:<9}" + " ".join(f"{cell:>11}" for cell in cells) + "\n"

        if wide:
            header = (
                "               total        used        free      shared"
                "     buffers       cache   available\n"
            )
            mem = [
                stats["MemTotal"],
                used,
                stats["MemFree"],
                stats["Shmem"],
                stats["Buffers"],
                stats["Cached"] + stats["SReclaimable"],
                available,
            ]
        else:
            header = HEADER
            mem = [
                stats["MemTotal"],
                used,
                stats["MemFree"],
                stats["Shmem"],
                buff_cache,
                available,
            ]
        output = header + row("Mem:", mem)
        if lohi:
            output += row(
                "Low:",
                [
                    stats["MemTotal"],
                    stats["MemTotal"] - stats["MemFree"],
                    stats["MemFree"],
                ],
            ) + row("High:", [0, 0, 0])
        output += row("Swap:", [stats["SwapTotal"], swap_used, stats["SwapFree"]])
        if total:
            output += row(
                "Total:",
                [
                    stats["MemTotal"] + stats["SwapTotal"],
                    used + swap_used,
                    stats["MemFree"] + stats["SwapFree"],
                ],
            )
        self.write(output)

    def get_free_stats(self) -> dict[str, int]:
        """
        Get the free stats from the emulated /proc/meminfo.

        Like procps, a field that is missing or unreadable counts as 0, and a
        kernel without MemAvailable reports MemFree as available.
        Raises FileNotFound when /proc/meminfo does not exist.
        """
        mem_info_map = dict.fromkeys(
            [
                "Buffers",
                "Cached",
                "SReclaimable",
                "MemTotal",
                "MemFree",
                "SwapTotal",
                "SwapFree",
                "Shmem",
                "MemAvailable",
            ],
            0,
        )
        meminfo = self.fs.file_contents("/proc/meminfo").decode(errors="replace")
        for line in meminfo.splitlines():
            key, _, value = line.partition(":")
            fields = value.split()
            if key in mem_info_map and fields and fields[0].isdigit():
                mem_info_map[key] = int(fields[0])

        if mem_info_map["MemAvailable"] == 0:
            mem_info_map["MemAvailable"] = mem_info_map["MemFree"]

        # Sizes are in kB, as /proc/meminfo gives them
        return mem_info_map


commands["/usr/bin/free"] = Command_free
commands["free"] = Command_free
