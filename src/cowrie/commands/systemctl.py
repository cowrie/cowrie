# SPDX-FileCopyrightText: 2026 Ahmad Adeel Sair
#
# SPDX-License-Identifier: BSD-3-Clause

"""
systemctl of systemd 252 (Debian 12) for the units the process list shows,
and for unit files written to the fake filesystem.

Jobs (start, stop, restart, reload and their variants), daemon-reload and
is-active behave as they do on Debian 12 and keep each unit's state for the
session. Messages and exit codes come from systemd v252: systemctl's
start-unit.c, util.c and is-active.c, and the manager's dbus-unit.c and
transaction.c. Other verbs succeed without output, as `service` does.
"""

from __future__ import annotations

import fnmatch
import getopt
import weakref
from typing import TYPE_CHECKING

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound, PermissionDenied, TooManyLevels

if TYPE_CHECKING:
    from collections.abc import Iterator

commands: dict[str, type[HoneyPotCommand]] = {}

# The units of the services in the process list (cmdoutput.json), named as
# Debian 12's packages name them: unit -> (aliases, has ExecReload=).
# exim4 has no unit file: systemd-sysv-generator makes one from its init
# script, whose usage line offers reload.
UNITS: dict[str, tuple[tuple[str, ...], bool]] = {
    "acpid.service": ((), False),
    "atd.service": ((), False),
    "cron.service": ((), False),
    "epmd.service": ((), False),
    "exim4.service": ((), True),
    "getty@tty1.service": ((), False),
    "mariadb.service": ((), False),
    "nfs-idmapd.service": ((), False),
    "nginx.service": ((), True),
    "rpc-statd.service": ((), False),
    "rpcbind.service": ((), False),
    "rsyslog.service": (("syslog.service",), False),
    "ssh.service": (("sshd.service",), True),
    "systemd-journald.service": ((), False),
    "systemd-logind.service": ((), False),
    "systemd-udevd.service": ((), True),
    "vboxadd-service.service": ((), False),
}
ALIASES = {alias: unit for unit, (aliases, _) in UNITS.items() for alias in aliases}

# Where systemd 252 looks for system unit files, in order.
UNIT_PATHS = (
    "/etc/systemd/system",
    "/run/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
)

UNIT_TYPES = (
    "service",
    "mount",
    "swap",
    "socket",
    "target",
    "device",
    "automount",
    "timer",
    "path",
    "slice",
    "scope",
)

VALID_CHARS = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ:-_.\\"
)
GLOB_CHARS = frozenset("*?[")

# systemctl verb -> the job type its messages name (start-unit.c).
JOB_VERBS = {
    "start": "start",
    "stop": "stop",
    "condstop": "stop",
    "reload": "reload",
    "restart": "restart",
    "try-restart": "try-restart",
    "condrestart": "try-restart",
    "reload-or-restart": "reload-or-restart",
    "try-reload-or-restart": "reload-or-try-restart",
    "reload-or-try-restart": "reload-or-try-restart",
    "condreload": "reload-or-try-restart",
    "force-reload": "reload-or-try-restart",
}

# The other verbs of systemctl 252. They succeed without output.
OTHER_VERBS = frozenset(
    (
        "list-units list-unit-files list-automounts list-sockets list-timers "
        "list-jobs list-machines clear-jobs cancel isolate kill clean freeze "
        "thaw is-failed show cat status help log-level log-target "
        "service-log-level service-log-target service-watchdogs "
        "show-environment set-environment unset-environment "
        "import-environment halt poweroff reboot kexec suspend hibernate "
        "hybrid-sleep suspend-then-hibernate default rescue emergency exit "
        "reset-failed enable disable is-enabled reenable preset preset-all "
        "mask unmask link revert switch-root list-dependencies set-default "
        "get-default set-property is-system-running add-wants add-requires "
        "edit bind mount-image"
    ).split()
)

SHORT_OPTIONS = "ht:p:P:alqfs:H:M:n:o:iTr"
LONG_OPTIONS = [
    "help",
    "version",
    "type=",
    "property=",
    "all",
    "reverse",
    "after",
    "before",
    "show-types",
    "failed",
    "full",
    "job-mode=",
    "fail",
    "irreversible",
    "ignore-dependencies",
    "ignore-inhibitors",
    "check-inhibitors=",
    "value",
    "user",
    "system",
    "global",
    "wait",
    "no-block",
    "legend=",
    "no-legend",
    "no-pager",
    "no-wall",
    "dry-run",
    "quiet",
    "root=",
    "image=",
    "force",
    "no-reload",
    "kill-whom=",
    "signal=",
    "no-ask-password",
    "host=",
    "machine=",
    "runtime",
    "lines=",
    "output=",
    "plain",
    "state=",
    "recursive",
    "with-dependencies",
    "preset-mode=",
    "firmware-setup",
    "boot-loader-menu=",
    "boot-loader-entry=",
    "now",
    "message=",
    "show-transaction",
    "what=",
    "reboot-argument=",
    "timestamp=",
    "read-only",
    "mkdir",
    "marked",
]

# Exit codes of systemd's exit-status.h and of `is-active` (LSB).
EXIT_FAILURE = 1
EXIT_PROGRAM_NOT_RUNNING = 3
EXIT_NOTIMPLEMENTED = 3
EXIT_NOTINSTALLED = 5

# Unit states that differ from the start of the session: unit -> active.
_states: weakref.WeakKeyDictionary[object, dict[str, bool]] = (
    weakref.WeakKeyDictionary()
)


def _escape_char(char: str) -> str:
    return "".join(f"\\x{byte:02x}" for byte in char.encode("utf-8"))


def _unit_type(name: str) -> str | None:
    dot = name.rfind(".")
    if dot <= 0:
        return None
    suffix = name[dot + 1 :]
    return suffix if suffix in UNIT_TYPES else None


def _is_valid(name: str) -> bool:
    prefix = name[: name.rfind(".")] if _unit_type(name) else ""
    return (
        bool(prefix)
        and len(name) <= 255
        and prefix.count("@") <= 1
        and all(c in VALID_CHARS or c == "@" for c in prefix)
    )


def _path_unit(path: str) -> str | None:
    """unit_name_from_path(): /dev/x and /sys/x name devices, other absolute
    paths mounts. None if the path is not normalized."""
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        return None
    if not parts:
        return "-.mount"
    escaped = []
    for i, part in enumerate(parts):
        for j, char in enumerate(part):
            if (i == 0 and j == 0 and char == ".") or char in "-\\":
                escaped.append(_escape_char(char))
            elif char in VALID_CHARS:
                escaped.append(char)
            else:
                escaped.append(_escape_char(char))
        escaped.append("-")
    kind = "device" if parts[0] in ("dev", "sys") else "mount"
    return "".join(escaped[:-1]) + "." + kind


def mangle(name: str) -> tuple[str, str | None]:
    """unit_name_mangle_with_suffix() with globs allowed, as expand_unit_names()
    calls it: the unit name, and the notice systemctl prints if it escaped
    characters."""
    if _is_valid(name):
        return name, None
    if name.startswith("/"):
        unit = _path_unit(name)
        if unit is not None:
            return unit, None
    out = []
    for char in name:
        if char == "/":
            out.append("-")
        elif char in VALID_CHARS or char == "@" or char in GLOB_CHARS or char in "]!":
            out.append(char)
        else:
            out.append(_escape_char(char))
    escaped = "".join(out)
    notice = None
    if escaped != name:
        notice = (
            f'Invalid unit name "{name}" escaped as "{escaped}"'
            " (maybe you should use systemd-escape?).\n"
        )
    is_glob = any(c in GLOB_CHARS for c in escaped)
    if not is_glob and _unit_type(escaped) is None:
        escaped += ".service"
    return escaped, notice


class Command_systemctl(HoneyPotCommand):
    """``systemctl [OPTIONS...] COMMAND [UNIT...]``"""

    quiet = False

    def call(self) -> None:
        try:
            opts, args = getopt.gnu_getopt(self.args, SHORT_OPTIONS, LONG_OPTIONS)
        except getopt.GetoptError as e:
            self.errorWrite(f"systemctl: {self._getopt_message(e)}\n")
            self.exit_code = EXIT_FAILURE
            return
        self.quiet = any(o in ("-q", "--quiet") for o, _ in opts)

        if not args:
            return  # list-units, not emulated
        verb, units = args[0], args[1:]
        if verb in JOB_VERBS:
            if not units:
                self._fail("Too few arguments.")
                return
            self.job(verb, units)
        elif verb in ("is-active", "check"):
            if not units:
                self._fail("Too few arguments.")
                return
            self.is_active(units)
        elif verb in ("daemon-reload", "daemon-reexec"):
            if units:
                self._fail("Too many arguments.")
        elif verb not in OTHER_VERBS:
            self._fail(f"Unknown command verb {verb}.")

    def _getopt_message(self, e: getopt.GetoptError) -> str:
        """glibc getopt's wording for what Python's getopt raised."""
        opt = e.opt
        long = len(opt) > 1
        if "requires argument" in e.msg:
            if long:
                return f"option '--{opt}' requires an argument"
            return f"option requires an argument -- '{opt}'"
        if "must not have an argument" in e.msg:
            return f"option '--{opt}' doesn't allow an argument"
        if "not a unique prefix" in e.msg:
            matches = "".join(
                f" '--{o.rstrip('=')}'" for o in LONG_OPTIONS if o.startswith(opt)
            )
            return f"option '--{opt}' is ambiguous; possibilities:{matches}"
        if long:
            return f"unrecognized option '--{opt}'"
        return f"invalid option -- '{opt}'"

    def _fail(self, message: str) -> None:
        self.errorWrite(message + "\n")
        self.exit_code = EXIT_FAILURE

    # -- units -------------------------------------------------------------

    def _states(self) -> dict[str, bool]:
        return _states.setdefault(self.protocol, {})

    def _unit_file(self, unit: str) -> str | None:
        for directory in UNIT_PATHS:
            path = f"{directory}/{unit}"
            if self.fs.isfile(path):
                return path
        return None

    def _resolve(self, name: str) -> tuple[str, bool] | None:
        """The unit's id and whether it can reload, or None if no unit file
        has that name."""
        unit = ALIASES.get(name, name)
        if unit in UNITS:
            return unit, UNITS[unit][1]
        path = self._unit_file(name)
        if path is None:
            return None
        try:
            text = self.fs.file_contents(path).decode("utf-8", errors="replace")
        except (FileNotFound, PermissionDenied, TooManyLevels, OSError):
            text = ""
        reload = any(
            line.strip().startswith("ExecReload=") for line in text.splitlines()
        )
        return name, reload

    def _active(self, unit: str) -> bool:
        return self._states().get(unit, unit in UNITS)

    def _loaded_units(self) -> Iterator[str]:
        """The units a glob can match: the known ones, and those started or
        stopped this session."""
        yield from UNITS
        yield from (u for u in self._states() if u not in UNITS)

    def _expand(self, args: list[str]) -> list[str]:
        names: list[str] = []
        globs: list[str] = []
        for arg in args:
            name, notice = mangle(arg)
            if notice and not self.quiet:
                self.errorWrite(notice)
            (globs if any(c in GLOB_CHARS for c in name) else names).append(name)
        for unit in self._loaded_units():
            if any(fnmatch.fnmatchcase(unit, g) for g in globs) and unit not in names:
                names.append(unit)
        return names

    # -- verbs -------------------------------------------------------------

    def job(self, verb: str, args: list[str]) -> None:
        """start_unit() in systemctl-start-unit.c. Errors from enqueueing a
        job print in order; failed jobs print after all were enqueued. The
        exit code is the first error's."""
        job_type = JOB_VERBS[verb]
        failed_jobs: list[str] = []
        status = 0
        for name in self._expand(args):
            code = self._job_one(job_type, name, failed_jobs)
            if status == 0 and code:
                status = code
        for unit in failed_jobs:
            self.errorWrite(f"{unit} is not active, cannot reload.\n")
        if status == 0 and failed_jobs:
            status = EXIT_FAILURE
        self.exit_code = status

    def _job_one(self, job_type: str, name: str, failed_jobs: list[str]) -> int:
        resolved = self._resolve(name)
        if resolved is None:
            # A stop job is refused before the manager loads the unit.
            why = "not loaded" if job_type == "stop" else "not found"
            self.errorWrite(f"Failed to {job_type} {name}: Unit {name} {why}.\n")
            return EXIT_NOTINSTALLED
        unit, can_reload = resolved
        active = self._active(unit)
        if job_type == "reload":
            if not can_reload:
                self.errorWrite(
                    f"Failed to reload {name}: Job type reload is not "
                    f"applicable for unit {unit}.\n"
                )
                return EXIT_NOTIMPLEMENTED
            if not active:
                failed_jobs.append(unit)
            return 0
        if job_type == "stop":
            self._states()[unit] = False
        elif job_type in ("start", "restart", "reload-or-restart"):
            self._states()[unit] = True
        # try-restart and reload-or-try-restart leave the state as it is.
        return 0

    def is_active(self, args: list[str]) -> None:
        """check_unit_generic() in systemctl-is-active.c: one state per unit;
        3 unless one of them is active."""
        found = False
        for name in self._expand(args):
            resolved = self._resolve(name)
            active = resolved is not None and self._active(resolved[0])
            found = found or active
            if not self.quiet:
                self.write("active\n" if active else "inactive\n")
        self.exit_code = 0 if found else EXIT_PROGRAM_NOT_RUNNING


commands["/bin/systemctl"] = Command_systemctl
commands["/usr/bin/systemctl"] = Command_systemctl
commands["systemctl"] = Command_systemctl
