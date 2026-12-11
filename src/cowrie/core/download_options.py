# SPDX-FileCopyrightText: 2026 Steve Freegard
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Reads a wget or curl command line the way the real tool does and
# ABOUTME: reduces it to the few options the emulated command implements.

"""
The emulated wget and curl implement a handful of options. Answering every
other option with "invalid option" loses the download: `curl -fsSL URL | sh`,
`wget --no-check-certificate URL` and `wget -nc URL -O f` are how droppers
are fetched, and a real host fetches them.

parse() accepts the options of GNU Wget and curl. Those the emulated command
implements are passed on, in the form its own parser expects; the rest are
dropped. An option neither tool has is still an error, in the tool's words.

Only the first URL is fetched; the others are returned so they can be
reported.
"""

from __future__ import annotations

from typing import NamedTuple

# fmt: off
# name -> True when the option takes an argument. Long names without dashes.
WGET_LONG: dict[str, bool] = {
    # kept, see _wget_args
    "help": False, "quiet": False, "output-document": True, "directory-prefix": True, "continue": False,
    # accepted and dropped
    "no-check-certificate": False, "no-clobber": False, "timestamping": False, "no-verbose": False, "verbose": False,
    "background": False, "debug": False, "inet4-only": False, "inet6-only": False, "recursive": False,
    "convert-links": False, "page-requisites": False, "server-response": False, "spider": False,
    "no-host-directories": False, "no-directories": False, "force-directories": False, "no-parent": False,
    "no-cache": False, "no-cookies": False, "no-dns-cache": False, "no-proxy": False, "passive-ftp": False,
    "no-passive-ftp": False, "content-disposition": False, "trust-server-names": False, "no-hsts": False,
    "no-http-keep-alive": False, "retry-connrefused": False, "mirror": False, "show-progress": False,
    "no-use-server-timestamps": False, "content-on-error": False, "version": False,
    "tries": True, "timeout": True, "user-agent": True, "header": True, "execute": True, "output-file": True,
    "append-output": True, "wait": True, "waitretry": True, "limit-rate": True, "user": True, "password": True,
    "http-user": True, "http-password": True, "ftp-user": True, "ftp-password": True, "referer": True,
    "post-data": True, "post-file": True, "method": True, "body-data": True, "body-file": True,
    "max-redirect": True, "connect-timeout": True, "dns-timeout": True, "read-timeout": True, "quota": True,
    "bind-address": True, "ca-certificate": True, "ca-directory": True, "certificate": True, "private-key": True,
    "secure-protocol": True, "load-cookies": True, "save-cookies": True, "input-file": True, "level": True,
    "accept": True, "reject": True, "domains": True, "exclude-domains": True, "cut-dirs": True, "progress": True,
    "base": True, "proxy-user": True, "proxy-password": True, "restrict-file-names": True, "retry-on-http-error": True,
    "local-encoding": True, "remote-encoding": True, "prefer-family": True, "report-speed": True, "start-pos": True,
}
WGET_SHORT: dict[str, bool] = {
    "h": False, "q": False, "O": True, "P": True, "c": False,
    "N": False, "v": False, "b": False, "d": False, "4": False, "6": False, "r": False, "k": False, "p": False,
    "S": False, "x": False, "m": False, "F": False, "E": False, "K": False, "L": False, "H": False, "V": False,
    "s": False,  # busybox: --spider
    "t": True, "T": True, "U": True, "e": True, "o": True, "a": True, "w": True, "Q": True, "i": True, "l": True,
    "A": True, "R": True, "D": True, "B": True, "I": True, "X": True, "Y": True,
}
WGET_N = "cvHdp"  # -nc -nv -nH -nd -np
WGET_QUIET = {"q", "quiet", "nv", "no-verbose", "o", "output-file", "a", "append-output", "b", "background"}
WGET_NO_FILE = {"spider", "s"}

CURL_LONG: dict[str, bool] = {
    "help": False, "manual": False, "silent": False, "head": False, "output": True, "remote-name": False, "location": False,
    "insecure": False, "fail": False, "fail-with-body": False, "fail-early": False, "show-error": False, "verbose": False,
    "ipv4": False, "ipv6": False, "globoff": False, "no-buffer": False, "disable": False, "progress-bar": False,
    "compressed": False, "remote-header-name": False, "remote-time": False, "include": False, "http1.0": False,
    "http1.1": False, "http2": False, "http2-prior-knowledge": False, "http3": False, "tlsv1": False, "tlsv1.0": False,
    "tlsv1.1": False, "tlsv1.2": False, "tlsv1.3": False, "sslv2": False, "sslv3": False, "no-keepalive": False,
    "location-trusted": False, "create-dirs": False, "retry-connrefused": False, "retry-all-errors": False,
    "parallel": False, "path-as-is": False, "get": False, "list-only": False, "netrc": False, "netrc-optional": False,
    "ssl": False, "ssl-reqd": False, "ssl-no-revoke": False, "tcp-nodelay": False, "tcp-fastopen": False,
    "no-progress-meter": False, "no-sessionid": False, "no-alpn": False, "no-npn": False, "anyauth": False,
    "basic": False, "digest": False, "ntlm": False, "negotiate": False, "raw": False, "styled-output": False,
    "no-styled-output": False, "remote-name-all": False, "append": False, "use-ascii": False, "junk-session-cookies": False,
    "proxytunnel": False, "ftp-pasv": False, "ftp-ssl": False, "ftp-create-dirs": False, "disable-epsv": False,
    "disable-eprt": False, "post301": False, "post302": False, "post303": False, "next": False, "version": False,
    "cert-status": False, "false-start": False, "xattr": False, "crlf": False, "ignore-content-length": False,
    "no-clobber": False, "remove-on-error": False, "trace-time": False, "suppress-connect-headers": False,
    "url": True, "user-agent": True, "header": True, "proxy": True, "request": True, "data": True, "data-ascii": True,
    "data-binary": True, "data-raw": True, "data-urlencode": True, "json": True, "referer": True, "max-time": True,
    "connect-timeout": True, "retry": True, "retry-delay": True, "retry-max-time": True, "user": True, "cookie": True,
    "cookie-jar": True, "write-out": True, "upload-file": True, "form": True, "form-string": True, "resolve": True,
    "interface": True, "limit-rate": True, "speed-time": True, "speed-limit": True, "range": True, "continue-at": True,
    "cacert": True, "capath": True, "cert": True, "cert-type": True, "key": True, "key-type": True, "pass": True,
    "ciphers": True, "tls13-ciphers": True, "tls-max": True, "max-redirs": True, "proto": True, "proto-default": True,
    "proto-redir": True, "proxy-user": True, "proxy-header": True, "proxy1.0": True, "preproxy": True, "socks4": True,
    "socks4a": True, "socks5": True, "socks5-hostname": True, "connect-to": True, "dump-header": True, "stderr": True,
    "config": True, "time-cond": True, "output-dir": True, "max-filesize": True, "dns-servers": True, "noproxy": True,
    "trace": True, "trace-ascii": True, "quote": True, "telnet-option": True, "ftp-port": True, "local-port": True,
    "keepalive-time": True, "expect100-timeout": True, "happy-eyeballs-timeout-ms": True, "unix-socket": True,
    "abstract-unix-socket": True, "oauth2-bearer": True, "aws-sigv4": True, "request-target": True, "rate": True,
    "pinnedpubkey": True, "crlfile": True, "engine": True, "mail-from": True, "mail-rcpt": True, "doh-url": True,
    "create-file-mode": True, "libcurl": True, "hostpubmd5": True, "hostpubsha256": True, "pubkey": True,
    "ftp-account": True, "ftp-method": True, "tftp-blksize": True, "ip-tos": True, "variable": True,
}
CURL_SHORT: dict[str, str] = {
    "h": "help", "M": "manual", "s": "silent", "I": "head", "o": "output", "O": "remote-name", "L": "location",
    "k": "insecure", "f": "fail", "S": "show-error", "v": "verbose", "4": "ipv4", "6": "ipv6", "g": "globoff",
    "N": "no-buffer", "q": "disable", "#": "progress-bar", "J": "remote-header-name", "R": "remote-time", "i": "include",
    "0": "http1.0", "1": "tlsv1", "2": "sslv2", "3": "sslv3", "Z": "parallel", "G": "get", "l": "list-only", "n": "netrc",
    "a": "append", "B": "use-ascii", "j": "junk-session-cookies", "p": "proxytunnel", "V": "version", ":": "next",
    "A": "user-agent", "H": "header", "x": "proxy", "X": "request", "d": "data", "e": "referer", "m": "max-time",
    "u": "user", "b": "cookie", "c": "cookie-jar", "w": "write-out", "T": "upload-file", "F": "form", "r": "range",
    "C": "continue-at", "E": "cert", "U": "proxy-user", "D": "dump-header", "K": "config", "z": "time-cond",
    "y": "speed-time", "Y": "speed-limit", "Q": "quote", "t": "telnet-option", "P": "ftp-port",
}
# fmt: on


class OptionError(Exception):
    """An option the real tool refuses. kind: "short" or "long" for one it
    does not have; "short-missing", "long-missing" (wget) or "missing" (curl)
    for one given without its argument."""

    def __init__(self, kind: str, name: str) -> None:
        super().__init__(name)
        self.kind = kind
        self.name = name


def _wget_long(name: str) -> str:
    """GNU getopt_long: the name itself or an unambiguous beginning of one."""
    if name in WGET_LONG:
        return name
    found = [known for known in WGET_LONG if known.startswith(name)]
    if len(found) != 1:
        raise OptionError("long", name)
    return found[0]


def parse_wget(args: list[str]) -> tuple[list[list[str]], tuple[bool, bool]]:
    """[argument list for cowrie's wget] per URL, and (--background given, some other quiet option given)."""
    seen: list[tuple[str, str | None]] = []  # (name, value)
    urls: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            urls += args[i:]
            break
        if arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            name = _wget_long(name)
            if WGET_LONG[name]:
                if not eq:
                    if i >= len(args):
                        raise OptionError("long-missing", name)
                    value = args[i]
                    i += 1
                seen.append((name, value))
            else:
                seen.append((name, None))
        elif arg.startswith("-") and len(arg) > 1:
            j = 1
            while j < len(arg):
                c = arg[j]
                j += 1
                if c == "n" and j < len(arg) and arg[j] in WGET_N:
                    seen.append(("n" + arg[j], None))
                    j += 1
                elif c not in WGET_SHORT:
                    raise OptionError("short", c)
                elif WGET_SHORT[c]:
                    if j < len(arg):
                        value = arg[j:]
                    elif i < len(args):
                        value = args[i]
                        i += 1
                    else:
                        raise OptionError("short-missing", c)
                    seen.append((c, value))
                    break
                else:
                    seen.append((c, None))
        else:
            urls.append(arg)
    names = {name for name, _ in seen}
    if names & {"h", "help"}:
        return [["--help"]], (False, False)
    kept: list[str] = []
    if names & WGET_QUIET:
        kept.append("-q")
    if names & {"c", "continue"}:
        kept.append("-c")
    for name, prefix in seen:
        if name in ("P", "directory-prefix"):
            kept += ["-P", prefix or ""]
    outfile = next(
        (value for name, value in reversed(seen) if name in ("O", "output-document")),
        None,
    )
    if names & WGET_NO_FILE:
        outfile = "/dev/null"
    if outfile is not None:
        kept += ["-O", outfile]
    runs = [[*kept, url] for url in urls] or [kept]
    background = bool(names & {"b", "background"})
    return runs, (background, bool(names & (WGET_QUIET - {"b", "background"})))


def parse_curl(args: list[str]) -> list[list[str]]:
    """[argument list for cowrie's curl] per URL."""
    seen: list[tuple[str, str | None]] = []  # (long name, value)
    urls: list[str] = []
    outputs: list[
        tuple[str, str | None]
    ] = []  # per URL, in order: ("o", file) or ("O", None)
    i = 0

    def take(name, typed, attached=None):
        nonlocal i
        if not CURL_LONG[name]:
            return None
        if attached:
            return attached
        if i >= len(args):
            raise OptionError("missing", typed)
        i += 1
        return args[i - 1]

    def note(name, value):
        if name == "url":
            urls.append(value)
        elif name == "output":
            outputs.append(("o", value))
        elif name == "remote-name":
            outputs.append(("O", None))
        else:
            seen.append((name, value))

    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            urls += args[i:]
            break
        if arg.startswith("--"):
            name = arg[2:]
            if name not in CURL_LONG:
                raise OptionError("long", arg)
            note(name, take(name, arg))
        elif arg.startswith("-") and len(arg) > 1:
            j = 1
            while j < len(arg):
                c = arg[j]
                j += 1
                if c not in CURL_SHORT:
                    raise OptionError("short", "-" + c)
                name = CURL_SHORT[c]
                if CURL_LONG[name]:
                    note(name, take(name, "-" + c, arg[j:]))
                    break
                note(name, None)
        else:
            urls.append(arg)
    names = {name for name, _ in seen}
    if "help" in names:
        return [["--help"]]
    kept = []
    for name, flag in (("silent", "-s"), ("location", "-L"), ("head", "-I")):
        if name in names:
            kept.append(flag)
    if "remote-name-all" in names:
        outputs = [("O", None)] * len(urls)
    runs = []
    for k, url in enumerate(urls):
        run = list(kept)
        if k < len(outputs):
            run += ["-O"] if outputs[k][0] == "O" else ["-o", outputs[k][1] or ""]
        runs.append([*run, url])
    return runs or [kept]


def message(tool: str, error: OptionError) -> str:
    """What the real tool prints for an option it does not have."""
    if tool == "wget":
        what = {
            "short": f"invalid option -- '{error.name}'",
            "long": f"unrecognized option '--{error.name}'",
            "short-missing": f"option requires an argument -- '{error.name}'",
            "long-missing": f"option '--{error.name}' requires an argument",
        }[error.kind]
        return f"wget: {what}\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n"
    if error.kind == "missing":
        return f"curl: option {error.name}: requires parameter\ncurl: try 'curl --help' or 'curl --manual' for more information\n"
    return f"curl: option {error.name}: is unknown\ncurl: try 'curl --help' or 'curl --manual' for more information\n"


class Parsed(NamedTuple):
    args: list[str]  # for the emulated command's own parser: options, first URL
    more_urls: list[str]  # further URLs on the line, which are not fetched
    notice: str | None  # text the tool prints first; "{pid}" to be filled in


def parse(tool: str, args: list[str]) -> Parsed:
    """Reduce the arguments of ``tool`` ("wget" or "curl"). Raises OptionError."""
    notice = None
    if tool == "wget":
        runs, (background, quiet) = parse_wget(list(args))
        if background:
            notice = "Continuing in background, pid {pid}.\n"
            if not quiet:
                notice += "Output will be written to 'wget-log'.\n"
    else:
        runs = parse_curl(list(args))
    return Parsed(runs[0], [run[-1] for run in runs[1:]], notice)
