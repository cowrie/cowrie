# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import posixpath
from http.client import responses
from time import monotonic
from urllib import parse

from twisted.internet import error, reactor
from twisted.internet.defer import CancelledError, inlineCallbacks
from twisted.logger import Logger
from twisted.python import failure
from twisted.web.iweb import UNKNOWN_LENGTH

from cowrie.core.artifact import Artifact
from cowrie.core.config import CowrieConfig
from cowrie.core.download import (
    NOT_ALLOWED,
    RATE_LIMITED,
    BlockedAddress,
    UnreachableAddress,
    capture_download,
    collect_body,
    fetch,
    outbound_rate_limiter,
    report_download_failure,
    report_download_refused,
)
from cowrie.core.network import (
    DownloadLimitExceeded,
    abort_body,
    communication_allowed,
)
from cowrie.shell.command import HoneyPotCommand

commands = {}


def _format_speed(value: int) -> str:
    """Format a bytes-per-second rate into 5 characters, as curl's max5data does."""
    if value < 100000:
        return f"{value:5d}"
    for unit, scale in (
        ("k", 1024),
        ("M", 1024**2),
        ("G", 1024**3),
        ("T", 1024**4),
        ("P", 1024**5),
    ):
        scaled = value / scale
        if scaled < 99.95:
            return f"{scaled:4.1f}{unit}"
        rounded = int(scaled + 0.5)
        if rounded < 10000 or unit == "P":
            return f"{rounded:4d}{unit}"
    return f"{value:5d}"


curl_rate_limiter = outbound_rate_limiter("curl")

CURL_HELP = """Usage: curl [options...] <url>
Options: (H) means HTTP/HTTPS only, (F) means FTP only
     --anyauth       Pick "any" authentication method (H)
 -a, --append        Append to target file when uploading (F/SFTP)
     --basic         Use HTTP Basic Authentication (H)
     --cacert FILE   CA certificate to verify peer against (SSL)
     --capath DIR    CA directory to verify peer against (SSL)
 -E, --cert CERT[:PASSWD] Client certificate file and password (SSL)
     --cert-type TYPE Certificate file type (DER/PEM/ENG) (SSL)
     --ciphers LIST  SSL ciphers to use (SSL)
     --compressed    Request compressed response (using deflate or gzip)
 -K, --config FILE   Specify which config file to read
     --connect-timeout SECONDS  Maximum time allowed for connection
 -C, --continue-at OFFSET  Resumed transfer offset
 -b, --cookie STRING/FILE  String or file to read cookies from (H)
 -c, --cookie-jar FILE  Write cookies to this file after operation (H)
     --create-dirs   Create necessary local directory hierarchy
     --crlf          Convert LF to CRLF in upload
     --crlfile FILE  Get a CRL list in PEM format from the given file
 -d, --data DATA     HTTP POST data (H)
     --data-ascii DATA  HTTP POST ASCII data (H)
     --data-binary DATA  HTTP POST binary data (H)
     --data-urlencode DATA  HTTP POST data url encoded (H)
     --delegation STRING GSS-API delegation permission
     --digest        Use HTTP Digest Authentication (H)
     --disable-eprt  Inhibit using EPRT or LPRT (F)
     --disable-epsv  Inhibit using EPSV (F)
 -D, --dump-header FILE  Write the headers to this file
     --egd-file FILE  EGD socket path for random data (SSL)
     --engine ENGINGE  Crypto engine (SSL). "--engine list" for list
 -f, --fail          Fail silently (no output at all) on HTTP errors (H)
 -F, --form CONTENT  Specify HTTP multipart POST data (H)
     --form-string STRING  Specify HTTP multipart POST data (H)
     --ftp-account DATA  Account data string (F)
     --ftp-alternative-to-user COMMAND  String to replace "USER [name]" (F)
     --ftp-create-dirs  Create the remote dirs if not present (F)
     --ftp-method [MULTICWD/NOCWD/SINGLECWD] Control CWD usage (F)
     --ftp-pasv      Use PASV/EPSV instead of PORT (F)
 -P, --ftp-port ADR  Use PORT with given address instead of PASV (F)
     --ftp-skip-pasv-ip Skip the IP address for PASV (F)
     --ftp-pret      Send PRET before PASV (for drftpd) (F)
     --ftp-ssl-ccc   Send CCC after authenticating (F)
     --ftp-ssl-ccc-mode ACTIVE/PASSIVE  Set CCC mode (F)
     --ftp-ssl-control Require SSL/TLS for ftp login, clear for transfer (F)
 -G, --get           Send the -d data with a HTTP GET (H)
 -g, --globoff       Disable URL sequences and ranges using {} and []
 -H, --header LINE   Custom header to pass to server (H)
 -I, --head          Show document info only
 -h, --help          This help text
     --hostpubmd5 MD5  Hex encoded MD5 string of the host public key. (SSH)
 -0, --http1.0       Use HTTP 1.0 (H)
     --ignore-content-length  Ignore the HTTP Content-Length header
 -i, --include       Include protocol headers in the output (H/F)
 -k, --insecure      Allow connections to SSL sites without certs (H)
     --interface INTERFACE  Specify network interface/address to use
 -4, --ipv4          Resolve name to IPv4 address
 -6, --ipv6          Resolve name to IPv6 address
 -j, --junk-session-cookies Ignore session cookies read from file (H)
     --keepalive-time SECONDS  Interval between keepalive probes
     --key KEY       Private key file name (SSL/SSH)
     --key-type TYPE Private key file type (DER/PEM/ENG) (SSL)
     --krb LEVEL     Enable Kerberos with specified security level (F)
     --libcurl FILE  Dump libcurl equivalent code of this command line
     --limit-rate RATE  Limit transfer speed to this rate
 -l, --list-only     List only names of an FTP directory (F)
     --local-port RANGE  Force use of these local port numbers
 -L, --location      Follow redirects (H)
     --location-trusted like --location and send auth to other hosts (H)
 -M, --manual        Display the full manual
     --mail-from FROM  Mail from this address
     --mail-rcpt TO  Mail to this receiver(s)
     --mail-auth AUTH  Originator address of the original email
     --max-filesize BYTES  Maximum file size to download (H/F)
     --max-redirs NUM  Maximum number of redirects allowed (H)
 -m, --max-time SECONDS  Maximum time allowed for the transfer
     --negotiate     Use HTTP Negotiate Authentication (H)
 -n, --netrc         Must read .netrc for user name and password
     --netrc-optional Use either .netrc or URL; overrides -n
     --netrc-file FILE  Set up the netrc filename to use
 -N, --no-buffer     Disable buffering of the output stream
     --no-keepalive  Disable keepalive use on the connection
     --no-sessionid  Disable SSL session-ID reusing (SSL)
     --noproxy       List of hosts which do not use proxy
     --ntlm          Use HTTP NTLM authentication (H)
 -o, --output FILE   Write output to <file> instead of stdout
     --pass PASS     Pass phrase for the private key (SSL/SSH)
     --post301       Do not switch to GET after following a 301 redirect (H)
     --post302       Do not switch to GET after following a 302 redirect (H)
     --post303       Do not switch to GET after following a 303 redirect (H)
 -#, --progress-bar  Display transfer progress as a progress bar
     --proto PROTOCOLS  Enable/disable specified protocols
     --proto-redir PROTOCOLS  Enable/disable specified protocols on redirect
 -x, --proxy [PROTOCOL://]HOST[:PORT] Use proxy on given port
     --proxy-anyauth Pick "any" proxy authentication method (H)
     --proxy-basic   Use Basic authentication on the proxy (H)
     --proxy-digest  Use Digest authentication on the proxy (H)
     --proxy-negotiate Use Negotiate authentication on the proxy (H)
     --proxy-ntlm    Use NTLM authentication on the proxy (H)
 -U, --proxy-user USER[:PASSWORD]  Proxy user and password
     --proxy1.0 HOST[:PORT]  Use HTTP/1.0 proxy on given port
 -p, --proxytunnel   Operate through a HTTP proxy tunnel (using CONNECT)
     --pubkey KEY    Public key file name (SSH)
 -Q, --quote CMD     Send command(s) to server before transfer (F/SFTP)
     --random-file FILE  File for reading random data from (SSL)
 -r, --range RANGE   Retrieve only the bytes within a range
     --raw           Do HTTP "raw", without any transfer decoding (H)
 -e, --referer       Referer URL (H)
 -J, --remote-header-name Use the header-provided filename (H)
 -O, --remote-name   Write output to a file named as the remote file
     --remote-name-all Use the remote file name for all URLs
 -R, --remote-time   Set the remote file's time on the local output
 -X, --request COMMAND  Specify request command to use
     --resolve HOST:PORT:ADDRESS  Force resolve of HOST:PORT to ADDRESS
     --retry NUM   Retry request NUM times if transient problems occur
     --retry-delay SECONDS When retrying, wait this many seconds between each
     --retry-max-time SECONDS  Retry only within this period
 -S, --show-error    Show error. With -s, make curl show errors when they occur
 -s, --silent        Silent mode. Don't output anything
     --socks4 HOST[:PORT]  SOCKS4 proxy on given host + port
     --socks4a HOST[:PORT]  SOCKS4a proxy on given host + port
     --socks5 HOST[:PORT]  SOCKS5 proxy on given host + port
     --socks5-hostname HOST[:PORT] SOCKS5 proxy, pass host name to proxy
     --socks5-gssapi-service NAME  SOCKS5 proxy service name for gssapi
     --socks5-gssapi-nec  Compatibility with NEC SOCKS5 server
 -Y, --speed-limit RATE  Stop transfers below speed-limit for 'speed-time' secs
 -y, --speed-time SECONDS  Time for trig speed-limit abort. Defaults to 30
     --ssl           Try SSL/TLS (FTP, IMAP, POP3, SMTP)
     --ssl-reqd      Require SSL/TLS (FTP, IMAP, POP3, SMTP)
 -2, --sslv2         Use SSLv2 (SSL)
 -3, --sslv3         Use SSLv3 (SSL)
     --ssl-allow-beast Allow security flaw to improve interop (SSL)
     --stderr FILE   Where to redirect stderr. - means stdout
     --tcp-nodelay   Use the TCP_NODELAY option
 -t, --telnet-option OPT=VAL  Set telnet option
     --tftp-blksize VALUE  Set TFTP BLKSIZE option (must be >512)
 -z, --time-cond TIME  Transfer based on a time condition
 -1, --tlsv1         Use TLSv1 (SSL)
     --trace FILE    Write a debug trace to the given file
     --trace-ascii FILE  Like --trace but without the hex output
     --trace-time    Add time stamps to trace/verbose output
     --tr-encoding   Request compressed transfer encoding (H)
 -T, --upload-file FILE  Transfer FILE to destination
     --url URL       URL to work with
 -B, --use-ascii     Use ASCII/text transfer
 -u, --user USER[:PASSWORD]  Server user and password
     --tlsuser USER  TLS username
     --tlspassword STRING TLS password
     --tlsauthtype STRING  TLS authentication type (default SRP)
 -A, --user-agent STRING  User-Agent to send to server (H)
 -v, --verbose       Make the operation more talkative
 -V, --version       Show version number and quit
 -w, --write-out FORMAT  What to output after completion
     --xattr        Store metadata in extended file attributes
 -q                 If used as the first parameter disables .curlrc
 """


class Command_curl(HoneyPotCommand):
    """
    curl command
    """

    _log = Logger()

    limit_size: int = CowrieConfig.getint("honeypot", "download_limit_size", fallback=0)
    outfile: str | None = None  # outfile is the file saved inside the honeypot
    artifact: (
        Artifact  # artifact is the file saved for forensics in the real file system
    )
    currentlength: int = 0  # partial size during download
    totallength: int = 0  # total length
    collection_started: float = 0.0
    last_sample_time: float = 0.0
    last_sample_length: int = 0
    silent: bool = False
    head_request: bool = False
    url: bytes
    host: str
    port: int

    @inlineCallbacks
    def start(self):
        try:
            # curl accepts options anywhere on the line, e.g. `curl URL -o f`.
            optlist, args = getopt.gnu_getopt(
                self.args, "Lsho:IO", ["help", "manual", "silent", "head"]
            )
        except getopt.GetoptError as err:
            # TODO: should be 'unknown' instead of 'not recognized'
            self.errorWrite(f"curl: {err}\n")
            self.errorWrite(
                "curl: try 'curl --help' or 'curl --manual' for more information\n"
            )
            self.exit(2)
            return

        for opt in optlist:
            if opt[0] == "-h" or opt[0] == "--help":
                self.errorWrite(CURL_HELP)
                self.exit()
                return
            elif opt[0] == "-s" or opt[0] == "--silent":
                self.silent = True
            elif opt[0] == "-I" or opt[0] == "--head":
                self.head_request = True

        url = ""
        if args:
            url = args[0].strip()
        if not url:
            self.errorWrite(
                "curl: try 'curl --help' or 'curl --manual' for more information\n"
            )
            self.exit(2)
            return

        if "://" not in url:
            url = "http://" + url

        # urlparse() raises on malformed IPv6 brackets, and .port and .hostname
        # are parsed lazily and raise rather than returning None for a port
        # that is not a decimal 0-65535. The URL is attacker input.
        try:
            urldata = parse.urlparse(url)
            hostname = urldata.hostname
            port = urldata.port
        except ValueError:
            self.errorWrite("curl: (3) URL using bad/illegal format or missing URL\n")
            self.exit(3)
            return

        for opt in optlist:
            if opt[0] == "-o":
                # `-o -` writes the body to stdout, same as no -o at all.
                self.outfile = opt[1] if opt[1] != "-" else None
            if opt[0] == "-O":
                self.outfile = urldata.path.split("/")[-1]
                if not len(self.outfile.strip()) or not urldata.path.count("/"):
                    self.errorWrite("curl: Remote file name has no length!\n")
                    self.exit(23)
                    return

        if self.outfile:
            self.outfile = self.fs.resolve_path(self.outfile, self.cwd)
            path = posixpath.dirname(self.outfile) if self.outfile else ""
            if not path or not self.fs.exists(path) or not self.fs.isdir(path):
                self.errorWrite(
                    f"curl: {self.outfile}: Cannot open: No such file or directory\n"
                )
                self.exit(23)
                return

        # The URL is attacker input and can contain non-ASCII characters;
        # encoding it as ASCII raised UnicodeEncodeError.
        self.url = url.encode("utf8")

        scheme = urldata.scheme
        if scheme != "http" and scheme != "https":
            self.errorWrite(
                f'curl: (1) Protocol "{scheme}" not supported or disabled in libcurl\n'
            )
            self.exit(1)
            return
        if hostname:
            self.host = hostname
        else:
            self.errorWrite("curl: (3) URL using bad/illegal format or missing URL\n")
            self.exit(3)
            return
        self.port = port or (443 if scheme == "https" else 80)

        # Check rate limit before proceeding
        if not curl_rate_limiter.check(self.host):
            self._log.info(
                "curl: rate limit exceeded for host: {host}. Simulating connection timeout",
                host=self.host,
            )
            report_download_refused(self, url, RATE_LIMITED)

            # Simulate connection timeout
            self.errorWrite(
                f"curl: (7) Failed to connect to {self.host} port {self.port}: Operation timed out\n"
            )
            self.exit(7)
            return

        allowed = yield communication_allowed(self.host)
        if not allowed:
            self._log.info("Attempt to access blocked network address")
            report_download_refused(self, url, NOT_ALLOWED)
            self.errorWrite(f"curl: (6) Could not resolve host: {self.host}\n")
            self.exit(6)
            return None

        self.artifact = Artifact("curl-download")
        self.artifact.on_abort = self.abort_transfer

        # treq.get() can raise synchronously before returning a Deferred (e.g.
        # idna.core.InvalidCodepoint for an IPv4-embedded IPv6 URL literal such
        # as [::ffff:8.8.8.8]). Route that raise through error() so the command
        # exits instead of being orphaned on the cmdstack until session timeout.
        try:
            self.deferred = self.treqDownload(url)
        except Exception:
            self.error(failure.Failure())
            return
        if self.deferred:
            self.deferred.addCallback(self.success)
            self.deferred.addErrback(self.error)

    def abort_transfer(self) -> None:
        """Stop a transfer the artifact ended: no data for a while, or
        shutdown. Cancelling closes the connection and error() reports it."""
        if getattr(self, "deferred", None) is not None:
            # Cancelling reaches the body read the download is waiting on.
            self.deferred.cancel()

    def treqDownload(self, url):
        """
        Download `url`
        """
        headers = {"User-Agent": ["curl/7.38.0"]}

        # curl reports a redirect rather than following it unless -L is given,
        # which cowrie does not implement, so stop at the first response.
        return fetch(
            reactor,
            url,
            method="head" if self.head_request else "get",
            headers=headers,
            timeout=10,
            max_redirects=0,
        )

    def handle_CTRL_C(self) -> None:
        self.write("^C\n")
        self.exit()

    def exit(self, code: int | None = None) -> None:
        # Close the download artifact on every exit path so an aborted download
        # (CTRL-C, a HEAD request, a size limit, ...) does not leave its empty
        # temp file behind in the download directory. close() is idempotent and
        # removes an empty artifact, so the normal success/error paths are
        # unaffected.
        artifact = getattr(self, "artifact", None)
        if artifact is not None:
            artifact.close()
        HoneyPotCommand.exit(self, code)

    def success(self, response):
        """
        successful treq get
        """
        total_length = None if response.length == UNKNOWN_LENGTH else response.length
        self.totallength = total_length or 0

        if self.head_request:
            reason = responses.get(response.code, "")
            self.write(f"HTTP/1.1 {response.code} {reason}\n")
            # Header bytes come from an attacker-directed server and need
            # not be valid UTF-8.
            for key, values in response.headers.getAllRawHeaders():
                decoded_key = (
                    key.decode(errors="replace") if isinstance(key, bytes) else key
                )
                for value in values:
                    decoded_value = (
                        value.decode(errors="replace")
                        if isinstance(value, bytes)
                        else value
                    )
                    self.write(f"{decoded_key}: {decoded_value}\n")
            self.exit()
            return

        if (
            total_length is not None
            and self.limit_size > 0
            and self.totallength > self.limit_size
        ):
            self._log.info(
                "Not saving URL ({url}) (size: {size}) exceeds file size limit ({limit})",
                url=self.url.decode(),
                size=self.totallength,
                limit=self.limit_size,
            )
            self.exit()
            # Stop the transfer; an undelivered body would otherwise keep
            # downloading and buffering in memory.
            abort_body(response)
            return

        if self.outfile and not self.silent:
            self.write(
                "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            )
            self.write(
                "                                 Dload  Upload   Total   Spent    Left  Speed\n"
            )

        self.collection_started = monotonic()
        self.last_sample_time = self.collection_started
        self.last_sample_length = 0
        deferred = collect_body(response, self.collect)
        deferred.addCallback(self.collectioncomplete)
        return deferred

    def collect(self, data: bytes) -> None:
        """
        partial collect
        """
        if self.exited:
            # The command exited while the transfer was still in flight (size
            # limit, CTRL-C); drop late chunks instead of writing to the
            # closed artifact.
            return
        self.currentlength += len(data)
        if self.limit_size > 0 and self.currentlength > self.limit_size:
            self._log.info(
                "Not saving URL ({url}) (size: {size}) exceeds file size limit ({limit})",
                url=self.url.decode(),
                size=self.currentlength,
                limit=self.limit_size,
            )
            self.exit()
            # treq closes the connection when the collector raises, aborting
            # the transfer instead of draining the rest of the body. The
            # errback this triggers is inert because the command has exited.
            raise DownloadLimitExceeded

        self.artifact.write(data)

        if self.outfile and not self.silent:
            now = monotonic()
            elapsed = now - self.collection_started
            average_speed = int(self.currentlength / elapsed) if elapsed > 0 else 0
            interval = now - self.last_sample_time
            current_speed = 0
            if interval > 0:
                current_speed = int(
                    (self.currentlength - self.last_sample_length) / interval
                )
                self.last_sample_time = now
                self.last_sample_length = self.currentlength
            self.write(
                f"\r100  {self.currentlength}  100  {self.currentlength}    0     0  "
                f"{_format_speed(average_speed)}      0 --:--:-- --:--:-- --:--:-- "
                f"{_format_speed(current_speed)}"
            )

        if not self.outfile:
            self.writeBytes(data)

    def collectioncomplete(self, data: None) -> None:
        """
        this gets called once collection is complete
        """
        if self.exited:
            # The command exited while the transfer was still in flight; the
            # partial artifact was already handled by exit(), so don't report
            # a download for a dead command or exit again.
            return
        self.artifact.close()

        if self.outfile and not self.silent:
            self.write("\n")

        capture_download(
            self,
            self.artifact,
            self.url.decode(),
            outfile=self.outfile,
            size=self.currentlength,
        )
        self.exit()

    def error(self, response):
        """
        handle any exceptions
        """
        if self.exited:
            # The command exited while the transfer was still in flight; a
            # late failure of that transfer is not this command's outcome.
            return
        self.exit_code = 1
        report_download_failure(self, self.url.decode())

        if response.check(BlockedAddress) is not None:
            self.errorWrite(
                f"curl: (6) Could not resolve host: {response.value.host}\n"
            )
            self.exit()
            return

        if response.check(UnreachableAddress) is not None:
            self.errorWrite(
                f"curl: (7) Failed to connect to {self.host} port {self.port}: Network is unreachable\n"
            )
            self.exit()
            return

        if response.check(error.DNSLookupError) is not None:
            self.errorWrite(f"curl: (6) Could not resolve host: {self.host}\n")
            self.exit()
            return

        elif response.check(error.ConnectingCancelledError) is not None:
            self.errorWrite(
                f"curl: (7) Failed to connect to {self.host} port {self.port}: Operation timed out\n"
            )
            self.exit()
            return

        elif response.check(error.ConnectionRefusedError) is not None:
            self.errorWrite(
                f"curl: (7) Failed to connect to {self.host} port {self.port}: Connection refused\n"
            )
            self.exit()
            return

        elif response.check(error.TCPTimedOutError) is not None:
            self.errorWrite(
                f"curl: (7) Failed to connect to {self.host} port {self.port}: Connection timed out\n"
            )
            self.exit()
            return

        elif response.check(CancelledError) is not None:
            # The artifact ended a transfer that stopped receiving data.
            self.errorWrite(
                f"curl: (28) Operation timed out after {Artifact.idle_timeout * 1000}"
                f" milliseconds with {self.currentlength} bytes received\n"
            )
            self.exit(28)
            return

        # possible errors:
        # error.ConnectingCancelledError,

        self._log.failure("Unhandled curl error", failure=response)
        self.write("\n")

        self.exit()


commands["/usr/bin/curl"] = Command_curl
commands["curl"] = Command_curl
