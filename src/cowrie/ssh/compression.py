# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Bounds how large one compressed SSH packet from the client may
# ABOUTME: become when it is decompressed.

from __future__ import annotations

from typing import Any

from twisted.conch.ssh import transport

# Largest payload one incoming packet may decompress to. Twisted accepts a
# packet of up to 1 MiB before decompression (getPacket), so a client can
# send nothing larger than this uncompressed either.
MAX_DECOMPRESSED_PAYLOAD = 1 << 20


class DecompressedPacketTooLarge(ValueError):
    def __init__(self) -> None:
        super().__init__(
            f"packet decompresses to more than {MAX_DECOMPRESSED_PAYLOAD} bytes"
        )


class BoundedDecompressor:
    """A zlib decompressor that refuses a packet whose payload would grow
    past MAX_DECOMPRESSED_PAYLOAD, instead of producing it in memory."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def decompress(self, data: bytes) -> bytes:
        out: bytes = self._inner.decompress(data, MAX_DECOMPRESSED_PAYLOAD + 1)
        if len(out) > MAX_DECOMPRESSED_PAYLOAD or self._inner.unconsumed_tail:
            raise DecompressedPacketTooLarge
        return out


class BoundedDecompressionTransport(transport.SSHServerTransport):
    """
    Twisted decompresses each incoming packet in one call, without a limit
    on the result. With the "zlib" method that starts right after the first
    key exchange, before authentication, and a 1 MiB packet of compressed
    zeros becomes about 1 GiB. Every decompressor Twisted or Cowrie installs
    here is wrapped in a BoundedDecompressor; a packet past the limit makes
    getPacket() send DISCONNECT_COMPRESSION_ERROR and close the connection.
    """

    _incoming_decompressor: BoundedDecompressor | None = None

    @property  # type: ignore[override]
    def incomingCompression(self) -> BoundedDecompressor | None:
        return self._incoming_decompressor

    @incomingCompression.setter
    def incomingCompression(self, value: Any) -> None:
        if value is not None and not isinstance(value, BoundedDecompressor):
            value = BoundedDecompressor(value)
        self._incoming_decompressor = value
