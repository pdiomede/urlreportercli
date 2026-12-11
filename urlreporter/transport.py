"""Limits on what a scan will read from the network.

A scan contacts the site it was asked about, and that site decides what to
send back. Without a ceiling, `client.get()` read whatever arrived into
memory: a 300 MB body took one scanner call 0.2 s and the process from 39 MB
to 741 MB, and a server that trickled one byte a second held a scan open
indefinitely, because the read timeout is per chunk rather than per response.
Both let a hostile target cost the server memory and keep scan slots busy.

Two defences live here, both applied to the one `httpx.AsyncClient` every
scanner shares (see `runner.run_scans`):

- `CappedTransport` counts the bytes of every response body as the client
  reads it and aborts past `MAX_RESPONSE_BYTES`. It wraps whichever transport
  actually does the I/O, so tests can put it over an `httpx.MockTransport`.
- The same wrapper drops `Content-Encoding` from redirect responses. httpx
  reads a redirect's body before following it, and decodes it, so a
  compressed body could inflate far beyond the wire cap; nothing ever looks
  at a redirect's body, so it is left as the bytes that arrived.

The cap counts bytes on the wire, before decompression. The scanners that
fetch the target itself therefore either never read the body (they want the
headers and the final URL: `dos_posture`, `security_headers`,
`https_redirect`) or read it with `read_body`, which decodes the raw bytes
itself under an output ceiling (`security_txt`). Third-party APIs are read
whole, bounded by the cap.

The per-scanner deadline that pairs with this lives in `runner._safe_scan`.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import zlib
from collections.abc import AsyncIterator, Callable, Iterable

import httpcore
import httpx

# Generous for every legitimate answer: the largest honest response a scan
# reads is a crt.sh listing for a busy domain, well under this, and the
# direct-target scanners read only headers or a few KiB. Small enough that
# every in-flight scan together cannot exhaust memory.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# What httpx may read of a redirect's body. It reads each one before following
# it and keeps it in `response.history`, and nothing ever looks at it: at the
# full cap, 20 hops held 160 MiB per fetch. Past this the body is cut short
# rather than refused, since a long redirect page is no reason to fail a scan.
REDIRECT_BODY_BYTES = 64 * 1024


class SSRFBlocked(httpx.RequestError):
    """A request to an address the web surface may not reach.

    A `RequestError`, so every scanner's existing handling reports it as an
    ordinary failure, but `retry_request` never retries it: the same name is
    blocked again, and each retry gave a rebinding DNS server another try."""


class ResponseTooLarge(httpx.HTTPError):
    """The response body passed `MAX_RESPONSE_BYTES` and reading stopped.

    An `HTTPError` rather than a `RequestError` on purpose: `retry_request`
    retries request errors, and a body this size would arrive again on every
    attempt. Scanners already catch `httpx.HTTPError` and report it as a
    normal scanner failure.
    """

    def __init__(self, limit: int, url: str) -> None:
        super().__init__(
            f"Response from {url} exceeded {limit // (1024 * 1024)} MiB; "
            "stopped reading it."
        )


class _CappedStream(httpx.AsyncByteStream):
    def __init__(self, inner: httpx.AsyncByteStream, limit: int, url: str) -> None:
        self._inner = inner
        self._limit = limit
        self._url = url

    async def __aiter__(self) -> AsyncIterator[bytes]:
        seen = 0
        async for chunk in self._inner:
            seen += len(chunk)
            if seen > self._limit:
                raise ResponseTooLarge(self._limit, self._url)
            yield chunk

    async def aclose(self) -> None:
        await self._inner.aclose()


class _TruncatedStream(httpx.AsyncByteStream):
    """A body that ends quietly after `limit` bytes."""

    def __init__(self, inner: httpx.AsyncByteStream, limit: int) -> None:
        self._inner = inner
        self._limit = limit

    async def __aiter__(self) -> AsyncIterator[bytes]:
        left = self._limit
        async for chunk in self._inner:
            yield chunk[:left]
            left -= len(chunk)
            if left <= 0:
                break

    async def aclose(self) -> None:
        await self._inner.aclose()


class CappedTransport(httpx.AsyncBaseTransport):
    """An async transport that bounds every response body it hands back."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport | None = None,
        *,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport()
        self._max = max_response_bytes

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self._inner.handle_async_request(request)
        if not isinstance(response.stream, httpx.AsyncByteStream):
            return response
        if response.is_redirect:
            # Read raw, never decoded, and only the start of it: see the
            # module docstring and REDIRECT_BODY_BYTES.
            response.headers.pop("content-encoding", None)
            response.stream = _TruncatedStream(response.stream, REDIRECT_BODY_BYTES)
        else:
            response.stream = _CappedStream(response.stream, self._max, str(request.url))
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def __aenter__(self) -> CappedTransport:
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self._inner.__aexit__(*args)


async def fetch_headers(
    client: httpx.AsyncClient, url: str, **kwargs: object
) -> httpx.Response:
    """GET `url` for its status, headers, history and final URL, reading no body.

    For the scanners that look only at how the site answers. The connection
    is closed as soon as the headers are in, so a body of any size, or one
    that never ends, costs nothing. Redirects are followed as `client.get`
    would follow them, and the SSRF hook runs for each hop as before.
    """
    request = client.build_request("GET", url, **kwargs)  # type: ignore[arg-type]
    response = await client.send(request, stream=True, follow_redirects=True)
    await response.aclose()
    return response


class UnsupportedEncoding(httpx.HTTPError):
    """The body is compressed in a way `read_body` will not decode.

    An `HTTPError`, not a `RequestError`, so nothing retries it: the same
    server would send the same body again."""


# Encodings `read_body` decodes itself, as the `wbits` zlib needs for each.
# "deflate" is zlib-wrapped by the RFC, but servers send raw deflate too;
# `_BoundedDecoder` falls back to that, as httpx does.
_DECODABLE = {"gzip": 16 + zlib.MAX_WBITS, "x-gzip": 16 + zlib.MAX_WBITS,
              "deflate": zlib.MAX_WBITS}


class _BoundedDecoder:
    """Inflates a body without ever producing more than it is asked for."""

    def __init__(self, encoding: str) -> None:
        self._raw_fallback = encoding == "deflate"
        self._obj = zlib.decompressobj(_DECODABLE[encoding])
        self._started = False

    def decode(self, data: bytes, max_length: int) -> bytes:
        """At most `max_length` (> 0) bytes inflated from `data`. Input past
        that point is dropped: the caller stops reading once it has enough."""
        try:
            out = self._obj.decompress(data, max_length)
        except zlib.error as e:
            if self._raw_fallback and not self._started:
                self._raw_fallback = False
                self._obj = zlib.decompressobj(-zlib.MAX_WBITS)
                return self.decode(data, max_length)
            raise httpx.DecodingError(f"Could not decompress the body: {e}") from e
        self._started = True
        return out


async def read_body(response: httpx.Response, limit: int) -> bytes:
    """Up to `limit` bytes of a streamed response's decoded body, then stop.

    `response.text` would read the whole thing. So would `aiter_bytes()`, in
    effect, for a compressed body: httpx inflates each received chunk whole,
    so 64 KiB of `Content-Encoding: gzip, gzip` became hundreds of MB in
    memory before the loop could compare anything with `limit`. The raw bytes
    are read instead and inflated here with an output ceiling, so no body,
    however it is encoded, costs more than `limit` bytes of decoded data.

    One gzip or deflate layer is decoded; anything else, stacked encodings
    included, raises `UnsupportedEncoding`. A target asked for `identity`
    has no honest reason to send either.
    """
    encodings = [
        e.strip().lower()
        for e in response.headers.get("content-encoding", "").split(",")
        if e.strip() and e.strip().lower() != "identity"
    ]
    if len(encodings) > 1 or (encodings and encodings[0] not in _DECODABLE):
        await response.aclose()
        raise UnsupportedEncoding(
            f"Refused to decode a body sent with Content-Encoding: "
            f"{', '.join(encodings)}.",
        )
    decoder = _BoundedDecoder(encodings[0]) if encodings else None

    parts: list[bytes] = []
    seen = 0
    try:
        async for chunk in response.aiter_raw():
            if decoder is not None:
                chunk = decoder.decode(chunk, limit - seen)
            parts.append(chunk)
            seen += len(chunk)
            if seen >= limit:
                break
    finally:
        await response.aclose()
    return b"".join(parts)[:limit]


# ---- connecting only where the SSRF check said ---------------------------------
#
# The web surface checks a URL's host (`urlutil.assert_publicly_routable`, run
# for every request and redirect by the request hook), then httpcore looked the
# name up again to connect. Nothing tied the two answers together, so a DNS
# server answering a public address first and 127.0.0.1 next passed the check
# and reached the loopback interface; the check's 30-second cache made that
# easier still. `PinningBackend` closes the gap where the socket is opened: it
# resolves the name once, refuses if any address is disallowed, and connects
# to the address it checked. TLS is unaffected, because httpcore hands the
# original hostname to the handshake for SNI and certificate checks, and the
# Host header comes from the request.

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Addresses tried per connection, in resolver order. Each attempt can take the
# full connect timeout, so a long list of dead addresses must not multiply it.
_MAX_CONNECT_ATTEMPTS = 4


async def _resolve(host: str, port: int) -> list[str]:
    """Every address `host` resolves to, deduplicated, in resolver order."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class PinningBackend(httpcore.AsyncNetworkBackend):
    """A network backend that connects only to addresses `is_disallowed` passes."""

    def __init__(
        self,
        is_disallowed: Callable[[IPAddress], bool],
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._is_disallowed = is_disallowed
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            found = await asyncio.wait_for(_resolve(host, port), timeout)
        except (OSError, TimeoutError) as e:
            raise httpcore.ConnectError(f"Could not resolve {host!r}: {e}") from e

        addresses: list[IPAddress] = []
        for text in found:
            try:
                # A scoped IPv6 answer ("fe80::1%eth0") is link-local anyway.
                addresses.append(ipaddress.ip_address(text.split("%", 1)[0]))
            except ValueError:
                raise SSRFBlocked(f"Blocked: {host!r} resolved to {text!r}.") from None
        # Any disallowed answer refuses the lot, as the request hook does: a
        # name that mixes public and private addresses is not one to trust.
        if not addresses or any(self._is_disallowed(ip) for ip in addresses):
            raise SSRFBlocked(f"Blocked: target {host!r} is not publicly routable.")

        last: Exception | None = None
        for ip in addresses[:_MAX_CONNECT_ATTEMPTS]:
            try:
                return await self._inner.connect_tcp(
                    str(ip), port, timeout=timeout,
                    local_address=local_address, socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                last = e
        assert last is not None
        raise last

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlocked("Blocked: Unix sockets are not reachable from a scan.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def pinned_http_transport(is_disallowed: Callable[[IPAddress], bool]) -> httpx.AsyncHTTPTransport:
    """httpx's own transport, connecting through `PinningBackend`.

    httpx 0.28 takes no network backend, so the connection pool it builds is
    replaced by one with ours, given the settings httpx's defaults would have
    used. `_pool` is the one private attribute this relies on; if a release
    renames it, this raises rather than quietly connecting unpinned, and
    `tests/test_ssrf.py` fails first."""
    transport = httpx.AsyncHTTPTransport()
    if not isinstance(getattr(transport, "_pool", None), httpcore.AsyncConnectionPool):
        raise RuntimeError("httpx.AsyncHTTPTransport no longer has the _pool this pins.")
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=httpx.create_ssl_context(),
        max_connections=100,
        max_keepalive_connections=20,
        keepalive_expiry=5.0,
        network_backend=PinningBackend(is_disallowed),
    )
    return transport
