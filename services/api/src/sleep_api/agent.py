"""Agent-side primitives: device tokens, snapshot hashing, request bodies.

The agent authenticates with a per-device bearer token
(docs/cve-minimum.md, decision 6). The organization and the device come from
the token; agent endpoints never read ``X-Organization-ID``.
"""

import hashlib
import json
import re
import secrets
import zlib
from collections.abc import AsyncIterator

from .models import MAX_SNAPSHOT_BYTES, InventorySnapshot


TOKEN_PREFIX = "slp_"
# 32 random bytes in unpadded base64url are 43 characters.
TOKEN_PATTERN = re.compile(r"^slp_[A-Za-z0-9_-]{43}$")


def generate_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def is_well_formed_token(token: str) -> bool:
    return TOKEN_PATTERN.fullmatch(token) is not None


def snapshot_content_hash(snapshot: InventorySnapshot) -> str:
    """SHA-256 of what matching depends on: the OS and the sorted packages.

    ``collected_at``, ``host`` and ``agent_version`` are left out, so an
    agent that reports the same software again does not create a new snapshot.
    Package order is not significant.
    """
    packages = sorted(
        (package.model_dump(mode="json") for package in snapshot.packages),
        key=lambda item: (item["name"], item["arch"], item["version"], item["source_name"], item["source_version"]),
    )
    canonical = json.dumps(
        {"os": snapshot.os.model_dump(mode="json"), "packages": packages},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class BodyTooLarge(Exception):
    pass


class UnsupportedEncoding(Exception):
    pass


class MalformedBody(Exception):
    pass


async def read_limited_body(
    chunks: AsyncIterator[bytes],
    content_encoding: str | None,
    limit: int = MAX_SNAPSHOT_BYTES,
) -> bytes:
    """Read a request body, gunzipping it, with ``limit`` on both sizes.

    The limit applies to the bytes on the wire and to the decompressed body,
    so neither a large upload nor a small gzip bomb is held in memory.
    """
    encoding = (content_encoding or "identity").strip().lower()
    if encoding not in {"identity", "gzip"}:
        raise UnsupportedEncoding(encoding)

    received = bytearray()
    async for chunk in chunks:
        received.extend(chunk)
        if len(received) > limit:
            raise BodyTooLarge
    if encoding == "identity":
        return bytes(received)

    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        body = decompressor.decompress(bytes(received), limit + 1)
        if len(body) > limit or decompressor.unconsumed_tail:
            raise BodyTooLarge
        body += decompressor.flush()
    except zlib.error as error:
        raise MalformedBody("The body is not valid gzip") from error
    if len(body) > limit:
        raise BodyTooLarge
    if not decompressor.eof:
        raise MalformedBody("The gzip stream is truncated")
    if decompressor.unused_data:
        # A second gzip member or trailing bytes: reject instead of silently
        # dropping part of what the agent sent.
        raise MalformedBody("Unexpected data after the end of the gzip stream")
    return body


def is_json_media_type(content_type: str | None) -> bool:
    """``application/json``, optionally with parameters such as a charset."""
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    return media_type == "application/json"

