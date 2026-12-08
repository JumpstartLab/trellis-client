"""The issuer's signing keys (JWKS), shared by every verifier in the process.
The same rules as the Ruby KeySet (lib/trellis/zitadel/key_set.rb):

- Fresh for TTL. Past it, one caller refreshes while the others keep serving
  the set they have (stale-while-revalidate); only a cold start with no set at
  all waits.
- A token naming a key we don't have refetches, but at most once per
  UNKNOWN_KID_INTERVAL: the endpoints are public, and a forged token with a
  made-up kid must not turn every request into a call to Zitadel.
- A failed fetch keeps the old set and serves it. With no set, it raises
  Unavailable, and is retried no sooner than RETRY_AFTER.
- Single-flight: one fetch at a time. Timeouts are short, so the worst case on
  the auth path is CONNECT_TIMEOUT + READ_TIMEOUT.
- A forked child starts with an empty cache.

``keys()`` is for sync code (it blocks on a fetch); ``akeys()`` is for async
code and never blocks the event loop.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import httpx

from .errors import Error, Unavailable

logger = logging.getLogger("trellis_zitadel")

Jwks = dict


@dataclass(frozen=True)
class _Entry:
    jwks: Jwks | None
    fetched_at: float | None
    attempted_at: float


class KeySet:
    TTL = 300
    UNKNOWN_KID_INTERVAL = 5
    POLL_INTERVAL = 0.5
    MIN_REFRESH_INTERVAL = 30
    RETRY_AFTER = Unavailable.retry_after
    CONNECT_TIMEOUT = 2
    READ_TIMEOUT = 3

    _registry: dict[str, "KeySet"] = {}
    _registry_lock = threading.Lock()

    @classmethod
    def for_uri(cls, uri: str) -> "KeySet":
        """The process-wide set for ``uri``."""
        with cls._registry_lock:
            if uri not in cls._registry:
                cls._registry[uri] = cls(uri)
            return cls._registry[uri]

    @classmethod
    def reset(cls) -> None:
        """Forget every process-wide set (tests; forked children)."""
        with cls._registry_lock:
            cls._registry.clear()

    def __init__(
        self,
        uri: str,
        *,
        fetcher: Callable[[], Jwks] | None = None,
        afetcher: Callable[[], Awaitable[Jwks]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """``fetcher`` / ``afetcher`` return a parsed JWKS (tests pass one; given
        only ``fetcher``, async callers run it in a thread). ``clock`` returns
        monotonic seconds."""
        self.uri = uri
        self._fetcher = fetcher or self._download
        if afetcher is not None:
            self._afetcher = afetcher
        elif fetcher is not None:
            self._afetcher = lambda: asyncio.to_thread(fetcher)
        else:
            self._afetcher = self._adownload
        self._clock = clock or time.monotonic
        self._state: _Entry | None = None
        self._state_lock = threading.Lock()
        self._fetch_lock = threading.Lock()
        self._alock: asyncio.Lock | None = None
        self._alock_loop: asyncio.AbstractEventLoop | None = None

    # ------------------------------------------------------------------ public

    def keys(self, refresh: bool | str = False) -> Jwks:
        """The key set. ``refresh=True`` asks for a refetch because a token named
        a key this set lacks; it happens only if one hasn't just been tried
        (``refresh="poll"``: the shorter POLL_INTERVAL)."""
        entry = self._current()
        if entry and entry.jwks is not None:
            if not self._due(entry, refresh):
                return entry.jwks
            if not self._fetch_lock.acquire(blocking=False):
                return entry.jwks  # someone else is refreshing; serve what we have
            try:
                latest = self._current()
                return self._fetch_into(latest, self._fetcher) if self._due(latest, refresh) else latest.jwks
            finally:
                self._fetch_lock.release()

        with self._fetch_lock:
            latest = self._current()
            if self._changed(entry, latest) or not self._due(latest, refresh):
                return self._or_unavailable(latest)
            return self._fetch_into(latest, self._fetcher)

    async def akeys(self, refresh: bool | str = False) -> Jwks:
        """``keys()`` for async code: the fetch never blocks the event loop."""
        entry = self._current()
        lock = self._async_lock()
        if entry and entry.jwks is not None:
            if not self._due(entry, refresh) or lock.locked():
                return entry.jwks
            async with lock:
                latest = self._current()
                if not self._due(latest, refresh):
                    return latest.jwks
                return await self._afetch_into(latest)

        async with lock:
            latest = self._current()
            if self._changed(entry, latest) or not self._due(latest, refresh):
                return self._or_unavailable(latest)
            return await self._afetch_into(latest)

    def put(self, jwks: Jwks, age: float = 0) -> None:
        """Tests and consoles: put a set in place, optionally ``age`` seconds old."""
        at = self._clock() - age
        self._write(_Entry(jwks, at, at))

    def clear(self) -> None:
        self._write(None)

    # ----------------------------------------------------------------- private

    def _due(self, entry: _Entry | None, refresh: bool | str) -> bool:
        if entry is None:
            return True
        since_attempt = self._clock() - entry.attempted_at
        if entry.jwks is None:
            return since_attempt >= self.RETRY_AFTER
        if refresh:
            return since_attempt >= (self.POLL_INTERVAL if refresh == "poll" else self.UNKNOWN_KID_INTERVAL)
        return self._clock() - entry.fetched_at >= self.TTL and since_attempt >= self.MIN_REFRESH_INTERVAL

    @staticmethod
    def _changed(before: _Entry | None, latest: _Entry | None) -> bool:
        """Did another caller attempt a fetch while we waited for the lock?"""
        return latest is not None and (before is None or latest.attempted_at != before.attempted_at)

    @staticmethod
    def _or_unavailable(entry: _Entry | None) -> Jwks:
        if entry and entry.jwks is not None:
            return entry.jwks
        raise Unavailable("JWKS unavailable")

    def _fetch_into(self, previous: _Entry | None, fetch: Callable[[], Jwks]) -> Jwks:
        try:
            jwks = fetch()
        except Error as e:
            return self._failed(previous, e)
        return self._fetched(previous, jwks)

    async def _afetch_into(self, previous: _Entry | None) -> Jwks:
        try:
            jwks = await self._afetcher()
        except Error as e:
            return self._failed(previous, e)
        return self._fetched(previous, jwks)

    def _fetched(self, previous: _Entry | None, jwks: Any) -> Jwks:
        if not (isinstance(jwks, dict) and isinstance(jwks.get("keys"), list)):
            return self._failed(previous, Error("JWKS has no keys array"))
        now = self._clock()
        self._write(_Entry(jwks, now, now))
        logger.info("zitadel.jwks fetch ok keys=%d", len(jwks["keys"]))
        return jwks

    def _failed(self, previous: _Entry | None, error: Error) -> Jwks:
        stale = previous.jwks if previous else None
        self._write(_Entry(stale, previous.fetched_at if previous else None, self._clock()))
        logger.warning("zitadel.jwks fetch failed stale=%s error=%s", "served" if stale else "none", error)
        if stale is not None:
            return stale
        raise Unavailable(str(error)) from error

    def _timeout(self) -> httpx.Timeout:
        return httpx.Timeout(self.READ_TIMEOUT, connect=self.CONNECT_TIMEOUT)

    def _download(self) -> Jwks:
        try:
            response = httpx.get(self.uri, timeout=self._timeout())
        except httpx.HTTPError as e:
            raise Error(f"JWKS unreachable: {type(e).__name__}") from e
        return self._parse(response)

    async def _adownload(self) -> Jwks:
        try:
            async with httpx.AsyncClient(timeout=self._timeout()) as client:
                response = await client.get(self.uri)
        except httpx.HTTPError as e:
            raise Error(f"JWKS unreachable: {type(e).__name__}") from e
        return self._parse(response)

    @staticmethod
    def _parse(response: httpx.Response) -> Jwks:
        if response.status_code != 200:
            raise Error(f"JWKS fetch failed: HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as e:
            raise Error(f"JWKS parse failed: {e}") from e

    def _async_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._alock is None or self._alock_loop is not loop:
            self._alock = asyncio.Lock()
            self._alock_loop = loop
        return self._alock

    def _current(self) -> _Entry | None:
        with self._state_lock:
            return self._state

    def _write(self, entry: _Entry | None) -> None:
        with self._state_lock:
            self._state = entry


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=KeySet.reset)
