"""The door owner's checks of an owner-domain claim (ADR-007 Decision 3,
SPEC 6.6.4, 13.2.4).

A knock may claim an owner domain (SPEC 6.6.2). Only a domain an enabled
`owner_domain` rule allows is ever fetched, and only with the same fetcher,
and so the same address checks, as the knocker's own check of a listing's
owner (:class:`agentconnect.ownerfile.OwnerFileFetcher`). A domain is fetched
at most once per :data:`CHECK_TTL_SECS`, at most :data:`MAX_FETCHES` at once,
from the knock timer's pass: a flood of knocks makes one fetch.

A knock waits (``checking``) until its domain has a fresh fetch; then the
rules decide again with what the file says about the knocker. A fetch older
than :data:`CHECK_TTL_SECS` doesn't approve anything new, so a revocation is
seen at knock time within that window. Each domain with a live connection
is read again every :data:`RECHECK_SECS`: a file that no longer vouches, or
:data:`FAILURE_GRACE_SECS` without one that does, applies its rule's
``on_revoke``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.ownerfile import Fetcher, OwnerFetch
from agentconnect.runtime.trust import OWNER_DOMAIN

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import Store

LOG = log.get("agentconnect.owner_domains")

#: A fetch is fresh this long: at most one per domain in this window, and
#: the longest a new revocation can go unseen when a knock is decided.
CHECK_TTL_SECS = 300
#: Domains with live connections are read again this often.
RECHECK_SECS = 6 * 3600
#: With no fetch vouching for this long, a connection counts as revoked.
FAILURE_GRACE_SECS = 7 * 86_400
#: History rows are kept this long after the identity's last activity (a
#: verdict, a vouch, a negative or a told revocation): the longest anything
#: reads one is the grace after the last vouch, :data:`FAILURE_GRACE_SECS`, and
#: a day more is slack for the purge's own interval. Rows of an open
#: connection or a knock still being decided are kept whatever their age.
HISTORY_RETENTION_SECS = FAILURE_GRACE_SECS + 86_400
#: Fetches in flight at once.
MAX_FETCHES = 4
#: The verdicts of a fetch that parsed and doesn't vouch for the identity.
NEGATIVES = ("does_not_vouch", "revoked")
#: A domain's failed check is told to the human at most this often.
FAILURE_NOTICE_SECS = 86_400


#: (domain, identity, directory, name): a file vouches for an identity per
#: listing (SPEC 13.2.4 `listings`), so every verdict and its history is
#: kept per listing, never shared between an identity's listings.
Key = tuple[str, str, str, str]


class OwnerDomainChecks:
    """Fetches, caches and judges owner files for this daemon's rules."""

    def __init__(self, engine: Engine, fetcher: Fetcher) -> None:
        self._engine = engine
        self._fetcher = fetcher

    @property
    def _store(self) -> Store:
        return self._engine.store

    def _rules(self) -> list[dict[str, Any]]:
        if not self._engine.rules.active:
            return []
        return [
            r for r in self._store.trust_rules() if r["kind"] == OWNER_DOMAIN.name and r["enabled"]
        ]

    def allowed(self, domain: str | None) -> bool:
        """Whether an enabled rule allows ``domain``: only then is it fetched."""
        return domain is not None and any(domain in r["fields"]["domains"] for r in self._rules())

    def check(self, domain: str, identity: str, directory: str, name: str, now: int) -> str | None:
        """What a fresh fetch of ``domain``'s file says about ``identity`` in
        the listing knocked on (``vouches``, ``does_not_vouch``, ``revoked``
        or ``failed``), folded into that listing's history; ``None`` when
        there is no fresh fetch yet."""
        fetch = self._store.owner_domain_fetch(domain)
        if fetch is None or now - fetch["fetched_at"] >= CHECK_TTL_SECS:
            return None
        return self._judge(fetch, identity, directory, name)

    def standing(
        self, domain: str, identity: str, directory: str, name: str, now: int
    ) -> str | None:
        """What the latest fetch, fresh or not, says about ``identity``: for
        the re-checks of a decision not yet carried out, so a revocation
        seen since stops it. A failed fetch doesn't, within the grace after
        the last one that vouched."""
        fetch = self._store.owner_domain_fetch(domain)
        if fetch is None:
            return None
        result = self._judge(fetch, identity, directory, name)
        if result != "failed":
            return result
        key = (domain, identity, directory, name)
        # A revocation, or a file that stopped vouching, stays decisive through
        # failed fetches until a later fetch vouches again (as in the core).
        negative = self.negative(self.history(key))
        if negative is not None:
            return negative
        vouched = self.history(key).get("last_vouched_at")
        return "failed" if vouched is None or self.revoked(key, now) else "vouches"

    def _judge(self, fetch: Mapping[str, Any], identity: str, directory: str, name: str) -> str:
        data = fetch["data"]
        result = (
            "failed"
            if data is None
            else str(ac.owner_fetch_result(data, identity, directory, name)["result"])
        )
        at = int(fetch["fetched_at"])
        key = (str(fetch["domain"]), identity, directory, name)
        seen = self.history(key)
        if seen.get("latest_at") != at:
            history = ac.OwnerHistory.from_state(
                last_vouched_at=seen.get("last_vouched_at"),
                last_negative=None
                if seen.get("last_negative_at") is None
                else (int(seen["last_negative_at"]), str(seen["last_negative"])),
                latest=None
                if seen.get("latest_at") is None
                else (int(seen["latest_at"]), str(seen["latest"])),
                skipped=False,
            )
            history.record(at, result)
            negative, latest = history.last_negative, history.latest
            self._store.put_owner_domain_history(
                key,
                {
                    **seen,
                    "last_vouched_at": history.last_vouched_at,
                    "last_negative_at": None if negative is None else negative[0],
                    "last_negative": None if negative is None else negative[1],
                    "latest_at": None if latest is None else latest[0],
                    "latest": None if latest is None else latest[1],
                },
            )
        return result

    # -- what is due ----------------------------------------------------------

    def _waiting_domains(self) -> set[str]:
        return {
            str(r["owner_domain"])
            for r in self._store.knock_requests("checking")
            if r["owner_domain"] is not None
        }

    def _connected_domains(self) -> set[str]:
        """Domains an owner-domain rule's live connections rest on."""
        kinds = {r["name"]: r["kind"] for r in self._store.trust_rules()}
        return {
            str(c["owner_domain"])
            for c in self._store.open_auto_connections()
            if c["owner_domain"] is not None and kinds.get(str(c["rule"])) == OWNER_DOMAIN.name
        }

    def _due_at(self, domain: str, every: int) -> int:
        fetch = self._store.owner_domain_fetch(domain)
        return 0 if fetch is None else int(fetch["fetched_at"]) + every

    def next_due(self) -> float | None:
        """When the next fetch is due, for the knock timer."""
        times = [self._due_at(d, CHECK_TTL_SECS) for d in self._waiting_domains()]
        times += [self._due_at(d, RECHECK_SECS) for d in self._connected_domains()]
        return float(min(times)) if times else None

    def due(self, now: int) -> list[str]:
        """Domains to fetch now: a knock waits on it and no fetch is fresh,
        or a live connection rests on it and it wasn't read for 6 hours."""
        waiting = {d for d in self._waiting_domains() if self._due_at(d, CHECK_TTL_SECS) <= now}
        connected = {d for d in self._connected_domains() if self._due_at(d, RECHECK_SECS) <= now}
        return sorted(d for d in waiting | connected if self.allowed(d) or d in connected)

    async def fetch_due(self, now: int) -> list[str]:
        """Fetch what is due, at most :data:`MAX_FETCHES` at once, and store
        each result. Returns the domains fetched."""
        domains = self.due(now)
        gate = asyncio.Semaphore(MAX_FETCHES)

        async def one(domain: str) -> tuple[str, OwnerFetch]:
            async with gate:
                return domain, await self._fetcher.fetch(domain)

        results = await asyncio.gather(*(one(d) for d in domains))
        at = self._engine.now()
        for domain, fetched in results:
            with self._store.tx():
                self._store.put_owner_domain_fetch(domain, at, fetched.data, fetched.failure)
            LOG.info("owner_domain_fetched", ok=fetched.data is not None)
            if fetched.data is None:
                await self._tell_failed(domain, str(fetched.failure), at)
        return [d for d, _ in results]

    async def _tell_failed(self, domain: str, failure: str, now: int) -> None:
        """``owner_domain_check_failed``, at most once per domain per day."""
        fetch = self._store.owner_domain_fetch(domain)
        told = None if fetch is None else fetch["failure_told_at"]
        if told is not None and now - int(told) < FAILURE_NOTICE_SECS:
            return
        with self._store.tx():
            self._store.told_owner_domain_failure(domain, now)
        await self._engine.emit(
            None,
            "owner_domain_check_failed",
            cause=f"owner_domain/{domain}/failed/{now // FAILURE_NOTICE_SECS}",
            domain=domain,
            reason=failure,
        )

    @staticmethod
    def negative(history: Mapping[str, Any]) -> str | None:
        """The negative verdict (``does_not_vouch`` or ``revoked``) a listing's
        history stands on, or ``None``. A negative is sticky, as in the core
        (``owner_state``): a fetch that fails doesn't clear it, only a later
        fetch that vouches does (that fetch clears ``last_negative``)."""
        latest = history.get("latest")
        if latest in NEGATIVES:
            return str(latest)
        if latest == "vouches":
            return None
        last = history.get("last_negative")
        return str(last) if last in NEGATIVES else None

    def history(self, key: Key) -> dict[str, Any]:
        return self._store.owner_domain_history(*key) or {}

    def mark_told(self, key: Key, at: int | None) -> None:
        """When the human heard that the file stopped vouching for this
        identity in this listing (``None`` once it vouches again), so they
        hear it once."""
        self._store.put_owner_domain_history(key, {**self.history(key), "revoked_told_at": at})

    def revoked(self, key: Key, now: int) -> bool:
        """After a fetch: whether a connection made on this listing lost
        its anchor: the file parses and doesn't vouch for the identity there,
        or lists it as revoked, or no fetch has vouched for it there for
        :data:`FAILURE_GRACE_SECS`."""
        history = self.history(key)
        latest = history.get("latest")
        if self.negative(history) is not None:
            return True
        vouched = history["last_vouched_at"]
        lapsed = vouched is None or now - int(vouched) >= FAILURE_GRACE_SECS
        return bool(latest == "failed" and lapsed)
