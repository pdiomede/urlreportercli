from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import urlparse

import httpx

from .. import publicsuffix
from ..grading import score_to_letter
from ._retry import RetryExhausted, describe_exc, retry_request
from .base import Finding, ScanResult

log = logging.getLogger(__name__)

DOH_URL = "https://cloudflare-dns.com/dns-query"
REPORT_URL = "https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{host}"

# Common DKIM selectors we'll probe - most domains pick one of these.
DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2",
    "mail", "k1", "k2", "dkim", "s1", "s2",
)


def _strip_quotes(s: str) -> str:
    """DoH returns TXT data already concatenated; strings can still come back
    quoted ("v=spf1 ..."). Strip wrapping quotes if present."""
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    return s


def _parent_domains(host: str) -> list[str]:
    """Host plus its parents, stopping at the registrable domain.

    SPF/DMARC live at the apex rather than on every subdomain, so scanning
    `app.example.com` has to walk up to find them. The old last-two-labels
    rule walked one step too far under a multi-label public suffix: at the
    time of writing `co.za` publishes both MX and SPF, so `example.co.za`
    inherited the registry's SPF as if it were its own — scoring for email
    authentication it had never configured — and `co.za`'s MX suppressed the
    "not a mail-sending host" link-out that should have applied.

    Bounded (`publicsuffix.bounded_walk`): each name costs three DoH queries.
    """
    return publicsuffix.bounded_walk(publicsuffix.parent_domains(host))


async def _doh_answers(client: httpx.AsyncClient, name: str, rrtype: str, *, label: str) -> list[dict]:
    """Generic DoH JSON lookup.

    Returns the raw `Answer` array on a *definitive* answer:
      - Status=0 NOERROR (Answer may be empty — record genuinely absent), or
      - Status=3 NXDOMAIN (queried name doesn't exist — for SPF/DMARC parent
        walking this is the correct "no record at this level" signal).

    Raises RetryExhausted on any other failure: transport error, non-200
    HTTP status (after retry_request already considered transient retries),
    JSON parse failure, or non-zero RCODE other than NXDOMAIN. Silently
    returning [] on these would conflate "record absent" with "lookup failed".
    That's fine for a single missing TXT but dangerous when ALL lookups fail
    and the caller concludes "non-mail-sending host" via the subdomain-skip
    rule — we'd silently emit a benign link-out for what's actually a DoH
    outage."""
    try:
        resp = await retry_request(
            lambda: client.get(
                DOH_URL,
                params={"name": name, "type": rrtype},
                headers={"Accept": "application/dns-json"},
                timeout=15.0,
            ),
            label=label, logger=log,
        )
    except RetryExhausted:
        raise
    except (httpx.HTTPError, ValueError) as e:
        log.warning("%s DoH error for %s/%s: %s", label, name, rrtype, describe_exc(e))
        raise RetryExhausted(f"{label}: {describe_exc(e)}") from e
    if resp.status_code != 200:
        raise RetryExhausted(f"{label}: DoH returned HTTP {resp.status_code}")
    try:
        data = resp.json()
    except ValueError as e:
        raise RetryExhausted(f"{label}: DoH returned non-JSON body") from e
    rcode = data.get("Status", 0)
    if rcode not in (0, 3):
        # SERVFAIL/REFUSED/NOTIMP/FORMERR: resolver-side or client-side
        # failure. Not "no record" — surface as scanner failure.
        raise RetryExhausted(f"{label}: DoH returned RCODE {rcode}")
    return list(data.get("Answer") or [])


async def _doh_txt(client: httpx.AsyncClient, name: str, *, label: str) -> list[str]:
    """TXT records for `name`. Returns the parsed (quote-stripped) data strings."""
    answers = await _doh_answers(client, name, "TXT", label=label)
    return [_strip_quotes(a.get("data", "")) for a in answers if a.get("type") == 16 and a.get("data")]


async def _doh_has_mx(client: httpx.AsyncClient, name: str, *, label: str) -> bool:
    """True if `name` has any MX records. Used to decide whether a host (or its
    apex) is set up to receive mail at all - non-mail-sending subdomains
    legitimately don't need their own SPF/DMARC.

    A null MX (`0 .`, RFC 7505) does not count: it is the domain saying in so
    many words that it accepts no mail, the opposite of what an MX means."""
    answers = await _doh_answers(client, name, "MX", label=label)
    return any(
        a.get("type") == 15 and not _is_null_mx(str(a.get("data", "")))
        for a in answers
    )


def _is_null_mx(data: str) -> bool:
    parts = data.split()
    return len(parts) == 2 and parts[0] == "0" and parts[1] == "."


def _spf_authorises_no_sender(record: str) -> bool:
    """True for `v=spf1 -all` with nothing else: the owner stating that no
    server may send mail as this domain."""
    return record.lower().split() == ["v=spf1", "-all"]


def _dkim_public_key(record: str) -> str | None:
    """The `p=` value of a DKIM key record, quoting and whitespace removed.

    '' is a revoked key (RFC 6376 §3.6.1), and None means the record has no
    `p=` at all, which is not a usable key either. Long keys arrive from DoH
    split into several quoted strings, hence stripping `"` inside the value.
    """
    for tag in record.split(";"):
        name, sep, value = tag.partition("=")
        if sep and re.sub(r'[\s"]', "", name).lower() == "p":
            return re.sub(r'[\s"]', "", value)
    return None


_SPF_ALL_RE = re.compile(r"(?:^|\s)([-~?+])all(?:\s|;|$)")


def _parse_spf_policy(record: str) -> str:
    """Return the all-qualifier from an SPF record: '-' (fail), '~' (softfail),
    '?' (neutral), '+' (pass), or '' (no `all` mechanism).

    Anchored on whitespace / start / end / ';' explicitly: a plain `\\b`
    boundary doesn't work here because `[-~?+]` and the preceding space are
    both non-word characters, so there is no word boundary between them.
    """
    m = _SPF_ALL_RE.search(record)
    return m.group(1) if m else ""


def _parse_dmarc_policy(record: str) -> tuple[str, str]:
    """Return (p, sp) tags from a DMARC record. Empty string if not set."""
    p = ""
    sp = ""
    for kv in record.split(";"):
        kv = kv.strip()
        if "=" not in kv:
            continue
        k, v = kv.split("=", 1)
        k = k.strip().lower()
        v = v.strip().lower()
        if k == "p":
            p = v
        elif k == "sp":
            sp = v
    return p, sp


class EmailAuthScanner:
    """DMARC / SPF / DKIM check via Cloudflare DNS-over-HTTPS.

    Email-spoofing protection is one of the cheapest, highest-impact wins on
    a domain: every modern mailbox provider rejects unauthenticated mail
    purporting to come from yourdomain.com if you publish strict SPF + DMARC.

    Records typically live at the registered domain (apex), not on every
    subdomain. Scanning a webapp host like app.aave.com penalizes too hard if
    we only probe the leaf - the apex records that actually protect the
    domain are at aave.com. So we walk up the parent chain looking for the
    closest ancestor that has SPF / DMARC, and grade based on what's there.

    For non-mail-sending subdomains (no MX anywhere in the chain, no SPF or
    DMARC anywhere either), email auth simply isn't applicable: the scanner
    returns a link-out result that's excluded from the overall score, rather
    than a false-positive F.

    Probes:
      - SPF:    TXT on each parent of the input host. Closest match wins.
      - DMARC:  TXT on `_dmarc.<each parent>`. Closest match wins.
      - MX:     MX on each parent. Used to detect "this is a mail domain".
      - DKIM:   TXT on `<selector>._domainkey.<host>` AND `<selector>._domainkey.<apex>`
                across 10 common selectors; reports any match.
    """

    name = "Email auth (SPF/DMARC/DKIM)"
    config_key = "email_auth"

    async def scan(self, url: str, *, client: httpx.AsyncClient) -> ScanResult:
        host = urlparse(url).hostname
        if not host:
            return ScanResult(
                scanner=self.name, ok=False,
                error="Could not parse host from URL.",
                link=DOH_URL,
            )
        link = REPORT_URL.format(host=host)

        parents = _parent_domains(host)
        if not parents:
            # No registrable domain: an IP literal, or a bare public suffix.
            # SPF, DMARC and DKIM are properties of a DNS name someone owns, so
            # there is nothing here to get right or wrong. Grading it produced a
            # fabricated F/0 that fed the weighted average at weight 2.0 —
            # previously masked because the old walk invented parent names
            # ("1.1.1.1" -> "1.1.1", "1.1") and tripped the subdomain link-out
            # by accident. Say "not applicable" on purpose instead.
            return ScanResult(
                scanner=self.name, ok=True, grade=None, score=None,
                summary=(
                    f"Skipped: {host} has no registrable domain, so email "
                    "authentication does not apply to it."
                ),
                findings=[Finding(
                    severity="info",
                    title=f"Email auth not applicable to {host}",
                    detail=(
                        "SPF, DMARC and DKIM are published against a domain name. "
                        "An IP address or a bare public suffix has no owner to "
                        "publish them, so this scanner is excluded from the "
                        "overall score rather than scored zero."
                    ),
                )],
                link=link,
                not_applicable=True,
            )
        apex = parents[-1]
        is_subdomain = len(parents) >= 2

        # Build query plan: SPF, DMARC, and MX for every ancestor in parallel,
        # plus DKIM on the input host (and on the apex as a fallback for
        # subdomains that may inherit DKIM-signed mail from the parent zone).
        spf_qs = [
            _doh_txt(client, p, label=f"{self.name} SPF {p}")
            for p in parents
        ]
        dmarc_qs = [
            _doh_txt(client, f"_dmarc.{p}", label=f"{self.name} DMARC {p}")
            for p in parents
        ]
        mx_qs = [
            _doh_has_mx(client, p, label=f"{self.name} MX {p}")
            for p in parents
        ]
        dkim_targets = [host] if host == apex else [host, apex]
        dkim_qs = []
        for target in dkim_targets:
            for sel in DKIM_SELECTORS:
                dkim_qs.append(
                    _doh_txt(
                        client, f"{sel}._domainkey.{target}",
                        label=f"{self.name} DKIM {sel} {target}",
                    )
                )

        # `return_exceptions=True` matters here: a bare gather completes as soon
        # as one child raises but leaves the other ~20 DoH lookups running, so
        # returning early orphaned them onto the shared AsyncClient that
        # run_scans is about to close (and kept hammering Cloudflare after this
        # scanner had already given up). Collect every outcome, then decide.
        results = await asyncio.gather(
            *spf_qs, *dmarc_qs, *mx_qs, *dkim_qs, return_exceptions=True
        )
        first_failure = next((r for r in results if isinstance(r, BaseException)), None)
        if first_failure is not None:
            if isinstance(first_failure, asyncio.CancelledError):
                raise first_failure
            log.error("%s: %s", self.name, first_failure)
            # `str(...)`, not `describe_exc(...)`: RetryExhausted's message is
            # already self-describing and report.explain_error matches on its
            # exact wording. Keep the string byte-identical to what the old
            # `except RetryExhausted as e: str(e)` produced.
            return ScanResult(
                scanner=self.name, ok=False,
                error=str(first_failure) or describe_exc(first_failure), link=link,
            )

        n = len(parents)
        spf_per_parent: list[list[str]] = list(results[0:n])
        dmarc_per_parent: list[list[str]] = list(results[n:2 * n])
        mx_per_parent: list[bool] = list(results[2 * n:3 * n])
        dkim_per_target: list[list[str]] = list(results[3 * n:])

        # Find the closest SPF / DMARC match, walking from leaf to apex.
        spf_records: list[str] = []
        spf_at: str | None = None
        for parent, recs in zip(parents, spf_per_parent):
            if any(r.lower().startswith("v=spf1") for r in recs):
                spf_records = recs
                spf_at = parent
                break

        dmarc_records: list[str] = []
        dmarc_at: str | None = None
        for parent, recs in zip(parents, dmarc_per_parent):
            if any(r.lower().startswith("v=dmarc1") for r in recs):
                dmarc_records = recs
                dmarc_at = parent
                break

        # MX presence anywhere in the chain.
        has_mx = any(mx_per_parent)

        # DKIM: try host first, then apex. Only a record with a non-empty `p=`
        # is a key. An empty one is revoked — and a wildcard
        # `*._domainkey  "v=DKIM1; p="` answers every selector probed — so
        # counting any record that mentions `p=` handed full DKIM credit to a
        # domain whose every key was revoked. Unusable records are remembered
        # so the finding can say what was actually there.
        dkim_records: list[str] = []
        dkim_selector_hit: str | None = None
        dkim_at: str | None = None
        unusable_selector: str | None = None
        unusable_at: str | None = None
        n_sel = len(DKIM_SELECTORS)
        for i, target in enumerate(dkim_targets):
            slot_start = i * n_sel
            slot = dkim_per_target[slot_start:slot_start + n_sel]
            for sel, got in zip(DKIM_SELECTORS, slot):
                filtered = [r for r in got if "v=DKIM1" in r or "k=" in r or "p=" in r]
                keys = [r for r in filtered if _dkim_public_key(r)]
                if keys:
                    dkim_records = keys
                    dkim_selector_hit = sel
                    dkim_at = target
                    break
                if filtered and unusable_selector is None:
                    unusable_selector, unusable_at = sel, target
            if dkim_records:
                break

        # ---- MX-aware skip ----
        # If the input host is a subdomain (3+ labels), and we found NO email
        # records and NO MX anywhere in its parent chain, this isn't a
        # mail-sending host. Treat as link-out: the scanner ran successfully,
        # but there's nothing to grade. The aggregator excludes link-outs from
        # the overall score, so a webapp subdomain doesn't drag the average.
        if is_subdomain and not spf_records and not dmarc_records and not has_mx:
            return ScanResult(
                scanner=self.name, ok=True, grade=None, score=None,
                summary=(
                    f"Skipped: {host} is a subdomain with no MX, SPF, or DMARC anywhere "
                    f"up to {apex}. Not a mail-sending host."
                ),
                findings=[Finding(
                    severity="info",
                    title=f"Email auth not applicable to {host}",
                    detail=(
                        f"Walked parent chain [{', '.join(parents)}] looking for SPF, "
                        f"DMARC, or MX records. Found none. Subdomains that don't send or "
                        f"receive mail don't need their own email-auth records - that "
                        f"protection lives at the apex ({apex}) for the whole zone."
                    ),
                )],
                link=link,
                not_applicable=True,
            )

        # ---- Score (same scoring math as before, against the records we found) ----
        spf_hits_records = [r for r in spf_records if r.lower().startswith("v=spf1")]
        spf_qualifier = _parse_spf_policy(spf_hits_records[0]) if spf_hits_records else ""
        dmarc_hits_records = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
        dmarc_p, dmarc_sp = _parse_dmarc_policy(dmarc_hits_records[0]) if dmarc_hits_records else ("", "")

        score = 0
        # SPF: 35 pts. Strict (-all) full credit, soft (~all) most, neutral half.
        if spf_qualifier == "-":
            score += 35
        elif spf_qualifier == "~":
            score += 28
        elif spf_qualifier in ("?", "+"):
            score += 14
        elif spf_hits_records:
            score += 10  # SPF exists but no `all` qualifier - sloppy
        # DMARC: 45 pts. reject > quarantine > none.
        if dmarc_p == "reject":
            score += 45
        elif dmarc_p == "quarantine":
            score += 32
        elif dmarc_p == "none":
            score += 14
        # A domain that sends no mail and says so everywhere it can: no MX,
        # an SPF record authorising no sender at all, and DMARC telling
        # receivers to reject anything claiming to be from it. That is the
        # complete lockdown for a parked or web-only domain (M3AAWG's parked
        # domain practice), and DKIM signs outgoing mail, so there is nothing
        # for it to sign. Docking 20 points graded the best possible
        # configuration B and told the owner to publish a key they would
        # never use.
        #
        # The DMARC policy that matters is the one receivers apply to *this*
        # host: a record inherited from a parent governs subdomains through
        # `sp=` when it is set (RFC 7489 §6.3), so `p=reject; sp=none` leaves
        # app.example.com wide open even though p says reject.
        host_dmarc_policy = dmarc_sp if (dmarc_at and dmarc_at != host and dmarc_sp) else dmarc_p
        sends_no_mail = (
            not has_mx
            and len(spf_hits_records) == 1
            and _spf_authorises_no_sender(spf_hits_records[0])
            and host_dmarc_policy == "reject"
        )
        # DKIM: 20 pts if at least one common selector publishes a key, or
        # the domain sends no mail to sign.
        if dkim_records or sends_no_mail:
            score += 20

        grade = score_to_letter(score)

        # ---- Findings ----
        findings: list[Finding] = []

        # Helper for the "found via parent" suffix in titles when records live
        # on an ancestor rather than the input host.
        def _at_suffix(at: str | None) -> str:
            if at is None or at == host:
                return ""
            return f" (on {at}, inherited by {host})"

        if not spf_hits_records:
            findings.append(Finding(
                severity="high",
                title="No SPF record published",
                detail=(
                    f"Walked {host}"
                    + (f" -> {' -> '.join(parents[1:])}" if len(parents) > 1 else "")
                    + ". No SPF found at any level."
                ),
                recommendation=(
                    "Publish a TXT record on the apex domain like "
                    "'v=spf1 include:_spf.<your-mail-provider> -all'. "
                    "End with -all (hard fail) once you've inventoried every legitimate sender."
                ),
            ))
        elif spf_qualifier == "":
            findings.append(Finding(
                severity="medium",
                title="SPF record has no `all` qualifier" + _at_suffix(spf_at),
                detail=f"Found: {spf_hits_records[0][:120]}",
                recommendation="Append '-all' (or at minimum '~all') to your SPF record.",
            ))
        elif spf_qualifier == "+":
            findings.append(Finding(
                severity="high",
                title="SPF policy ends in `+all` (passes everyone)" + _at_suffix(spf_at),
                detail=f"Found: {spf_hits_records[0][:120]}",
                recommendation="`+all` is equivalent to no SPF. Replace with `-all`.",
            ))
        elif spf_qualifier == "?":
            findings.append(Finding(
                severity="low",
                title="SPF policy is neutral (`?all`)" + _at_suffix(spf_at),
                detail=f"Found: {spf_hits_records[0][:120]}",
                recommendation="Tighten to '-all' once you're confident your sender list is complete.",
            ))
        elif spf_qualifier == "~":
            # Low, not info: softfail costs 7 of SPF's 35 points, and only
            # non-info findings reach "Top recommendations".
            findings.append(Finding(
                severity="low",
                title="SPF policy is softfail (`~all`)" + _at_suffix(spf_at),
                detail=f"Found: {spf_hits_records[0][:120]}",
                recommendation="Consider tightening to '-all' (hard fail) for stronger anti-spoofing.",
            ))
        else:
            findings.append(Finding(
                severity="info",
                title="SPF policy is hardfail (`-all`)" + _at_suffix(spf_at),
                detail=f"Found: {spf_hits_records[0][:120]}",
            ))
        if len(spf_hits_records) > 1:
            findings.append(Finding(
                severity="medium",
                title=f"Multiple SPF records on {spf_at or host}",
                detail="RFC 7208 §3.2 requires exactly one. Receivers may reject the lookup as PermError.",
                recommendation="Merge into a single TXT record.",
            ))

        if not dmarc_hits_records:
            findings.append(Finding(
                severity="high",
                title="No DMARC record published",
                detail=(
                    f"Walked _dmarc.{host}"
                    + (f" -> " + " -> ".join(f"_dmarc.{p}" for p in parents[1:]) if len(parents) > 1 else "")
                    + ". No DMARC found at any level."
                ),
                recommendation=(
                    "Publish a TXT record at _dmarc.<apex> like "
                    "'v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@<apex>'. "
                    "Start with `p=none` for monitoring, ramp to `quarantine`, then `reject`."
                ),
            ))
        elif dmarc_p == "none":
            findings.append(Finding(
                severity="medium",
                title="DMARC policy is `p=none` (monitoring only)" + _at_suffix(dmarc_at),
                detail=f"Found: {dmarc_hits_records[0][:140]}",
                recommendation="`p=none` only collects reports. Move to `p=quarantine`, then `p=reject` once your senders are aligned.",
            ))
        elif dmarc_p == "quarantine":
            findings.append(Finding(
                severity="low",
                title="DMARC policy is `p=quarantine`" + _at_suffix(dmarc_at),
                detail=f"Found: {dmarc_hits_records[0][:140]}",
                recommendation="Once you've verified DMARC reports show no false positives, move to `p=reject` for full anti-spoofing.",
            ))
        elif dmarc_p == "reject":
            findings.append(Finding(
                severity="info",
                title="DMARC policy is `p=reject`" + _at_suffix(dmarc_at),
                detail=f"Found: {dmarc_hits_records[0][:140]}",
            ))
        # Subdomain policy if present - flag if weaker than main.
        if dmarc_sp and dmarc_p:
            order = {"none": 0, "quarantine": 1, "reject": 2}
            if order.get(dmarc_sp, 0) < order.get(dmarc_p, 0):
                findings.append(Finding(
                    severity="low",
                    title=f"DMARC subdomain policy weaker than main (sp={dmarc_sp}, p={dmarc_p})",
                    recommendation="Drop the `sp=` tag (defaults to `p=`) or set it to match.",
                ))

        if not dkim_records and sends_no_mail:
            findings.append(Finding(
                severity="info",
                title="Domain sends no mail; DKIM not applicable",
                detail=(
                    f"No mail server (no MX, or a null MX), SPF `{spf_hits_records[0][:60]}` "
                    "authorises no sender, and DMARC tells receivers to reject anything "
                    f"claiming to be from {host}. DKIM signs outgoing mail, so there is "
                    "nothing to sign."
                ),
            ))
        elif not dkim_records and unusable_selector is not None:
            unusable_suffix = "" if unusable_at == host else f" on {unusable_at}"
            findings.append(Finding(
                severity="low",
                title=f"DKIM selector `{unusable_selector}`{unusable_suffix} publishes no usable key",
                detail=(
                    "Its record has an empty or missing `p=`, which RFC 6376 treats as a "
                    "revoked key, and no other common selector publishes an active one. "
                    "A `*._domainkey` wildcard answers for every selector without a record "
                    "of its own, so a provider-specific selector that isn't probed may "
                    "still carry a real key - this is not a definitive miss."
                ),
                recommendation=(
                    "If this domain sends mail, publish your provider's current DKIM key. "
                    "If it doesn't, keep the empty record and finish the lockdown instead: "
                    "SPF `v=spf1 -all`, DMARC `p=reject`, and no MX."
                ),
            ))
        elif not dkim_records:
            findings.append(Finding(
                severity="low",
                title="No DKIM key found at common selectors",
                detail=(
                    "Probed: " + ", ".join(DKIM_SELECTORS) + " on "
                    + (f"{host} and {apex}" if host != apex else host)
                    + ". DKIM may still be configured with a non-default selector - this is not a definitive miss."
                ),
                recommendation=(
                    "Make sure your mail provider's DKIM is published (selector is provider-specific)."
                ),
            ))
        else:
            dkim_target_suffix = "" if dkim_at == host else f" on {dkim_at}"
            findings.append(Finding(
                severity="info",
                title=f"DKIM key found at selector `{dkim_selector_hit}`{dkim_target_suffix}",
                detail=dkim_records[0][:160] + ("…" if len(dkim_records[0]) > 160 else ""),
            ))

        # ---- Summary line ----
        bits = []
        if spf_at and spf_at != host:
            bits.append(f"SPF on {spf_at}")
        else:
            bits.append("SPF " + (spf_qualifier + "all" if spf_qualifier else "missing" if not spf_hits_records else "no-all"))
        if dmarc_at and dmarc_at != host:
            bits.append(f"DMARC on {dmarc_at} (p={dmarc_p})")
        else:
            bits.append("DMARC " + (f"p={dmarc_p}" if dmarc_p else "missing"))
        if dkim_records:
            bits.append(f"DKIM sel={dkim_selector_hit}")
        elif sends_no_mail:
            bits.append("DKIM n/a (sends no mail)")
        else:
            bits.append("DKIM not found")
        summary = "; ".join(bits)

        return ScanResult(
            scanner=self.name, ok=True, grade=grade, score=score,
            summary=summary, findings=findings, link=link,
        )
