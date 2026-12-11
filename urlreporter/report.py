from __future__ import annotations

import html as _html
import re
import textwrap

from .runner import Report
from .scanners.base import ScanResult
from .scanners.ssllabs import SSLLABS_ERROR_PREFIX

_URL_RE = re.compile(r"https?://[^\s<>\"')]+[^\s<>\"'),.;:!?]")

_HTTP_STATUS_RE = re.compile(r"last HTTP (\d{3})")
# A scanner that got a non-retryable status back says so once, as
# "<service> returned HTTP NNN" — there was no retry loop to exhaust.
_RETURNED_STATUS_RE = re.compile(r"returned HTTP (\d{3})")
_OBSERVATORY_CODE_RE = re.compile(r"returned HTTP \d{3} \(([a-z0-9-]+)\)")
# email_auth's wording when a resolver answers but with an error RCODE.
_DOH_RCODE_RE = re.compile(r"DoH returned RCODE (\d+)")

# Scanners that fetch the user's own origin directly (rather than going to a
# third-party API). When these get throttled, the user's site / CDN is the
# rate-limiter, not an upstream service.
_DIRECT_TARGET_SCANNERS = frozenset({
    "HTTP→HTTPS redirect",
    "DoS posture",
    "security.txt (RFC 9116)",
})

# Scanners that resolve DNS via Cloudflare DoH instead of system resolver.
_DOH_SCANNERS = frozenset({
    "CAA records",
    "DNSSEC",
    "Email auth (SPF/DMARC/DKIM)",
})

# Scanners that use DoH for one step only. RPKI resolves the site's addresses
# over DoH and makes every other call to RIPEstat, so it can't join the set
# above: that set's "gave up after" rule would blame a RIPEstat outage on
# Cloudflare. Its DoH errors say "DoH" (the retry label and its own messages),
# and only those get the DoH explanations. Without this a SERVFAIL on the
# site's own address lookup was explained as "most likely a fault in Url
# Reporter".
_PARTLY_DOH_SCANNERS = frozenset({
    "RPKI route origin",
})


def _is_doh_error(result: ScanResult) -> bool:
    if result.scanner in _DOH_SCANNERS:
        return True
    return result.scanner in _PARTLY_DOH_SCANNERS and "DoH" in (result.error or "")

# Substrings that mean "we couldn't reach the host" at the network layer.
_TLS_VERIFY_RE = re.compile(r"CERTIFICATE_VERIFY_FAILED\]?\s*(?:certificate verify failed:\s*)?([^(\n]*)")

_UNREACHABLE_MARKERS = (
    "ConnectError",
    "Name or service not known",
    "Connection refused",
    "nodename nor servname",
    "Temporary failure in name resolution",
    "ConnectTimeout",
)


def _logs_pointer(log_path: str | None, fallback: str) -> str:
    """Point the reader at the per-run log, if they can open one.

    `log_path` is only passed when the reader of this output can read the
    file — the CLI, whose log sits in the user's own ./logs/. The web surface
    passes nothing: its readers can't see the server's disk, and the absolute
    path used to leak into every downloaded report. They get `fallback`, a
    next step they can actually take.
    """
    return f" See {log_path} for details." if log_path else f" {fallback}"


def _hits_target_directly(result: ScanResult) -> bool:
    if result.scanner in _DIRECT_TARGET_SCANNERS:
        return True
    # The security headers check makes two calls: one to securityheaders.com
    # (upstream) and a fallback fetch of the user's origin. The retry label
    # tells us which one exhausted.
    if result.scanner == "Security headers" and result.error and "direct fetch" in result.error:
        return True
    return False


def _explain_http_status(result: ScanResult, status: int, log_path: str | None = None) -> dict[str, str]:
    direct = _hits_target_directly(result)
    if status == 429:
        if direct:
            return {
                "title": "Your target rate-limited us (HTTP 429)",
                "body": (
                    "This scanner contacts your target site directly. Several scanners "
                    "run in parallel and a few of them hit your origin within milliseconds, "
                    "which can trip Cloudflare/WAF rate limits. Every retry got the same 429. "
                    # --only is a CLI flag; the web form has no scanner picker,
                    # and web visitors were told to use "fewer checkboxes".
                    + ("Re-run after a minute, or scan with --only to send fewer requests at once."
                       if log_path else "Re-run the scan after a minute.")
                ),
            }
        return {
            "title": "Third-party API rate-limited us (HTTP 429)",
            "body": (
                "The third-party scanner service rate-limited us across all retries. "
                "This is not a problem with your target. Wait a minute and re-run."
            ),
        }
    if 500 <= status <= 599:
        if direct:
            return {
                "title": f"Your target returned a server error (HTTP {status})",
                "body": (
                    "This scanner contacts your target site directly, and your origin "
                    "(or its CDN) responded with a server error on every attempt. "
                    "Check whether the target is healthy, then re-run."
                ),
            }
        return {
            "title": f"Third-party scanner had a server error (HTTP {status})",
            "body": (
                "The third-party scanner service returned a server error on every retry. "
                "This is not a problem with your target. Usually transient, try again later."
            ),
        }
    if status in (408, 504):
        return {
            "title": f"Server timed out (HTTP {status})",
            "body": (
                "The endpoint accepted our connection but timed out before producing "
                "a response, on every retry. Re-run the scan."
            ),
        }
    if status == 404:
        return {
            "title": "Endpoint returned 404",
            "body": (
                "The scanner endpoint reported the resource as not found, even after "
                "retries. Some upstreams (e.g. crt.sh) return 404 under load until "
                "their cache warms; other times this is a real miss."
            ),
        }
    if 400 <= status <= 499 and _is_doh_error(result):
        return {
            "title": f"Cloudflare's DNS service rejected the lookup (HTTP {status})",
            "body": (
                "This scanner reads DNS records through Cloudflare's public DoH "
                "endpoint (https://cloudflare-dns.com/dns-query), which refused the "
                "query. That is not a verdict on your DNS records, and the scanner "
                "is left out of the overall score. Re-run the scan."
            ),
        }
    if 400 <= status <= 499 and result.scanner in _PARTLY_DOH_SCANNERS:
        # RPKI's other calls go to RIPEstat, which never contacts the site, so
        # the generic "would not scan this particular site" below is wrong.
        return {
            "title": f"RIPEstat rejected the routing lookup (HTTP {status})",
            "body": (
                "This scanner asks RIPEstat (stat.ripe.net) which network announces "
                "the site's addresses and whether a ROA covers them. RIPEstat refused "
                "that query. It never contacts your site, so this says nothing about "
                "it, and the scanner is left out of the overall score. Re-run the scan."
            ),
        }
    if 400 <= status <= 499:
        return {
            "title": f"The scanner service refused this request (HTTP {status})",
            "body": (
                "The third-party service would not scan this particular site. That "
                "usually comes down to how the site answers automated requests, not "
                "a flaw in its security. This scanner is left out of the overall "
                "score. Open its link to try the check on the service's own site."
            ),
        }
    return {
        "title": f"HTTP {status} error",
        "body": (
            f"The scanner endpoint answered HTTP {status}."
            + _logs_pointer(log_path, "Re-run the scan; if it keeps failing, the "
                            "service may not support this site.")
        ),
    }


# Observatory scans from Mozilla's servers and answers a site it can't grade
# with HTTP 422 and one of these codes (mdn-http-observatory, src/api/errors.js).
# The scanner puts the code in a "(code)" slot after the status.
_OBSERVATORY_VANTAGE = (
    "Mozilla Observatory connects to your site from Mozilla's own servers, "
    "not from your browser or ours. "
)
_OBSERVATORY_RETRY = (
    " Observatory is left out of the overall score; open its link to retry "
    "the scan on developer.mozilla.org."
)
_OBSERVATORY_EXPLANATIONS: dict[str, dict[str, str]] = {
    "site-down": {
        "title": "Mozilla's scanner couldn't reach your site",
        "body": (
            _OBSERVATORY_VANTAGE
            + "It could not get a response. Common causes: the site is only "
            "reachable from a private network or VPN, a firewall, geo-block or "
            "WAF drops traffic from cloud providers, or the site was briefly down."
            + _OBSERVATORY_RETRY
        ),
    },
    "unexpected-status-code": {
        "title": "Your site answered Mozilla's scanner with an error status",
        "body": (
            _OBSERVATORY_VANTAGE
            + "Observatory only grades a normal page, and your site returned the "
            "status quoted above instead. The usual cause is a bot challenge or "
            "WAF (403 or 503), or a homepage that errors for clients without "
            "cookies or JavaScript."
            + _OBSERVATORY_RETRY
        ),
    },
    "invalid-hostname-lookup": {
        "title": "Mozilla couldn't resolve this hostname",
        "body": (
            _OBSERVATORY_VANTAGE
            + "Its DNS lookup for the hostname failed. That happens with names "
            "that only exist on an internal network, and with domains whose DNS "
            "has not propagated yet."
            + _OBSERVATORY_RETRY
        ),
    },
    "invalid-hostname-ip": {
        "title": "Mozilla Observatory doesn't scan IP addresses",
        "body": (
            "Observatory only accepts hostnames. Scan the site by its domain "
            "name to get an Observatory grade."
        ),
    },
    "invalid-hostname": {
        "title": "Mozilla Observatory rejected this hostname",
        "body": (
            "Observatory considered the hostname invalid and did not scan it. "
            "It only accepts public, fully qualified domain names."
            + _OBSERVATORY_RETRY
        ),
    },
}
_OBSERVATORY_EXPLANATIONS["invalid-site"] = _OBSERVATORY_EXPLANATIONS["invalid-hostname"]


def explain_error(result: ScanResult, log_path: str | None = None) -> dict[str, str] | None:
    """Return a plain-English explanation of why a scanner errored, or None.

    Output shape: ``{"title": str, "body": str}``. Designed to back a "What does
    this mean?" expandable section on the report. Returns None for non-errored
    results or when we have no canned guidance for the error string.

    Pass `log_path` only when the reader can open that file (the CLI). Without
    it the explanation never mentions logs — web readers can't see the server.
    """
    if result.ok or not result.error:
        return None
    err = result.error

    if "the scanner did not finish in time" in err:
        return {
            "title": "The scanner ran out of time",
            "body": (
                "Every scanner is stopped once the scan's time limit is up, and "
                "this one had not finished. Usually the site, or the service the "
                "scanner asks, was answering very slowly or kept a connection open "
                "without completing. The scanner is left out of the overall "
                "score. Re-run the scan; if it happens every time, check how the "
                "site responds to automated clients."
            ),
        }

    if "exceeded" in err and "MiB; stopped reading" in err:
        return {
            "title": "The site sent more data than a scan will read",
            "body": (
                "A scan reads a bounded amount from each response, and this one "
                "went past the limit, so the scanner stopped. A normal page or "
                "security.txt is nowhere near it; check what the site serves to "
                "automated clients at that address. The scanner is left out of "
                "the overall score."
            ),
        }

    if result.scanner == "SSL Labs" and "Timed out after" in err:
        return {
            "title": "SSL Labs is still assessing your site",
            "body": (
                "SSL Labs runs a 1-3 minute live assessment on cache miss. With "
                "SSL_LABS_USE_CACHE=true, the second run on the same host typically "
                "completes in seconds because SSL Labs serves the cached result. "
                "Retry, or scan with --only excluding ssl_labs."
            ),
        }

    if result.scanner == "SSL Labs" and err.startswith(SSLLABS_ERROR_PREFIX):
        reason = err[len(SSLLABS_ERROR_PREFIX):].rstrip(".")
        return {
            "title": "SSL Labs could not assess your site",
            "body": (
                f"SSL Labs answered, but its test of the site failed: {reason}. Usual "
                "causes are nothing listening on port 443, a hostname SSL Labs cannot "
                "resolve, or a firewall that blocks its test servers. Check that the site "
                "loads over HTTPS from outside your network, then scan again."
            ),
        }

    is_unreachable = any(m in err for m in _UNREACHABLE_MARKERS)

    if _is_doh_error(result) and (
        is_unreachable
        or "cloudflare-dns" in err.lower()
        or ("last error" in err and "gave up after" in err)
    ):
        return {
            "title": "Cloudflare DoH was unreachable",
            "body": (
                "This scanner uses Cloudflare's public DoH endpoint "
                "(https://cloudflare-dns.com/dns-query) to resolve DNS records. "
                "The lookups failed at the network layer on every retry. "
                + ("Re-run when your network reaches Cloudflare again." if log_path
                   else "That is on Url Reporter's side, not your site's: re-run the scan in a few minutes.")
            ),
        }

    rcode_match = _DOH_RCODE_RE.search(err)
    if _is_doh_error(result) and rcode_match:
        rcode = int(rcode_match.group(1))
        if rcode == 2:
            return {
                "title": "DNS lookups for this domain fail (SERVFAIL)",
                "body": (
                    "Cloudflare's resolver answered SERVFAIL: it could not get a "
                    "trustworthy answer for this domain. That usually points at the "
                    "domain's own DNS, such as DNSSEC signatures that don't validate "
                    "or nameservers that don't respond. Check the DNSSEC row of this "
                    "report, then re-run the scan once the DNS is fixed."
                ),
            }
        return {
            "title": f"Cloudflare's resolver refused the lookup (DNS RCODE {rcode})",
            "body": (
                "This scanner reads DNS records through Cloudflare's public DoH "
                "endpoint, which answered with an error code instead of records. "
                "That is not a verdict on your DNS records, and the scanner is "
                "left out of the overall score. Re-run the scan."
            ),
        }

    if result.scanner == "Mozilla Observatory":
        code_match = _OBSERVATORY_CODE_RE.search(err)
        if code_match and code_match.group(1) in _OBSERVATORY_EXPLANATIONS:
            return _OBSERVATORY_EXPLANATIONS[code_match.group(1)]

    status_match = _HTTP_STATUS_RE.search(err) or _RETURNED_STATUS_RE.search(err)
    if status_match:
        return _explain_http_status(result, int(status_match.group(1)), log_path=log_path)

    # httpcore reports a failed TLS handshake as ConnectError, which matched
    # the unreachable branch below: an expired certificate was explained as a
    # DNS or TCP failure, right under an error line naming the certificate.
    tls_match = _TLS_VERIFY_RE.search(err)
    if _hits_target_directly(result) and tls_match:
        reason = (tls_match.group(1) or "").strip().rstrip(".") or "the certificate was not accepted"
        return {
            "title": "Your site's TLS certificate failed verification",
            "body": (
                f"The connection stopped at the TLS handshake: {reason}. Browsers will "
                "show visitors the same warning. Check that the certificate has not "
                "expired, covers this hostname, and is served with its full chain."
            ),
        }

    if _hits_target_directly(result) and is_unreachable:
        return {
            "title": "Could not connect to your target",
            "body": (
                "DNS lookup or TCP connection to the host failed on every retry. "
                # On the web, "this machine" was the server, not the reader's.
                + ("Verify the URL works in a browser from this machine, and that no "
                   "firewall is blocking outbound TLS to the target." if log_path
                   else "Check that the site loads in a browser and that its hostname resolves "
                   "in public DNS: a site reachable only on a private network can't be scanned from here.")
            ),
        }

    if "last error" in err and "gave up after" in err:
        return {
            "title": "Network error",
            "body": (
                "Repeated network-level failures while contacting the scanner endpoint "
                "(connection refused, DNS failure, or socket timeout). Every retry hit "
                "the same problem."
                + (
                    " Re-run the scan; if it persists, check your network."
                    + _logs_pointer(log_path, "")
                    if log_path else
                    " This is usually temporary: re-run the scan in a few minutes."
                )
            ),
        }

    if "API Key" in err and "securityheaders" in err.lower():
        return {
            "title": "securityheaders.com requires an API key for letter grades",
            "body": (
                "securityheaders.com no longer returns the X-Grade header to "
                "unauthenticated clients - they sell that as a paid API. We normally "
                "fall back to fetching your target's headers directly and surfacing the "
                "missing security headers as findings. If this report shows no findings "
                "for this scanner, the direct fetch also failed (target unreachable or "
                "blocking us)."
            ),
        }

    return {
        "title": "Unexpected scanner failure",
        "body": (
            "The scanner stopped on an error we have no specific explanation for, "
            "most likely a fault in Url Reporter or in the scanner service rather "
            "than in your site's security. The scanner is left out of the overall "
            "score."
            + _logs_pointer(log_path, "Re-run the scan; if it keeps failing for "
                            "this URL, please report it using the bug-report "
                            "address on the Contact page.")
        ),
    }


def _md_code_span(text: str) -> str:
    """Wrap `text` in a backtick code span that survives backticks inside it.

    CommonMark closes a code span at the first backtick run of the same length,
    so a URL containing a backtick broke out of the span and took the
    surrounding link construct with it — the heading rendered with no link at
    all. The delimiter therefore has to be longer than the longest run in the
    content, and content that starts or ends with a backtick needs one space of
    padding (which the renderer strips back off).
    """
    return _md_code(text)


# Characters that break a `<...>` markdown link destination, and the
# percent-escapes that carry the same meaning to any HTTP client. Backslash
# escaping is not usable here: CommonMark gives code spans higher precedence
# than links, so a backtick inside a destination is consumed as a code span
# before the link is ever parsed — and real renderers disagree about honouring
# `\<` inside angle brackets anyway. Percent-encoding is unambiguous.
_MD_DEST_ESCAPES = (
    ("<", "%3C"),
    (">", "%3E"),
    ("`", "%60"),
    ("\\", "%5C"),
    (" ", "%20"),
)


def _md_destination(url: str) -> str:
    """Render `url` as a `<...>`-delimited markdown link destination.

    Angle brackets are what let a URL carrying parentheses work as a
    destination, but the destination ends at the first `>` — so a URL with a
    literal `>` truncated the link and leaked the rest into the document as
    text, and one with a backtick produced no link at all. Only the handful of
    genuinely unusable characters are encoded; existing `%XX` escapes in the
    URL are left alone rather than double-encoded.
    """
    for char, escape in _MD_DEST_ESCAPES:
        url = url.replace(char, escape)
    return f"<{url}>"


def _esc(value: object) -> str:
    return _html.escape("" if value is None else str(value), quote=True)


def _safe_link(url: object) -> str:
    """Return `url` only if it is http(s), else "".

    Mirrors `registration._safe_http_url` and progress-poll.js's `safeHref`.
    Escaping handles special characters but not dangerous *schemes*, so a
    `javascript:` value reaching `ScanResult.link` would render as a live
    href in a report people open and forward. Every scanner builds `link`
    from a constant plus a validated host today, so this is defence in
    depth — but it is the same defence the RDAP path and the live progress
    table already apply to exactly this kind of value.
    """
    if not isinstance(url, str):
        return ""
    s = url.strip()
    return s if s.lower().startswith(("http://", "https://")) else ""


def _format_timestamp(dt) -> str:
    """Format a UTC datetime as e.g. '3/May/2026 at 22:33 UTC'."""
    return f"{dt.day}/{dt.strftime('%b')}/{dt.year} at {dt.strftime('%H:%M')} UTC"


def _format_date(dt) -> str:
    """Format a UTC datetime as e.g. '12/Mar/2026' (no time)."""
    return f"{dt.day}/{dt.strftime('%b')}/{dt.year}"


def _format_age(days: int | None) -> str:
    """Render a day count as 'N years', 'N months', or 'N days'."""
    if days is None:
        return ""
    if days < 0:
        days = abs(days)
    if days >= 365:
        years = days // 365
        return f"{years} year" + ("s" if years != 1 else "")
    if days >= 30:
        # Cap at 11 so 360-364 days don't render as "12 months"; the very
        # next day rolls into the years branch as "1 year".
        months = min(days // 30, 11)
        return f"{months} month" + ("s" if months != 1 else "")
    return f"{days} day" + ("s" if days != 1 else "")


def _registration_summary_line(reg) -> str:
    """One-line text summary of registration (for the terminal summary block)."""
    if reg is None:
        return ""
    bits: list[str] = []
    if reg.registrar:
        bits.append(f"Registrar: {reg.registrar}")
    if reg.expires is not None:
        days = reg.days_until_expiry
        # Day 0 splits on the timestamp, as the page and Markdown do: it read
        # "Expires <date> (0 days)" even for a domain that had lapsed hours ago.
        if days is not None and (days < 0 or (days == 0 and reg.is_expired)):
            when = "today" if days == 0 else f"{_format_age(days)} ago"
            bits.append(f"EXPIRED {when} ({_format_date(reg.expires)})")
        elif days == 0:
            bits.append(f"Expires today ({_format_date(reg.expires)})")
        elif days is not None:
            bits.append(f"Expires {_format_date(reg.expires)} (in {_format_age(days)})")
    if not bits:
        return ""
    return " · ".join(bits)


def _registration_security_line(reg) -> str:
    """One-line text summary of registration security signals (for the terminal summary block).

    Surfaces Registrar lock, Registry lock, and DNSSEC. Returns an empty string when no
    signal is determinate (e.g. some ccTLDs return no RDAP status codes), so the caller
    can skip the line entirely instead of printing 'Security: ' on its own.
    """
    if reg is None:
        return ""
    bits: list[str] = []
    if reg.locked is True:
        bits.append("Registrar lock On")
    elif reg.locked is False:
        bits.append("Registrar lock Off")
    if reg.registry_locked is True:
        bits.append("Registry lock On")
    elif reg.registry_locked is False:
        bits.append("Registry lock Off")
    if reg.dnssec is True:
        bits.append("DNSSEC Signed")
    elif reg.dnssec is False:
        bits.append("DNSSEC Unsigned")
    if not bits:
        return ""
    return "Security: " + " · ".join(bits)


def _render_registration_html(reg) -> list[str]:
    """Render the Registration card for the HTML report. Empty list when no data."""
    if reg is None:
        return []
    # Two-row layout: row 1 = identity/dates, row 2 = security signals.
    cells_row1: list[tuple[str, str, str, str | None]] = []  # (label, value_html, urgency, tooltip)
    cells_row2: list[tuple[str, str, str, str | None]] = []
    if reg.registrar:
        # Scheme-checked here as well as when the RDAP answer was parsed, like
        # every other link the report renders: a `RegistrationInfo` built
        # elsewhere must not be able to put a `javascript:` href in a report.
        registrar_url = _safe_link(reg.registrar_url)
        if registrar_url:
            v = (
                f"<a href='{_esc(registrar_url)}' target='_blank' "
                f"rel='noopener noreferrer'>{_esc(reg.registrar)}</a>"
            )
        else:
            v = _esc(reg.registrar)
        cells_row1.append(("Registrar", v, "", None))
    if reg.created is not None:
        age = _format_age(reg.domain_age_days)
        sub = f"<span class='reg-sub'>{_esc(age + ' old')}</span>" if age else ""
        cells_row1.append(("Created", f"{_esc(_format_date(reg.created))}{sub}", "", None))
    if reg.expires is not None:
        days = reg.days_until_expiry
        if days is None:
            sub = ""
            urg = ""
        elif days < 0:
            sub = f"<span class='reg-sub'>expired {_esc(_format_age(days))} ago</span>"
            urg = "reg-critical"
        elif days == 0:
            # Same UTC calendar day — split by actual timestamp.
            label = "expired today" if reg.is_expired else "expires today"
            sub = f"<span class='reg-sub'>{label}</span>"
            urg = "reg-critical"
        elif days <= 30:
            sub = f"<span class='reg-sub'>in {_esc(_format_age(days))}</span>"
            urg = "reg-critical"
        elif days <= 90:
            sub = f"<span class='reg-sub'>in {_esc(_format_age(days))}</span>"
            urg = "reg-warning"
        else:
            sub = f"<span class='reg-sub'>in {_esc(_format_age(days))}</span>"
            urg = ""
        cells_row1.append(("Expires", f"{_esc(_format_date(reg.expires))}{sub}", urg, None))
    if reg.dnssec is True:
        cells_row2.append((
            "DNSSEC",
            "Signed",
            "reg-good",
            "A DS record is published in the parent zone. Resolvers can validate "
            "the chain of trust and detect tampered DNS responses.",
        ))
    elif reg.dnssec is False:
        cells_row2.append((
            "DNSSEC",
            "Unsigned",
            "reg-warning",
            "No DS record is published in the parent zone, so DNS responses cannot "
            "be cryptographically validated. Cache-poisoning or MITM attacks on "
            "resolvers could redirect this domain undetected.",
        ))
    if reg.locked is True:
        cells_row2.append((
            "Registrar lock",
            "On <span class='reg-sub'>via your registrar account</span>",
            "reg-good",
            "Transfer, update, and delete are blocked at the registrar (client*Prohibited). "
            "Standard protection against casual transfer or modification. A determined "
            "attacker who compromises the registrar account can disable this. For stronger "
            "protection, ask your registrar about Registry lock.",
        ))
    elif reg.locked is False:
        cells_row2.append((
            "Registrar lock",
            "Off <span class='reg-sub'>via your registrar account</span>",
            "reg-warning",
            "Domain transfers and changes are not blocked at the registrar. Anyone with "
            "registrar-account access could move this domain or modify nameservers. Best "
            "practice: enable transfer lock at your registrar; for high-value domains also "
            "ask about Registry lock (registry-level protection with out-of-band auth).",
        ))
    if reg.registry_locked is True:
        cells_row2.append((
            "Registry lock",
            "On <span class='reg-sub'>via the TLD registry<br>(out-of-band auth)</span>",
            "reg-good",
            "Registry-level lock is active (serverUpdateProhibited and/or related codes). "
            "Changes to nameservers, contacts, or DNSSEC require out-of-band verification at "
            "the registry; even a compromised registrar account cannot lift it. The strongest "
            "available domain-level protection against DNS-hijack and unauthorized-transfer attacks.",
        ))
    elif reg.registry_locked is False:
        cells_row2.append((
            "Registry lock",
            "Off <span class='reg-sub'>via the TLD registry<br>(out-of-band auth)</span>",
            "reg-warning",
            "No registry-level lock is set. Without serverUpdateProhibited, a compromised "
            "registrar account can swap nameservers and redirect this domain. This is the attack "
            "vector behind several real-world DNS-hijack incidents on high-value sites. For "
            "high-value domains, ask your registrar about Registry Lock; it adds out-of-band "
            "verification at the registry layer (most TLD registries offer it, often as a paid add-on).",
        ))
    if reg.name_servers:
        ns_count = len(reg.name_servers)
        if ns_count == 1:
            ns_urg = "reg-warning"
            ns_sub = "RFC violation (need 2+)"
            ns_tip = (
                "Single nameserver violates RFC 1912 §2.3, which says \"you should "
                "have at least two name servers for every domain\". If this NS goes "
                "down or its provider is compromised, the entire domain becomes "
                "unreachable or hijackable. Add at least one secondary nameserver."
            )
        elif ns_count <= 6:
            ns_urg = "reg-good"
            ns_sub = "RFC-compliant" if ns_count == 2 else "healthy count"
            ns_tip = (
                "Two or more nameservers, the RFC 1912 §2.3 recommended minimum. "
                "Healthy configuration for typical production domains. Consider 3+ "
                "across multiple providers if availability is critical."
            )
        else:
            ns_urg = ""
            ns_sub = "above typical"
            ns_tip = (
                "More than the typical 2-4 nameservers. Not a problem; some large "
                "operators publish many for global redundancy or anycast diversity."
            )
        cells_row2.append((
            "Nameservers",
            f"{ns_count} <span class='reg-sub'>{ns_sub}</span>",
            ns_urg,
            ns_tip,
        ))
    if reg.registrant_country:
        cells_row2.append(("Registrant country", _esc(reg.registrant_country), "", None))
    if not (cells_row1 or cells_row2):
        return []
    parts: list[str] = []
    parts.append("<section class='registration-card'>")
    parts.append("<p class='section-eyebrow'>// registration</p>")
    parts.append(f"<h2>Domain: <code>{_esc(reg.domain)}</code></h2>")
    for cells_list, row_class in ((cells_row1, "reg-grid-row1"), (cells_row2, "reg-grid-row2")):
        if not cells_list:
            continue
        parts.append(f"<div class='reg-grid {row_class}'>")
        for label, value_html, urg, tip in cells_list:
            parts.append(f"<div class='reg-cell {urg}'>")
            if tip:
                tip_esc = _esc(tip)
                info = (
                    f"<span class='reg-info' tabindex='0' "
                    f"aria-label='{tip_esc}'>"
                    f"<span class='reg-info-icon' aria-hidden='true'>&#9432;</span>"
                    f"<span class='reg-info-tip' role='tooltip'>{tip_esc}</span>"
                    f"</span>"
                )
            else:
                info = ""
            parts.append(f"<div class='reg-label'>{_esc(label)}{info}</div>")
            parts.append(f"<div class='reg-value'>{value_html}</div>")
            parts.append("</div>")
        parts.append("</div>")
    if reg.name_servers:
        ns = ", ".join(_esc(n) for n in reg.name_servers[:6])
        if len(reg.name_servers) > 6:
            ns += f", +{len(reg.name_servers) - 6} more"
        parts.append(f"<p class='reg-ns'><span class='reg-ns-label'>Name servers:</span> {ns}</p>")
    parts.append("</section>")
    return parts


# A code span as CommonMark sees one: a whole backtick run, closed by the next
# run of exactly the same length. Without the lookarounds "``<img>```" counted
# as a span here (two backticks, then the first two of three) while a renderer
# saw no span at all, so the <img> went out unescaped.
#
# On one line only. A renderer splits text into blocks before it pairs
# backticks, so a "span" from one line into the next is no span when the next
# line starts a block of its own ("# …", "- …", or anything after a blank
# line): with re.DOTALL here, "`x\n# <img onerror=…> `" kept its <img> raw and
# a renderer drew it as a live tag inside a heading. A real span that wraps
# a line now has its `<` escaped, which costs a visible backslash at most.
_MD_CODE_SPAN_RE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def _md_escape(text: str) -> str:
    """Escape the characters that let text outside a code span become markup.

    Backslash first, or "\\<img>" turned the added escape into an escaped
    backslash and left the tag live. "[" stops "![x](https://…)" in a site's
    security.txt or SPF record becoming an image that loads when the report
    is opened."""
    return text.replace("\\", "\\\\").replace("<", "\\<").replace("[", "\\[")


def _md_text(value: object) -> str:
    """Scanner or site text, safe to interpolate into the Markdown report.

    Markdown passes raw HTML through, so `<` has to be escaped: advice such as
    "redirect from http://<host>/" lost its placeholders, a recommendation
    mentioning <script> tags swallowed the rest of the report when rendered,
    and a site's own security.txt could put a live <img onerror> into it.
    Code spans are left alone: scanners use them on purpose, and a backslash
    inside one would show up literally."""
    text = "" if value is None else str(value)
    out: list[str] = []
    last = 0
    for match in _MD_CODE_SPAN_RE.finditer(text):
        out.append(_md_escape(text[last:match.start()]))
        out.append(match.group(0))
        last = match.end()
    out.append(_md_escape(text[last:]))
    return "".join(out)


def _md_code(value: object) -> str:
    """`value` as one inline code span, whatever backticks or line breaks it
    contains.

    A blank line ends the paragraph, and the code span with it: an error
    string carrying one put everything after it into the document as
    Markdown, where a `<img onerror>` is live HTML. Line breaks become single
    spaces, so the span stays one span."""
    text = "" if value is None else str(value)
    text = re.sub(r"\s*[\r\n]\s*", " ", text)
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _render_registration_md(reg) -> list[str]:
    """Render the Registration section for the markdown report. Empty list when no data."""
    if reg is None:
        return []
    rows: list[tuple[str, str]] = []
    if reg.registrar:
        registrar_url = _safe_link(reg.registrar_url)  # http(s) only, as in HTML
        if registrar_url:
            # "]" would end the link text early.
            name = _md_text(reg.registrar).replace("]", "\\]")
            # Angle-bracketed and escaped: a ")" in the URL ended the link early.
            rows.append(("Registrar", f"[{name}]({_md_destination(registrar_url)})"))
        else:
            rows.append(("Registrar", _md_text(reg.registrar)))
    if reg.created is not None:
        age = _format_age(reg.domain_age_days)
        rows.append(("Created", f"{_format_date(reg.created)}" + (f" ({age} old)" if age else "")))
    if reg.expires is not None:
        days = reg.days_until_expiry
        urgency = ""
        if days is not None:
            if days < 0:
                urgency = f" — **EXPIRED {_format_age(days)} ago**"
            elif days == 0:
                # Same UTC calendar day — split by actual timestamp.
                urgency = " — **EXPIRED today**" if reg.is_expired else " — **expires today**"
            elif days <= 30:
                urgency = f" — **expires in {_format_age(days)}**"
            elif days <= 90:
                urgency = f" — expires in {_format_age(days)}"
            else:
                urgency = f" (in {_format_age(days)})"
        rows.append(("Expires", f"{_format_date(reg.expires)}{urgency}"))
    if reg.updated is not None:
        rows.append(("Last changed", _format_date(reg.updated)))
    if reg.locked is True:
        rows.append(("Registrar lock", "On (via your registrar account)"))
    elif reg.locked is False:
        rows.append(("Registrar lock", "Off (via your registrar account)"))
    if reg.registry_locked is True:
        rows.append(("Registry lock", "On (via the TLD registry, out-of-band auth)"))
    elif reg.registry_locked is False:
        rows.append(("Registry lock", "Off (via the TLD registry, out-of-band auth)"))
    if reg.dnssec is True:
        rows.append(("DNSSEC at registry", "Signed"))
    elif reg.dnssec is False:
        rows.append(("DNSSEC at registry", "Unsigned"))
    if reg.name_servers:
        ns_count = len(reg.name_servers)
        ns = _md_text(", ".join(reg.name_servers[:4]))
        if ns_count > 4:
            ns += f", +{ns_count - 4} more"
        if ns_count == 1:
            ns_state = "RFC violation; need 2+"
        elif ns_count <= 6:
            ns_state = "RFC-compliant" if ns_count == 2 else "healthy count"
        else:
            ns_state = "above typical"
        rows.append(("Name servers", f"{ns} ({ns_count}, {ns_state})"))
    if reg.registrant_country:
        rows.append(("Registrant country", _md_text(reg.registrant_country)))
    if not rows:
        return []
    out: list[str] = []
    out.append("## Registration")
    out.append("")
    out.append(f"_Domain: `{reg.domain}`_")
    out.append("")
    for label, value in rows:
        out.append(f"- **{label}:** {value}")
    out.append("")
    return out


def _linkify_html(text: str | None) -> str:
    """Escape `text` for HTML and turn URLs into anchor tags."""
    if not text:
        return ""
    out: list[str] = []
    pos = 0
    for m in _URL_RE.finditer(text):
        out.append(_esc(text[pos:m.start()]))
        url = m.group(0)
        out.append(
            f'<a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">{_esc(url)}</a>'
        )
        pos = m.end()
    out.append(_esc(text[pos:]))
    return "".join(out)


def _partial_note(report: Report) -> str | None:
    """The sentence a partial report opens with, or None for a complete one."""
    if not report.unfinished:
        return None
    total = len(report.results) + len(report.unfinished)
    return (
        f"Partial report: {len(report.unfinished)} of {total} scanners did not finish "
        f"({', '.join(report.unfinished)}), so the grade covers only the ones that did."
    )


def _elapsed_line(report: Report) -> str:
    # "completed" only when it did: an interrupted scan stopped.
    verb = "stopped after" if report.unfinished else "completed in"
    return f"Scan {verb} {int(round(report.total_elapsed or 0))}s."


def render_summary(report: Report, log_path: str | None = None) -> str:
    """Short text block - used for stdout in the CLI and inline preview on the web page."""
    lines: list[str] = []
    lines.append(f"Security report - {report.url}")
    lines.append(f"Generated {_format_timestamp(report.generated_at)}")
    lines.append("")
    reg_line = _registration_summary_line(report.registration)
    sec_line = _registration_security_line(report.registration)
    # One heading for both lines: it used to come with the first only, so a
    # domain whose RDAP gave locks but no registrar or expiry printed a bare
    # "Security:" line that read as the site's security verdict.
    if reg_line or sec_line:
        lines.append("Registration")
        lines.extend(line for line in (reg_line, sec_line) if line)
        lines.append("")
    if report.overall_score is None:
        lines.append("Overall: no graded scanners returned a score.")
    else:
        lines.append(f"Overall: {report.overall_grade} ({report.overall_score}/100)")
    if _partial_note(report):
        lines.append(_partial_note(report))
    # Mirror the result page's "Scanners ok" KPI so the raw text summary
    # matches what the user sees on screen. Treats link-out scanners as ok
    # (they ran successfully, just without a number) - same as the KPI tile.
    if report.results:
        ok_count = sum(1 for r in report.results if r.ok)
        lines.append(f"Scanners: {ok_count} of {len(report.results)} ok.")
    if report.total_elapsed is not None:
        lines.append(_elapsed_line(report))
    if report.results:
        lines.append("")
        lines.append("Per scanner:")
    for r in report.results:
        if not r.ok:
            lines.append(f"  - {r.scanner}: ERROR - {r.error}")
            explanation = explain_error(r, log_path=log_path)
            if explanation:
                lines.append(f"      ↳ {explanation['title']}")
                wrapped = textwrap.wrap(
                    explanation["body"],
                    width=78,
                    initial_indent="        ",
                    subsequent_indent="        ",
                )
                lines.extend(wrapped)
        elif r.grade is not None or r.score is not None:
            grade = r.grade or "?"
            score = f" ({r.score}/100)" if r.score is not None else ""
            lines.append(f"  - {r.scanner}: {grade}{score}{_summary_tail(r)}")
        elif r.not_applicable:
            lines.append(f"  - {r.scanner}: not applicable{_summary_tail(r)}")
        else:
            lines.append(f"  - {r.scanner}: link-out (manual check){_summary_tail(r)}")

    if report.recommendations:
        lines.append("")
        lines.append("Top recommendations:")
        for finding, source in report.recommendations[:SUMMARY_RECOMMENDATIONS]:
            lines.append(f"  [{finding.severity}] {finding.title} ({source})")
        # Say the list is cut, as the result page does: five lines read as
        # every finding there was.
        more = len(report.recommendations) - SUMMARY_RECOMMENDATIONS
        if more > 0:
            lines.append(f"  + {more} more in the full report")
    elif any(r.ok for r in report.results):
        # Only when something ran, as on the page: with every scanner failed
        # this would read as a clean bill.
        lines.append("")
        lines.append("Top recommendations: none, no actionable findings were surfaced.")
    return "\n".join(lines)


# How many recommendations the text summary lists before pointing at the rest.
SUMMARY_RECOMMENDATIONS = 5


def _summary_tail(r: ScanResult) -> str:
    """' - <summary>' for a text-summary line, or nothing when the scanner gave
    no summary (the default is "", which left a dangling ' - ')."""
    return f" - {r.summary}" if r.summary else ""


def render_markdown(report: Report, log_path: str | None = None) -> str:
    out: list[str] = []
    # Backtick-wrap the URL so markdown renderers don't treat `_`, `*`, `~`,
    # `[` inside the URL as inline formatting in the heading. Both halves need
    # escaping of their own: see _md_code_span and _md_destination.
    out.append(
        f"# Security report: <small>"
        f"[{_md_code_span(report.url)}]({_md_destination(report.url)})</small>"
    )
    out.append("")
    out.append(f"_Generated {_format_timestamp(report.generated_at)} by [Url Reporter](https://urlreporter.com/)_")
    out.append("")

    out.extend(_render_registration_md(report.registration))

    out.append("## Overall")
    out.append("")
    if _partial_note(report):
        out.append(f"> **{_partial_note(report)}**")
        out.append("")
    if report.overall_score is None:
        out.append("No graded scanners returned a score for this run.")
    else:
        out.append(f"**{report.overall_grade}** ({report.overall_score}/100)")
        graded = [r for r in report.results if r.ok and r.score is not None]
        skipped = [r for r in report.results if r.ok and r.score is None and not r.not_applicable]
        not_applicable = [r for r in report.results if r.ok and r.score is None and r.not_applicable]
        failed = [r for r in report.results if not r.ok]
        out.append("")
        parts = [f"{len(graded)} graded scanner(s)"]
        if skipped:
            parts.append(
                f"{len(skipped)} link-out only ({', '.join(r.scanner for r in skipped)}) "
                f"- no score; the report links to each service for a manual check"
            )
        if not_applicable:
            parts.append(
                f"{len(not_applicable)} not applicable to this target "
                f"({', '.join(r.scanner for r in not_applicable)})"
            )
        if failed:
            parts.append(f"{len(failed)} failed ({', '.join(r.scanner for r in failed)})")
        out.append("Aggregated from " + "; ".join(parts) + ".")
    if report.total_elapsed is not None:
        out.append("")
        out.append(f"_{_elapsed_line(report)}_")
    out.append("")

    out.append("## Top recommendations")
    out.append("")
    if not report.recommendations:
        # Only a clean bill when something actually ran: with every scanner
        # failed this read as "nothing to fix".
        if any(r.ok for r in report.results):
            out.append("_No actionable findings were surfaced by the scanners._")
        else:
            out.append("_No scanner completed, so there are no findings to act on._")
    else:
        for i, (finding, source) in enumerate(report.recommendations, start=1):
            line = f"{i}. **[{finding.severity}]** {_md_text(finding.title)} - *{source}*"
            out.append(line)
            # Indented to the item's own content: a fixed 3 spaces fell short
            # of "10. ", so from the tenth item on the advice broke out of the
            # list and the numbering restarted.
            indent = " " * len(f"{i}. ")
            if finding.recommendation:
                out.append(f"{indent}- {_md_text(finding.recommendation)}")
            elif finding.detail:
                out.append(f"{indent}- {_md_text(finding.detail)}")
    out.append("")

    out.append("## Per-scanner results")
    out.append("")
    for r in report.results:
        out.extend(_render_scanner_section(r, log_path=log_path))
        out.append("")

    return "\n".join(out)


_HTML_CSS = """
:root {
  --bg: #060914;
  --surface: #0c1226;
  --raised: #131a33;
  --border: #1f2b4d;
  --border-strong: #2c3a64;
  --tip-bg: #f7f3e8;
  --tip-text: #1f2430;
  --tip-border: #e2d9c4;
  --text: #eef1f8;
  --mute: #8e9ab8;
  --faint: #5f6a85;
  --accent: #4f8cff;
  --accent2: #66e0ff;
  --accent3: #b794ff;
  --good: #3ddc97;
  --warn: #ffb454;
  --bad: #ff5d6c;
  --grad: linear-gradient(120deg, #4f8cff 0%, #66e0ff 50%, #b794ff 100%);
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "JetBrains Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 15px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
body::before {
  content: "";
  position: fixed;
  top: 0; left: 0; right: 0;
  height: 1px;
  background: var(--grad);
  z-index: 100;
}
.wrap {
  max-width: 980px;
  margin: 0 auto;
  padding: 40px 32px 80px;
}
.hero { padding: 36px 0 32px; border-bottom: 1px solid var(--border); margin-bottom: 32px; }
.eyebrow {
  font-family: var(--mono);
  font-size: 15px;
  font-weight: 700;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--accent2);
  margin: 0 0 14px;
}
h1 {
  font-family: var(--sans);
  font-weight: 700;
  font-size: 30px;
  line-height: 1.18;
  letter-spacing: -0.02em;
  margin: 0 0 14px;
}
h1 a { color: inherit; text-decoration: none; }
h1 code {
  font-family: var(--mono);
  font-size: 0.7em;
  font-weight: 500;
  background: transparent;
  border: 1px solid var(--border);
  padding: 4px 10px;
  border-radius: 8px;
  color: var(--accent2);
  word-break: break-all;
  display: inline-block;
  margin-left: 4px;
}
.generated {
  color: var(--mute);
  font-family: var(--mono);
  font-size: 12px;
  letter-spacing: 0.02em;
  margin: 0;
}
.generated a {
  color: inherit;
  text-decoration: none;
  transition: color 140ms;
}
.generated a:hover { color: var(--accent2); }
section { margin-bottom: 32px; }
.section-eyebrow {
  font-family: var(--mono);
  font-size: 15px;
  font-weight: 700;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--accent2);
  margin: 0 0 12px;
}
h2 {
  font-family: var(--sans);
  font-weight: 600;
  font-size: 20px;
  letter-spacing: -0.01em;
  margin: 0 0 18px;
}

.registration-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 18px;
  padding: 24px 28px;
  margin-bottom: 32px;
}
.registration-card h2 { margin-bottom: 18px; font-size: 18px; }
.registration-card h2 code {
  font-family: var(--mono);
  font-size: 16px;
  color: var(--mute);
  background: rgba(255, 255, 255, 0.04);
  padding: 2px 8px;
  border-radius: 6px;
}
.reg-grid {
  display: grid;
  gap: 14px 22px;
}
.reg-grid-row1, .reg-grid-row2 {
  grid-template-columns: repeat(4, 1fr);
}
.reg-grid-row1 {
  margin-bottom: 14px;
}
@media (max-width: 720px) {
  .reg-grid-row1, .reg-grid-row2 { grid-template-columns: repeat(2, 1fr); }
}
@media (max-width: 480px) {
  .reg-grid-row1, .reg-grid-row2 { grid-template-columns: 1fr; }
}
/* At 375px the scanner table was ~450px wide and the whole report scrolled
   sideways; long names, summaries and error text now wrap instead. */
@media (max-width: 600px) {
  /* At 320px the letter-spaced headers alone needed 315px of the 256px the
     32px page padding left, so the page still scrolled sideways. */
  .wrap { padding-left: 16px; padding-right: 16px; }
  th { letter-spacing: 0.04em; }
  th, td { padding-left: 8px; padding-right: 8px; }
  td { overflow-wrap: anywhere; }
}
/* At every width, not only below 600px: a long redirect target or an error
   quoting an API URL has no break points, and at 768px it made the table,
   and the page, 133px wider than the screen. */
td:last-child { overflow-wrap: anywhere; }
.reg-cell {
  border-left: 2px solid var(--border-strong);
  padding: 4px 0 4px 12px;
  /* The tooltip's containing block (see .reg-info-tip). */
  position: relative;
}
.reg-cell.reg-good { border-left-color: var(--good); }
.reg-cell.reg-warning { border-left-color: var(--warn); }
.reg-cell.reg-critical { border-left-color: var(--bad); }
.reg-label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-family: var(--mono);
  font-size: 11px;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--mute);
  margin-bottom: 4px;
}
.reg-info {
  display: inline-flex;
  align-items: center;
  cursor: default;
  outline: none;
}
.reg-info-icon {
  color: var(--mute);
  font-size: 13px;
  line-height: 1;
  transition: color 120ms;
}
.reg-info:hover .reg-info-icon,
.reg-info:focus-visible .reg-info-icon { color: var(--text); }
.reg-info-tip {
  position: absolute;
  bottom: calc(100% + 8px);
  left: 0;
  width: max-content;
  max-width: 280px;
  background: var(--tip-bg);
  color: var(--tip-text);
  border: 1px solid var(--tip-border);
  padding: 8px 12px;
  border-radius: 8px;
  font-family: var(--sans);
  font-size: 12.5px;
  font-weight: 400;
  line-height: 1.45;
  text-align: left;
  text-transform: none;
  letter-spacing: normal;
  white-space: normal;
  /* display, not opacity: an invisible bubble still counted toward the page
     width, so the report scrolled sideways at every size up to 1000px. */
  display: none;
  pointer-events: none;
  z-index: 5;
  box-shadow: 0 12px 24px -10px rgba(0, 0, 0, 0.45);
}
.reg-info:hover .reg-info-tip,
.reg-info:focus-visible .reg-info-tip { display: block; }
/* Hung off the cell rather than the icon, which sits mid-cell: from there a
   280px bubble ran up to 85px off a 375px phone. Cells in the right half of
   a row open leftwards from the cell's right edge; a full-width cell caps
   the bubble at its own width. */
@media (min-width: 721px) {
  .reg-cell:nth-child(4n+3) .reg-info-tip,
  .reg-cell:nth-child(4n) .reg-info-tip { left: auto; right: 0; }
}
@media (min-width: 481px) and (max-width: 720px) {
  .reg-cell:nth-child(even) .reg-info-tip { left: auto; right: 0; }
}
@media (max-width: 480px) {
  .reg-info-tip { max-width: 100%; }
}
.reg-value {
  font-size: 15px;
  font-weight: 500;
  color: var(--text);
  line-height: 1.35;
}
.reg-cell.reg-critical .reg-value { color: var(--bad); }
.reg-cell.reg-warning .reg-value { color: var(--warn); }
.reg-value a { color: inherit; border-bottom: 1px dotted var(--border-strong); text-decoration: none; }
.reg-value a:hover { border-bottom-color: var(--accent2); }
.reg-sub {
  display: block;
  font-family: var(--mono);
  font-size: 11.5px;
  font-weight: 400;
  color: var(--mute);
  margin-top: 2px;
}
.reg-cell.reg-critical .reg-sub { color: var(--bad); }
.reg-cell.reg-warning .reg-sub { color: var(--warn); }
.reg-ns {
  margin: 16px 0 0;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-family: var(--mono);
  font-size: 12px;
  color: var(--mute);
  word-break: break-all;
}
.reg-ns-label {
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--faint);
  margin-right: 6px;
}

.partial-note {
  margin: 0 0 16px;
  padding: 10px 14px;
  border-left: 3px solid var(--warn);
  background: rgba(255, 180, 84, 0.08);
  color: var(--warn);
  font-weight: 600;
}
.overall-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 18px;
  padding: 32px;
  position: relative;
  overflow: hidden;
}
.overall-card::before {
  content: "";
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 1px;
  background: var(--grad);
}
.grade {
  display: flex;
  align-items: baseline;
  gap: 18px;
  flex-wrap: wrap;
  margin: 0 0 12px;
}
.grade strong {
  font-family: Georgia, "Times New Roman", serif;
  font-weight: 400;
  font-size: 96px;
  line-height: 0.95;
  letter-spacing: -0.04em;
  background: var(--grad);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
}
.grade .score {
  font-family: var(--mono);
  font-size: 16px;
  color: var(--mute);
  letter-spacing: 0.02em;
}
.grade-a strong { background: linear-gradient(120deg, #3ddc97, #66e0ff); -webkit-background-clip: text; background-clip: text; color: transparent; }
.grade-b strong { background: linear-gradient(120deg, #66e0ff, #4f8cff); -webkit-background-clip: text; background-clip: text; color: transparent; }
.grade-c strong { background: linear-gradient(120deg, #4f8cff, #b794ff); -webkit-background-clip: text; background-clip: text; color: transparent; }
.grade-d strong { background: linear-gradient(120deg, #ffb454, #ff5d6c); -webkit-background-clip: text; background-clip: text; color: transparent; }
.grade-e strong, .grade-f strong { background: linear-gradient(120deg, #ff5d6c, #b794ff); -webkit-background-clip: text; background-clip: text; color: transparent; }
.grade-unknown { color: var(--mute); font-size: 22px; }
.aggregate-summary { color: var(--mute); margin: 0; max-width: 64ch; }

table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  overflow: hidden;
  font-size: 14px;
}
th {
  text-align: left;
  padding: 12px 14px;
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--faint);
  border-bottom: 1px solid var(--border);
  background: rgba(255,255,255,0.015);
}
td {
  padding: 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  color: var(--text);
}
tr:last-child td { border-bottom: 0; }
td:first-child {
  font-family: var(--mono);
  font-size: 13px;
  font-weight: 500;
}
td:nth-child(2), td:nth-child(3) {
  font-family: var(--mono);
  font-weight: 600;
  color: var(--text);
}
a { color: var(--accent2); text-decoration: none; border-bottom: 1px solid rgba(102,224,255,0.3); }
a:hover { color: var(--accent); border-bottom-color: var(--accent); }

.recommendations ol {
  list-style: none;
  padding: 0;
  margin: 0;
  counter-reset: rec;
}
.recommendations li {
  counter-increment: rec;
  overflow-wrap: anywhere;
  padding: 16px 0 16px 56px;
  border-bottom: 1px solid var(--border);
  position: relative;
}
.recommendations li:last-child { border-bottom: 0; }
.recommendations li::before {
  content: counter(rec, decimal-leading-zero);
  position: absolute;
  left: 0; top: 18px;
  font-family: var(--mono);
  font-size: 12px;
  color: var(--faint);
}
.recommendations li strong { font-weight: 600; font-size: 16px; }
.recommendations li em {
  font-style: normal;
  font-family: var(--mono);
  font-size: 12px;
  color: var(--mute);
  margin-left: 8px;
}
.rec, .detail { color: var(--mute); margin-top: 8px; font-size: 14.5px; line-height: 1.5; }

.sev {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  border: 1px solid;
  margin-right: 10px;
  vertical-align: middle;
}
.sev::before {
  content: "";
  width: 5px; height: 5px;
  border-radius: 999px;
  background: currentColor;
}
.sev-critical { color: #ff8090; border-color: rgba(255, 93, 108, 0.5); background: rgba(255, 93, 108, 0.1); }
.sev-high     { color: #ffa3a3; border-color: rgba(255, 93, 108, 0.4); background: rgba(255, 93, 108, 0.06); }
.sev-medium   { color: var(--warn); border-color: rgba(255, 180, 84, 0.4); background: rgba(255, 180, 84, 0.06); }
.sev-low      { color: var(--accent2); border-color: rgba(102, 224, 255, 0.4); background: rgba(102, 224, 255, 0.06); }
.sev-info     { color: var(--good); border-color: rgba(61, 220, 151, 0.4); background: rgba(61, 220, 151, 0.06); }

.findings details {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 0;
  margin-bottom: 12px;
  overflow: hidden;
}
.findings summary {
  cursor: pointer;
  padding: 14px 18px;
  font-family: var(--mono);
  font-size: 15px;
  font-weight: 600;
  letter-spacing: 0.02em;
  user-select: none;
}
.findings summary .count { color: var(--faint); margin-left: 8px; font-weight: 500; }
.findings ul { list-style: none; padding: 0 18px 16px; margin: 0; }
/* overflow-wrap: a DKIM key or a long URL has no break points, and the
   rounded box clips its overflow, so the end of it was cut off. */
.findings ul li { padding: 14px 0; border-bottom: 1px solid var(--border); font-size: 15px; overflow-wrap: anywhere; }
.findings ul li:last-child { border-bottom: 0; }
.findings ul li strong { font-size: 15.5px; }

.err { color: var(--bad); font-family: var(--mono); font-size: 12.5px; }
.err-explain {
  margin-top: 10px;
  background: rgba(255, 93, 108, 0.04);
  border: 1px solid rgba(255, 93, 108, 0.2);
  border-radius: 8px;
  overflow: hidden;
}
.err-explain summary {
  cursor: pointer;
  padding: 8px 12px;
  font-family: var(--mono);
  font-size: 11.5px;
  font-weight: 500;
  letter-spacing: 0.04em;
  color: var(--mute);
  user-select: none;
  list-style: none;
}
.err-explain summary::-webkit-details-marker { display: none; }
.err-explain summary::before {
  content: "▸ ";
  color: var(--bad);
  display: inline-block;
  transition: transform 200ms;
}
.err-explain[open] summary::before { transform: rotate(90deg); }
.err-explain summary:hover { color: var(--text); }
.err-explain-body { padding: 0 14px 12px; font-size: 13px; color: var(--text); }
.err-explain-body .title { font-weight: 600; color: var(--text); margin: 0 0 6px; }
.err-explain-body p { margin: 0; color: var(--mute); line-height: 1.55; }

footer {
  margin-top: 48px;
  padding-top: 18px;
  border-top: 1px solid var(--border);
}
.footnote {
  font-family: var(--mono);
  font-size: 14px;
  font-weight: 600;
  color: var(--accent2);
  letter-spacing: 0.08em;
  margin: 0;
}
.footnote a {
  color: var(--accent2);
  text-decoration: none;
  border-bottom: 1px solid transparent;
  transition: border-color 140ms;
}
.footnote a:hover { border-bottom-color: var(--accent2); }

/* Print: switch to a clean light layout. */
@media print {
  /* Paper palette. Rules such as td:nth-child(2) and the registration
     values set var(--text) and out-rank the plain `td` print rule below, so
     grades, scores and registrar details printed near-white on white.
     Redefining the variables reaches every rule that uses them. */
  :root {
    --bg: #fff; --surface: #fff; --raised: #f4f4f4;
    --border: #ddd; --border-strong: #ccc;
    --text: #111; --mute: #555; --faint: #666;
    --accent: #0a4a8c; --accent2: #0a4a8c; --accent3: #5b3a9e;
    --good: #2a8c5a; --warn: #b87a16; --bad: #b8323c;
  }
  /* Closed <details> print closed, which left out every finding and every
     error explanation. This opens them in browsers that support
     ::details-content; a beforeprint script opens them in the rest. */
  details::details-content { content-visibility: visible; display: block; }
  body::before { display: none; }
  body { background: #ffffff; color: #111; }
  .wrap { max-width: none; padding: 0; }
  .overall-card, table, .findings details, .registration-card { background: #fff; border-color: #ddd; }
  .reg-cell { border-left-color: #999; }
  .reg-cell.reg-good { border-left-color: #2a8c5a; }
  .reg-cell.reg-warning { border-left-color: #b87a16; }
  .reg-cell.reg-critical { border-left-color: #b8323c; }
  .reg-cell.reg-warning .reg-value, .reg-cell.reg-warning .reg-sub { color: #b87a16; }
  .reg-cell.reg-critical .reg-value, .reg-cell.reg-critical .reg-sub { color: #b8323c; }
  /* No !important: the urgency rules above for .reg-warning .reg-sub /
     .reg-critical .reg-sub are more specific (0,0,3,0) and should win on
     warn/critical sub-text in print. With !important they were being
     forced to plain #555. */
  .reg-label, .reg-sub, .reg-ns, .reg-ns-label { color: #555; }
  .reg-info { display: none; }
  th { background: #fafafa; color: #555; }
  td, .rec, .detail, .footnote, .generated, .aggregate-summary, .grade .score { color: #333; }
  .eyebrow, .section-eyebrow, .grade-unknown { color: #555; }
  .grade strong { -webkit-text-fill-color: initial; color: #1a1a1a; background: none; }
  a { color: #0a4a8c; border-bottom-color: #0a4a8c; }
  h1 code { color: #0a4a8c; border-color: #ddd; }
  .sev { background: #f4f4f4 !important; color: #333 !important; border-color: #ddd !important; }
}
"""


def render_html(report: Report, log_path: str | None = None) -> str:
    """Render the report as a self-contained HTML document.

    Same content as the markdown report, styled to match the web UI's brand
    (dark midnight + accent gradient). All CSS is inlined; no external
    fonts or scripts; print stylesheet flips to a light, paper-friendly
    layout for archival.
    """
    parts: list[str] = []
    parts.append("<!doctype html><html lang='en'><head>")
    parts.append("<meta charset='utf-8'/>")
    parts.append("<meta name='viewport' content='width=device-width, initial-scale=1'/>")
    parts.append(f"<title>Url Reporter - {_esc(report.url)}</title>")
    parts.append(f"<style>{_HTML_CSS}</style>")
    parts.append("</head><body><main class='wrap'>")

    # Hero
    parts.append("<header class='hero'>")
    parts.append("<p class='eyebrow'>// security audit</p>")
    parts.append(
        f"<h1>Report for <a href='{_esc(report.url)}' target='_blank' rel='noopener noreferrer'>"
        f"<code>{_esc(report.url)}</code></a></h1>"
    )
    parts.append(
        f"<p class='generated'>Generated {_esc(_format_timestamp(report.generated_at))} "
        f"by <a href='https://urlreporter.com/' target='_blank' rel='noopener noreferrer'>"
        f"Url Reporter</a></p>"
    )
    parts.append("</header>")

    # Registration card (between hero and overall). Rendered only when RDAP
    # produced something. Gracefully omitted otherwise — no error, no slot.
    parts.extend(_render_registration_html(report.registration))

    # Overall card
    parts.append("<section><div class='overall-card'>")
    if _partial_note(report):
        parts.append(f"<p class='partial-note'>{_esc(_partial_note(report))}</p>")
    if report.overall_score is None:
        parts.append("<p class='grade-unknown'>No graded scanners returned a score for this run.</p>")
    else:
        grade_class = f"grade-{report.overall_grade[0].lower()}" if report.overall_grade else ""
        parts.append(f"<div class='grade {grade_class}'>")
        parts.append(f"<strong>{_esc(report.overall_grade)}</strong>")
        parts.append(f"<span class='score'>{_esc(report.overall_score)}/100</span>")
        parts.append("</div>")

        graded = [r for r in report.results if r.ok and r.score is not None]
        skipped = [r for r in report.results if r.ok and r.score is None and not r.not_applicable]
        not_applicable = [r for r in report.results if r.ok and r.score is None and r.not_applicable]
        failed = [r for r in report.results if not r.ok]
        bits = [f"{len(graded)} graded scanner(s)"]
        if skipped:
            bits.append(
                f"{len(skipped)} link-out only ({', '.join(_esc(r.scanner) for r in skipped)}) "
                f"- no score; the report links to each service for a manual check"
            )
        if not_applicable:
            bits.append(
                f"{len(not_applicable)} not applicable to this target "
                f"({', '.join(_esc(r.scanner) for r in not_applicable)})"
            )
        if failed:
            bits.append(
                f"{len(failed)} failed ({', '.join(_esc(r.scanner) for r in failed)})"
            )
        parts.append(
            f"<p class='aggregate-summary'>Aggregated from {'; '.join(bits)}.</p>"
        )
    if report.total_elapsed is not None:
        parts.append(f"<p class='aggregate-summary'>{_esc(_elapsed_line(report))}</p>")
    parts.append("</div></section>")

    # Recommendations
    if report.recommendations:
        parts.append("<section class='recommendations'>")
        parts.append("<p class='section-eyebrow'>// recommended actions</p>")
        parts.append("<h2>Top recommendations</h2>")
        parts.append("<ol>")
        # Every one, as the Markdown does: the result page shows three and
        # promises "+ N more in the downloaded report", and this list stopped
        # at ten without saying so.
        for finding, source in report.recommendations:
            parts.append("<li>")
            parts.append(f"<span class='sev sev-{_esc(finding.severity)}'>{_esc(finding.severity)}</span>")
            parts.append(f"<strong>{_linkify_html(finding.title)}</strong>")
            parts.append(f"<em>- {_esc(source)}</em>")
            if finding.recommendation:
                parts.append(f"<div class='rec'>{_linkify_html(finding.recommendation)}</div>")
            elif finding.detail:
                parts.append(f"<div class='rec'>{_linkify_html(finding.detail)}</div>")
            parts.append("</li>")
        parts.append("</ol></section>")
    else:
        # Informational findings no longer count as recommendations, so a
        # well-configured site can have none; say so rather than drop the
        # section, matching the Markdown report.
        parts.append("<section class='recommendations'>")
        parts.append("<p class='section-eyebrow'>// recommended actions</p>")
        parts.append("<h2>Top recommendations</h2>")
        if any(r.ok for r in report.results):
            parts.append("<p>No actionable findings were surfaced by the scanners.</p>")
        else:
            parts.append("<p>No scanner completed, so there are no findings to act on.</p>")
        parts.append("</section>")

    # Per-scanner table
    parts.append("<section>")
    parts.append("<p class='section-eyebrow'>// per scanner</p>")
    parts.append("<h2>Scanner breakdown</h2>")
    parts.append("<table>")
    parts.append("<thead><tr><th>Scanner</th><th>Grade</th><th>Score</th><th>Summary</th></tr></thead>")
    parts.append("<tbody>")
    for r in report.results:
        parts.append("<tr>")
        row_link = _safe_link(r.link)
        if row_link:
            parts.append(
                f"<td><a href='{_esc(row_link)}' target='_blank' rel='noopener noreferrer'>"
                f"{_esc(r.scanner)}</a></td>"
            )
        else:
            parts.append(f"<td>{_esc(r.scanner)}</td>")
        parts.append(f"<td>{_esc(r.grade or '-')}</td>")
        parts.append(
            f"<td>{_esc(r.score) if r.score is not None else '-'}</td>"
        )
        parts.append("<td>")
        if r.ok:
            parts.append(_linkify_html(r.summary or ""))
            if r.score is None and r.grade is None and row_link and not r.not_applicable:
                parts.append(
                    f"<div><a href='{_esc(row_link)}' target='_blank' rel='noopener noreferrer'>"
                    f"Open external scan ↗</a></div>"
                )
        else:
            parts.append(f"<span class='err'>ERROR - {_linkify_html(r.error or '')}</span>")
            explanation = explain_error(r, log_path=log_path)
            if explanation:
                parts.append("<details class='err-explain'>")
                parts.append("<summary>What does this mean?</summary>")
                parts.append("<div class='err-explain-body'>")
                parts.append(f"<p class='title'>{_esc(explanation['title'])}</p>")
                parts.append(f"<p>{_linkify_html(explanation['body'])}</p>")
                parts.append("</div></details>")
        parts.append("</td></tr>")
    parts.append("</tbody></table>")
    parts.append("</section>")

    # Detailed findings
    if any(r.findings for r in report.results):
        parts.append("<section class='findings'>")
        parts.append("<p class='section-eyebrow'>// detailed findings</p>")
        parts.append("<h2>Per-scanner findings</h2>")
        for r in report.results:
            if not r.findings:
                continue
            parts.append("<details>")
            parts.append(
                f"<summary>{_esc(r.scanner)} <span class='count'>"
                f"({len(r.findings)} finding{'' if len(r.findings) == 1 else 's'})</span></summary>"
            )
            parts.append("<ul>")
            for f in r.findings:
                parts.append("<li>")
                parts.append(f"<span class='sev sev-{_esc(f.severity)}'>{_esc(f.severity)}</span>")
                parts.append(f"<strong>{_linkify_html(f.title)}</strong>")
                if f.detail:
                    parts.append(f"<div class='detail'>{_linkify_html(f.detail)}</div>")
                if f.recommendation:
                    parts.append(f"<div class='rec'>{_linkify_html(f.recommendation)}</div>")
                parts.append("</li>")
            parts.append("</ul></details>")
        parts.append("</section>")

    # Footer
    parts.append("<footer>")
    parts.append(
        "<p class='footnote'>"
        "<a href='https://urlreporter.com/' target='_blank' rel='noopener noreferrer'>Url Reporter</a>"
        " &middot; built by "
        "<a href='https://pdiomede.com' target='_blank' rel='noopener noreferrer'>Paolo Diomede</a>"
        "</p>"
    )
    parts.append("</footer>")

    # Opens every <details> for printing in browsers without
    # ::details-content support, and closes them again afterwards.
    parts.append(
        "<script>(function(){var opened=[];"
        "addEventListener('beforeprint',function(){document.querySelectorAll('details:not([open])')"
        ".forEach(function(d){d.open=true;opened.push(d);});});"
        "addEventListener('afterprint',function(){opened.forEach(function(d){d.open=false;});opened=[];});"
        "})();</script>"
    )
    parts.append("</main></body></html>")
    return "".join(parts)


def _render_scanner_section(r: ScanResult, log_path: str | None = None) -> list[str]:
    lines: list[str] = []
    header = f"### {r.scanner}"
    if r.grade is not None or r.score is not None:
        bits = []
        if r.grade is not None:
            bits.append(r.grade)
        if r.score is not None:
            bits.append(f"{r.score}/100")
        header += " - " + " · ".join(bits)
    elif not r.ok:
        header += " - ERROR"
    elif r.not_applicable:
        header += " - not applicable"
    else:
        header += " - link-out (manual check on external site)"
    lines.append(header)
    lines.append("")
    # An autolink, http(s) only as in the HTML report: printed bare, a link
    # carrying the scanned URL's own path ("*", "](", a backtick) turned into
    # markup.
    link = _safe_link(r.link)
    if link:
        lines.append(f"- Link: {_md_destination(link)}")
    if r.summary:
        lines.append(f"- Summary: {_md_text(r.summary)}")
    if not r.ok and r.error:
        lines.append(f"- Error: {_md_code(r.error)}")
        explanation = explain_error(r, log_path=log_path)
        if explanation:
            lines.append("")
            lines.append(f"  > **What does this mean?** {_md_text(explanation['title'])}")
            lines.append(f"  >")
            lines.append(f"  > {_md_text(explanation['body'])}")
    if r.findings:
        lines.append("- Findings:")
        for f in r.findings:
            entry = f"  - **[{f.severity}]** {_md_text(f.title)}"
            lines.append(entry)
            if f.detail:
                lines.append(f"    - {_md_text(f.detail)}")
            if f.recommendation:
                lines.append(f"    - _Recommendation:_ {_md_text(f.recommendation)}")
    return lines
