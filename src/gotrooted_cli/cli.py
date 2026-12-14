"""Command-line interface for GotRooted's public security intelligence."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import textwrap
from typing import Any

from . import __version__
from .client import APIError, DEFAULT_BASE_URL, GotRootedClient, GotRootedError, ip_lookup


_LOGO_FONT = {
    "G": (" ### ", "#    ", "# ###", "#   #", " ### "),
    "O": (" ### ", "#   #", "#   #", "#   #", " ### "),
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  "),
    "R": ("#### ", "#   #", "#### ", "#  # ", "#   #"),
    "E": ("#####", "#    ", "#### ", "#    ", "#####"),
    "D": ("#### ", "#   #", "#   #", "#   #", "#### "),
}
LOGO_WORD = "GOTROOTED"
LOGO = "\n".join(" ".join(_LOGO_FONT[letter][row] for letter in LOGO_WORD) for row in range(5))


class Palette:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREEN = "\033[38;5;82m"
    CYAN = "\033[38;5;51m"
    RED = "\033[38;5;203m"
    ORANGE = "\033[38;5;214m"
    YELLOW = "\033[38;5;221m"
    MUTED = "\033[38;5;245m"

    def __init__(self, enabled: bool):
        self.enabled = enabled and "NO_COLOR" not in os.environ

    def paint(self, text: Any, color: str) -> str:
        value = str(text)
        return f"{color}{value}{self.RESET}" if self.enabled else value


def _color_enabled(args: argparse.Namespace) -> bool:
    forced = getattr(args, "color", None)
    if forced == "always":
        return "NO_COLOR" not in os.environ
    if forced == "never" or not sys.stdout.isatty():
        return False
    return True


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print the API response as JSON for scripts and pipes")


def _add_limit(parser: argparse.ArgumentParser, default: int = 10, maximum: int = 100) -> None:
    parser.add_argument("--limit", type=int, default=default, help=f"maximum records to request (1–{maximum}; default: {default})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gotrooted",
        description=f"{LOGO}\n\nTerminal-first CVE, exploit, CISA KEV and IP intelligence from GotRooted.",
        epilog="Examples: gotrooted cve CVE-2024-3094 | gotrooted search wordpress --kind both --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--base-url", default=os.getenv("GOTROOTED_API_BASE", DEFAULT_BASE_URL),
                        help="GotRooted API base URL (default: %(default)s; env: GOTROOTED_API_BASE)")
    parser.add_argument("--timeout", type=float, default=12.0, help="HTTP timeout in seconds (default: 12)")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="terminal colors (default: auto; NO_COLOR is respected)")

    commands = parser.add_subparsers(dest="command", required=True)

    cve = commands.add_parser("cve", help="show one CVE record, including CVSS, EPSS and references")
    cve.add_argument("id", help="CVE identifier, for example CVE-2024-3094")
    _add_output_options(cve)

    search = commands.add_parser("search", help="search GotRooted's indexed CVEs and/or exploits")
    search.add_argument("query", help="keyword, product, vendor or topic; use cve for an exact CVE ID")
    search.add_argument("--kind", choices=("cves", "exploits", "both"), default="cves",
                        help="record types to search; both makes two API requests (default: cves)")
    _add_limit(search)
    search.add_argument("--severity", choices=("critical", "high", "medium", "low"), help="filter CVE results by severity")
    search.add_argument("--kev", action="store_true", help="show only CVEs in the CISA KEV catalog")
    search.add_argument("--sort", choices=("published", "epss"), help="sort CVEs by publication date or EPSS")
    search.add_argument("--platform", choices=("linux", "windows", "android", "macos", "ios", "other"), help="filter exploits by platform")
    search.add_argument("--year", type=int, help="filter exploits by year")
    search.add_argument("--month", type=int, help="filter exploits by month (1–12; use with --year)")
    search.add_argument("--page", type=int, help="request a CVE page (CVE results only)")
    _add_output_options(search)

    exploit = commands.add_parser("exploit", help="show one indexed exploit record")
    exploit.add_argument("id", help="GotRooted exploit identifier, for example GOT-26110003")
    _add_output_options(exploit)

    kev = commands.add_parser("kev", help="list recent CISA Known Exploited Vulnerabilities")
    _add_limit(kev, maximum=50)
    kev.add_argument("--page", type=int, default=1, help="page number (default: 1)")
    _add_output_options(kev)

    trending = commands.add_parser("trending", help="show current GotRooted search trends")
    _add_limit(trending, 6, 10)
    _add_output_options(trending)

    ip = commands.add_parser("ip", help="look up one IPv4 or IPv6 address via the optional IPWHOIS service")
    ip_sub = ip.add_subparsers(dest="ip_command", required=True)
    lookup = ip_sub.add_parser("lookup", help="show public IP registration and geolocation signals")
    lookup.add_argument("address", help="literal IPv4 or IPv6 address (sent to IPWHOIS when this command runs)")
    _add_output_options(lookup)

    completion = commands.add_parser("completion", help="print shell completion setup")
    completion.add_argument("shell", choices=("bash", "zsh", "fish"), help="shell to generate completion for")
    return parser


def _limit_error(value: int, name: str = "limit", maximum: int = 100) -> str | None:
    if not 1 <= value <= maximum:
        return f"--{name} must be between 1 and {maximum}"
    return None


def _extract_items(payload: Any, key: str) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    items = payload.get(key, [])
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def _score(item: dict[str, Any]) -> str:
    value = item.get("score")
    if value in (None, "", 0, "0"):
        return "N/A"
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return str(value)


def _epss(item: dict[str, Any]) -> str:
    value = item.get("epss")
    if isinstance(value, dict):
        value = value.get("epss")
    try:
        return f"{float(value) * 100:.2f}%" if value is not None else "—"
    except (TypeError, ValueError):
        return "—"


def _truncate(value: Any, width: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= width:
        return text
    return text[:max(0, width - 1)].rstrip() + "…"


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False))


def _section(title: str, palette: Palette) -> None:
    print(palette.paint(f"\n{title}", Palette.BOLD + Palette.CYAN))


def _severity_color(severity: str) -> str:
    return {
        "CRITICAL": Palette.RED,
        "HIGH": Palette.ORANGE,
        "MEDIUM": Palette.YELLOW,
        "LOW": Palette.GREEN,
    }.get(severity.upper(), Palette.MUTED)


def _show_cve_detail(payload: Any, palette: Palette) -> None:
    cve = payload.get("cve") if isinstance(payload, dict) else None
    if not isinstance(cve, dict):
        print("No CVE record was returned.")
        return
    severity = str(cve.get("severity") or "UNKNOWN").upper()
    score = _score(cve)
    kev = "YES" if cve.get("kev") else "no"
    print(palette.paint(cve.get("id", "CVE"), Palette.BOLD + Palette.CYAN))
    print(f"  Severity  {palette.paint(severity, _severity_color(severity))}  |  CVSS {score}  |  EPSS {_epss(cve)}  |  CISA KEV {kev}")
    if cve.get("published"):
        print(f"  Published {cve['published']}")
    if cve.get("product"):
        print(f"  Product   {cve['product']}")
    vector = cve.get("vector")
    if vector:
        print(f"  Vector    {vector}")
    if cve.get("description"):
        _section("Description", palette)
        print(textwrap.fill(" ".join(str(cve["description"]).split()), width=88))
    kev_info = cve.get("kevInfo")
    if isinstance(kev_info, dict):
        _section("CISA KEV", palette)
        for label, key in (("Added", "dateAdded"), ("Due", "dueDate"), ("Ransomware", "knownRansomwareCampaignUse")):
            if kev_info.get(key):
                print(f"  {label:<12}{kev_info[key]}")
    references = cve.get("references") or []
    if references:
        _section("References", palette)
        for ref in references[:6]:
            url = ref.get("url") if isinstance(ref, dict) else ref
            if url:
                print(f"  • {url}")
        if len(references) > 6:
            print(palette.paint(f"  … and {len(references) - 6} more", Palette.MUTED))
    pocs = cve.get("nomi_sec_pocs") or []
    if pocs:
        _section("Public PoC references", palette)
        for poc in pocs[:5]:
            if isinstance(poc, dict):
                print(f"  • {poc.get('url') or poc.get('html_url') or poc.get('name') or poc}")
            else:
                print(f"  • {poc}")


def _show_cve_list(payload: Any, palette: Palette, title: str = "CVEs") -> None:
    items = _extract_items(payload, "cves")
    _section(f"{title} ({len(items)} shown; {payload.get('total', len(items)) if isinstance(payload, dict) else len(items)} total)", palette)
    if not items:
        print("  No matching CVEs.")
        return
    for item in items:
        cve_id = item.get("id") or item.get("cve") or "Unknown CVE"
        severity = str(item.get("severity") or "UNKNOWN").upper()
        kev = "  KEV" if item.get("kev") else ""
        print(f"  {palette.paint(cve_id.ljust(25), Palette.BOLD + Palette.CYAN)} "
              f"{palette.paint(severity.ljust(9), _severity_color(severity))} "
              f"CVSS {_score(item):>4}  EPSS {_epss(item):>7}  {item.get('published', '')[:10]}{kev}")
        description = item.get("description") or item.get("title") or ""
        if description:
            print(f"  {_truncate(description, 150)}")


def _show_exploits(payload: Any, palette: Palette, title: str = "Exploits") -> None:
    items = _extract_items(payload, "exploits")
    _section(f"{title} ({len(items)} shown; {payload.get('total', len(items)) if isinstance(payload, dict) else len(items)} total)", palette)
    if not items:
        print("  No matching exploits.")
        return
    for item in items:
        identifier = item.get("id") or "Unknown ID"
        source = item.get("source") or "source unknown"
        print(f"  {palette.paint(identifier.ljust(22), Palette.BOLD + Palette.CYAN)} "
              f"{palette.paint(str(source).ljust(16), Palette.GREEN)} "
              f"{item.get('date', '')}  {item.get('platform', '')}")
        print(f"  {_truncate(item.get('title') or item.get('description'), 150)}")
        link = item.get("link") or item.get("sourceUrl")
        if link:
            print(f"  {palette.paint(link, Palette.MUTED)}")


def _show_exploit_detail(payload: Any, palette: Palette) -> None:
    exploit = payload.get("exploit") if isinstance(payload, dict) else None
    if not isinstance(exploit, dict):
        print("No exploit record was returned.")
        return
    print(palette.paint(f"{exploit.get('id', 'Exploit')}  {exploit.get('title', '')}", Palette.BOLD + Palette.CYAN))
    for label, key in (("Source", "source"), ("Published", "date"), ("Platform", "platform"), ("Type", "type"), ("Author", "author")):
        if exploit.get(key):
            print(f"  {label:<12}{exploit[key]}")
    if exploit.get("description"):
        _section("Description", palette)
        print(textwrap.fill(" ".join(str(exploit["description"]).split()), width=88))
    for label, key in (("Source URL", "link"), ("Download URL", "download")):
        if exploit.get(key):
            print(f"  {label:<12}{exploit[key]}")
    print(palette.paint("\nNo exploit code is downloaded or executed by this command.", Palette.MUTED))


def _show_kev(payload: Any, palette: Palette) -> None:
    items = _extract_items(payload, "items")
    total = payload.get("total", len(items)) if isinstance(payload, dict) else len(items)
    summary = payload.get("summary", {}) if isinstance(payload, dict) else {}
    _section(f"CISA Known Exploited Vulnerabilities ({len(items)} shown; {total} total)", palette)
    if isinstance(summary, dict) and summary:
        print(f"  Ransomware: {summary.get('ransomware', '—')}  |  Overdue: {summary.get('overdue', '—')}  |  Added last 30 days: {summary.get('addedLast30Days', '—')}\n")
    if not items:
        print("  No KEV records returned.")
        return
    for item in items:
        print(f"  {palette.paint(str(item.get('id', 'Unknown CVE')).ljust(25), Palette.BOLD + Palette.CYAN)} "
              f"Added {item.get('dateAdded', '—')}  Due {item.get('dueDate', '—')}  EPSS {_epss(item)}")
        name = item.get("vulnerabilityName") or item.get("product") or ""
        print(f"  {_truncate(name, 140)}")
        if str(item.get("knownRansomwareCampaignUse", "")).lower() == "known":
            print(f"  {palette.paint('RANSOMWARE USE REPORTED', Palette.RED)}")


def _show_trending(payload: Any, palette: Palette) -> None:
    trends = _extract_items(payload, "trends")
    _section(f"GotRooted trending signals ({len(trends)})", palette)
    if not trends:
        print("  No trend signals returned.")
        return
    for item in trends:
        signal = str(item.get("signal") or "signal").upper()
        print(f"  {palette.paint(signal, Palette.ORANGE):<14} {palette.paint(item.get('label') or item.get('query') or '', Palette.BOLD + Palette.CYAN)}")
        if item.get("url"):
            print(f"  {palette.paint(item['url'], Palette.MUTED)}")
    generated = payload.get("generatedAt") if isinstance(payload, dict) else None
    if generated:
        print(palette.paint(f"\nUpdated {generated}", Palette.MUTED))


def _show_ip(payload: dict[str, Any], palette: Palette) -> None:
    connection = payload.get("connection") if isinstance(payload.get("connection"), dict) else {}
    timezone = payload.get("timezone") if isinstance(payload.get("timezone"), dict) else {}
    coordinates = [payload.get("latitude"), payload.get("longitude")]
    print(palette.paint(f"{payload.get('ip')}  {payload.get('type', '')}", Palette.BOLD + Palette.CYAN))
    print(f"  ASN         AS{connection.get('asn', '—')}")
    print(f"  Organization {connection.get('org') or '—'}")
    print(f"  ISP         {connection.get('isp') or '—'}")
    print(f"  Network     {connection.get('domain') or '—'}")
    place = ", ".join(str(value) for value in (payload.get("city"), payload.get("region"), payload.get("country")) if value)
    print(f"  Location    {place or '—'}")
    if all(value is not None for value in coordinates):
        print(f"  Coordinates {coordinates[0]}, {coordinates[1]}")
    if timezone.get("id"):
        print(f"  Time zone   {timezone['id']}")
    print(palette.paint("\nGeolocation is approximate. No VPN/proxy/Tor classification is included in the free endpoint.", Palette.MUTED))
    print(palette.paint("Lookup performed by IPWHOIS; the queried address was sent to that provider.", Palette.MUTED))


def _completion(shell: str) -> str:
    if shell == "bash":
        return '_gotrooted_completions() { local cur; cur="${COMP_WORDS[COMP_CWORD]}"; COMPREPLY=( $(compgen -W "cve search exploit kev trending ip completion --help --version" -- "$cur") ); }\ncomplete -F _gotrooted_completions gotrooted'
    if shell == "zsh":
        return "# Add to ~/.zshrc\nautoload -Uz compinit && compinit\n_gotrooted() { local -a commands; commands=(cve search exploit kev trending ip completion); _describe 'gotrooted command' commands }\ncompdef _gotrooted gotrooted"
    return "complete -c gotrooted -f -a 'cve search exploit kev trending ip completion'"


def _validate_args(args: argparse.Namespace) -> str | None:
    if args.command == "cve" and not re.fullmatch(r"CVE-\d{4}-\d{4,9}", args.id, re.IGNORECASE):
        return "CVE ID must match CVE-YYYY-NNNN (for example CVE-2024-3094)"
    if args.command == "exploit" and not re.fullmatch(r"GOT-[A-Za-z0-9-]{4,40}", args.id):
        return "Exploit ID must be a GotRooted identifier such as GOT-26110003"
    if args.command == "search" and not 1 <= len(args.query.strip()) <= 200:
        return "Search query must contain between 1 and 200 non-space characters"
    if args.command == "search":
        error = _limit_error(args.limit)
        if error:
            return error
        if args.month is not None and (not 1 <= args.month <= 12 or args.year is None):
            return "--month must be between 1 and 12 and requires --year"
        if args.page is not None and args.page < 1:
            return "--page must be 1 or greater"
        if args.kind != "cves" and any((args.severity, args.kev, args.sort, args.page)):
            return "CVE-only filters (--severity, --kev, --sort, --page) require --kind cves or --kind both"
        if args.kind == "cves" and any((args.platform, args.year, args.month)):
            return "Exploit-only filters (--platform, --year, --month) require --kind exploits or --kind both"
        if args.kind == "exploits" and args.month and not args.year:
            return "--month requires --year"
    if args.command == "kev":
        error = _limit_error(args.limit, maximum=50)
        if error:
            return error
        if args.page < 1:
            return "--page must be 1 or greater"
    if args.command == "trending":
        error = _limit_error(args.limit)
        if error:
            return error
        if args.limit > 10:
            return "trending --limit must be between 1 and 10"
    return None


def run(args: argparse.Namespace) -> int:
    if args.command == "completion":
        print(_completion(args.shell))
        return 0

    error = _validate_args(args)
    if error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    palette = Palette(_color_enabled(args))
    if args.command == "ip":
        result = ip_lookup(args.address, timeout=args.timeout)
        _print_json(result) if args.json else _show_ip(result, palette)
        return 0

    client = GotRootedClient(args.base_url, args.timeout)
    if args.command == "cve":
        result = client.cve(args.id.upper())
        _print_json(result) if args.json else _show_cve_detail(result, palette)
    elif args.command == "search":
        if args.kind == "cves":
            result = client.cves(args.query, limit=args.limit, severity=args.severity,
                                 kev=args.kev, sort=args.sort, page=args.page)
            _print_json(result) if args.json else _show_cve_list(result, palette)
        elif args.kind == "exploits":
            result = client.exploits(args.query, limit=args.limit, platform=args.platform,
                                     year=args.year, month=args.month)
            _print_json(result) if args.json else _show_exploits(result, palette)
        else:
            cves = client.cves(args.query, limit=args.limit, severity=args.severity,
                               kev=args.kev, sort=args.sort, page=args.page)
            exploits = client.exploits(args.query, limit=args.limit, platform=args.platform,
                                       year=args.year, month=args.month)
            result = {"cves": _extract_items(cves, "cves"), "cve_total": cves.get("total", 0),
                      "exploits": _extract_items(exploits, "exploits"), "exploit_total": exploits.get("total", 0)}
            if args.json:
                _print_json(result)
            else:
                _show_cve_list(cves, palette)
                _show_exploits(exploits, palette)
    elif args.command == "exploit":
        result = client.exploit(args.id.upper())
        _print_json(result) if args.json else _show_exploit_detail(result, palette)
    elif args.command == "kev":
        result = client.kev(limit=args.limit, page=args.page)
        _print_json(result) if args.json else _show_kev(result, palette)
    elif args.command == "trending":
        result = client.trending(limit=args.limit)
        _print_json(result) if args.json else _show_trending(result, palette)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except GotRootedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if isinstance(exc, APIError) and exc.status == 429 and exc.retry_after:
            print(f"Rate limited. Wait {exc.retry_after} seconds before trying again; the CLI does not retry automatically.", file=sys.stderr)
        elif isinstance(exc, APIError) and exc.status == 429:
            print("Rate limited. Wait before trying again; the CLI does not retry automatically.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
