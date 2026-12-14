<div align="center">
  <img src="docs/assets/gotrooted-logo.webp" alt="GotRooted logo" width="280" height="280">
  <h1>GotRooted CLI</h1>
  <p><strong>Security intelligence from your terminal</strong></p>
  <p>Python CLI · CVE · EPSS · CISA KEV · Exploits · IP / ASN</p>
  <p>Search CVEs, inspect CVSS and EPSS, review public exploit references, browse CISA KEV, and look up IP/ASN data.</p>
  <p>
    <a href="https://gotrooted.org/">Website</a> ·
    <a href="https://gotrooted.org/developers">API documentation</a> ·
    <a href="https://github.com/MarcoDaa/GotRooted-CLI/issues">Report an issue</a>
  </p>
</div>

<p align="center">
  <img src="docs/assets/cli-demo.svg" alt="GotRooted CLI showing CVE-2024-3094 risk data in a colored terminal" width="900">
</p>

GotRooted CLI is a lightweight Python client for the public [GotRooted security intelligence API](https://gotrooted.org/developers). It is designed for analysts, pentesters, blue teams, incident responders, and automation workflows that need readable terminal output or structured JSON.

> **Use responsibly:** The CLI queries public APIs and follows their published behavior. It does not scrape pages, bypass rate limits, download exploit code, or execute payloads. `ip lookup` is an optional external lookup and sends the IP address you enter to IPWHOIS.

## Features

- **CVE lookup:** CVSS score and severity, EPSS probability, CISA KEV status, publication date, product, references, and public PoC references when available.
- **Search:** Search indexed CVEs or exploit records by vendor, product, keyword, or exploit title. Use `gotrooted cve CVE-YYYY-NNNN` for an exact CVE ID; collection search is keyword-based and can return related matches.
- **Risk filters:** Filter CVEs by severity or CISA KEV status; sort by publication date or EPSS.
- **Exploit records:** Inspect GotRooted exploit metadata and source links. No code is downloaded or run.
- **CISA KEV:** Browse the newest catalog entries with due dates, ransomware context, and EPSS when available.
- **Trending:** See current GotRooted research signals.
- **IPv4 and IPv6 intelligence:** Optional lookup for globally routable addresses, with ASN, network organization, ISP, approximate location, and time zone.
- **Automation-friendly JSON:** Use `--json` to emit the API response without terminal decorations; pipe it into `jq`, Python, or your own tooling.
- **Color-aware output:** Severity colors are enabled only for interactive terminals; `NO_COLOR`, `--color never`, and `--color always` are supported.
- **No API key and no runtime dependencies:** Python standard library only.

## Install

### One-line install (recommended for Kali/Linux)

With `pipx` available, this single command downloads and installs the CLI in an isolated environment:

```bash
pipx install git+https://github.com/MarcoDaa/GotRooted-CLI.git
```

Upgrade after a new release:

```bash
pipx upgrade gotrooted-cli
```

### Install from a source checkout

```bash
git clone https://github.com/MarcoDaa/GotRooted-CLI.git
cd GotRooted-CLI
python -m pip install .
```

The project supports Python 3.10 and newer and has no third-party runtime dependencies.

## Quick start

```console
$ gotrooted --version
gotrooted 1.0.0

$ gotrooted cve CVE-2024-3094
CVE-2024-3094
  Severity  CRITICAL  |  CVSS 10.0  |  EPSS 86.46%  |  CISA KEV no
  Published 2024-03-29T17:15:21.150000Z
  Product   xz
```

The output is live data and can change as upstream feeds update. For the full record in a script:

```bash
gotrooted cve CVE-2024-3094 --json | jq '.cve | {id, score, severity, epss, kev, references}'
```

## Commands

| Command | What it does |
| --- | --- |
| `gotrooted cve <CVE-ID>` | Show an exact CVE detail record |
| `gotrooted search <QUERY>` | Search CVEs (default) |
| `gotrooted search <QUERY> --kind exploits` | Search exploit records |
| `gotrooted search <QUERY> --kind both` | Search CVEs and exploits with two sequential API requests |
| `gotrooted exploit <GOT-ID>` | Show exploit metadata and source links |
| `gotrooted kev` | List recent CISA KEV entries |
| `gotrooted trending` | Show GotRooted trend signals |
| `gotrooted ip lookup <IP>` | Opt in to external IPv4/IPv6 and ASN lookup |
| `gotrooted completion <bash\|zsh\|fish>` | Print shell completion setup |

Every data command accepts `--json`. Run `gotrooted --help` or `gotrooted <command> --help` for syntax and flags.

## Usage examples

### CVE detail and JSON output

```bash
gotrooted cve CVE-2024-3094
gotrooted cve CVE-2024-3094 --json | jq '.cve.epss'
```

### Search by severity, KEV status, or EPSS

```bash
# Critical CVEs mentioning Fortinet
gotrooted search fortinet --severity critical --limit 20

# Search CVEs included in the CISA KEV catalog
gotrooted search wordpress --kev --limit 25

# Rank matching CVEs by EPSS
gotrooted search openssh --sort epss --limit 10
```

### Search exploit records

```bash
gotrooted search "CVE-2024-3094" --kind exploits
gotrooted search linux --kind exploits --platform linux --limit 15
gotrooted exploit GOT-26110003
```

Exploit results are metadata and source links. The CLI intentionally does not retrieve raw exploit content or execute it.

### Query both record types

```bash
gotrooted search "Exchange Server" --kind both --limit 10
gotrooted search php2shell --kind both --json | jq '.cves, .exploits'
```

This makes one request to `/api/cves` and one to `/api/exploits`, sequentially. Use a specific `--kind` when you only need one data type.

### CISA KEV and current trends

```bash
gotrooted kev --limit 20
gotrooted kev --page 2 --limit 20 --json | jq '.items[] | {id, dateAdded, dueDate, epss}'
gotrooted trending --limit 6
```

### IPv4 / IPv6 and ASN lookup

```bash
gotrooted ip lookup 8.8.8.8
gotrooted ip lookup 2606:4700:4700::1111 --json | jq '{ip, type, connection, country, city}'
```

This feature is **opt in**, accepts literal globally routable IP addresses only (no hostnames or private ranges), and uses the free [IPWHOIS lookup API](https://ipwhois.io/documentation), not the GotRooted API. The IP address you specify is sent to IPWHOIS over HTTPS. Its free endpoint documents a limit of 1,000 requests per day per client IP. The free response provides approximate location and network registration data; VPN/proxy/Tor classification is not included. Do not use approximate geolocation as evidence of a person's physical location.

### Pipe results into other tools

```bash
# Extract CVE identifiers for a downstream script
gotrooted search "OpenSSH" --limit 50 --json \
  | jq -r '.cves[]?.id' \
  | sort -u

# Save a machine-readable snapshot
gotrooted kev --limit 50 --json > kev-page-1.json

# Python consumes JSON from stdin
gotrooted search "CVE-2024-3094" --json \
  | python -c 'import json,sys; print("\n".join(x["id"] for x in json.load(sys.stdin).get("cves", [])))'
```

For pipelines, use `--json`; pretty terminal tables are intended for interactive reading. Error messages go to stderr and JSON output goes to stdout.

## Shell completion

Print the setup snippet for your shell:

```bash
gotrooted completion bash
gotrooted completion zsh
gotrooted completion fish
```

For Bash, add the generated output to `~/.bashrc` or source it from a completion file. For Fish, save it under `~/.config/fish/completions/gotrooted.fish`. The snippets provide basic command completion; they do not install files automatically.

## API behavior and responsible use

GotRooted CLI uses the documented public endpoints on [gotrooted.org](https://gotrooted.org):

- `GET /api/cve/{CVE-ID}` — one CVE detail record
- `GET /api/cves` — filtered CVE search
- `GET /api/exploit/{GOT-ID}` — one exploit metadata record
- `GET /api/exploits` — filtered exploit search
- `GET /api/kev` — CISA KEV records
- `GET /api/trending.json` — current trend signals

Read the current API reference, response examples, and use policy at **[GotRooted API documentation and use policy](https://gotrooted.org/developers)**. The site and API are independent from the optional IPWHOIS lookup.

- No account, API key, or authentication token is required.
- The public API may throttle automated CVE/exploit detail requests after **30 requests per minute per IP and Worker instance**. The API returns `429` and may include `Retry-After`; this is an abuse safeguard, not a global quota or SLA. See the [official policy](https://gotrooted.org/developers#api-policy-title) for the current wording.
- The CLI does not automatically retry `429` responses and does not automatically paginate or fan out requests. A combined CVE + exploit search makes exactly two sequential requests.
- Prefer cached collection/search endpoints for recurring work. Avoid tight loops, repeated full-feed downloads, or high-frequency polling. Respect `Retry-After` when supplied.
- API data aggregates third-party sources and can be delayed, incomplete, or corrected upstream. Verify critical findings against linked primary advisories and vendor guidance.
- No telemetry or API credentials are collected by this client.

## Configuration

| Option | Purpose |
| --- | --- |
| `--base-url URL` | Use another GotRooted-compatible API host; HTTPS is required except for localhost |
| `GOTROOTED_API_BASE` | Set the API base URL without repeating the global option |
| `--timeout SECONDS` | Set request timeout (1–120 seconds; default: 12) |
| `--color auto\|always\|never` | Choose color behavior; `NO_COLOR` is always respected |
| `--json` | Emit structured JSON suitable for scripts |

Global flags go before a command, for example:

```bash
gotrooted --timeout 20 --color never cve CVE-2024-3094 --json
GOTROOTED_API_BASE=https://gotrooted.org gotrooted search linux
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Request succeeded (including a valid search with no matches) |
| `1` | Network or API error; for HTTP 429, the message includes `Retry-After` when provided |
| `2` | Invalid command-line arguments or filters |
| `130` | Interrupted by Ctrl+C |

## Development and tests

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
python -m gotrooted_cli --help
```

The unit suite uses only Python's standard library and a local mock HTTP server; it does not make API calls. Optional live smoke checks are documented in `CONTRIBUTING.md` and should be run sparingly.

## Security

Please report security issues privately to the maintainers before public disclosure. Do not include API secrets or sensitive target data in public issue reports. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
