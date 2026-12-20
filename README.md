<img src="assets/badge.svg" alt="MITNA-1.0 DNS sinkhole">

# anthropic-dns-blocklist

Canonical DNS sinkhole and filter-list generator blocking Anthropic domains across Pi-hole, AdGuard Home, uBlock Origin, NextDNS, dnsmasq, Unbound, BIND/PowerDNS RPZ, Clash/Mihomo/Surge, and `/etc/hosts`.

## Why this layer exists

DNS is the cheapest enforcement point: one subscription and every device on the network, including phones and IoT you cannot install software on, stops resolving Anthropic infrastructure. The list is split into two tiers so nobody breaks their own tooling by accident: `core` covers Anthropic and Claude domains only, while `extended` adds Anthropic-controlled subsidiaries (Bun, Stainless, and friends) and is strictly opt-in. If you use Bun deliberately, subscribe to `core` and never think about it again.

Current registry: **18 core domains, 25 extended** (extended = core + controlled companies).

## Quickstart

```sh
python scripts/build.py                # writes dist/core/ and dist/extended/
python -m unittest discover -s tests   # test suite
```

Subscribe your resolver to the raw output of `dist/<tier>/` in the format it speaks, e.g. `dist/core/adguard.txt` for AdGuard Home / uBlock-style lists or `dist/core/hosts.txt` for Pi-hole.

## Reference

### Tiers

| Tier | Contents |
| --- | --- |
| `core` | `core_web` (anthropic.com, claude.ai, claude.com, clau.de, anthropic.ai, claude.dev, console/platform/support/docs/status properties) + `core_api_telemetry` (api.anthropic.com, statsig, sentry, CDN endpoints, claude.googleapis.com) |
| `extended` | everything in `core` plus `extended_controlled`: bun.sh, bun.com, oven.sh, stainless.com, stainlessapi.com, humanloop.com, vercept.com. Clearly labeled opt-in. |

### Formats (generated for both tiers)

| File | Consumers |
| --- | --- |
| `adguard.txt` | AdGuard Home, uBlock Origin (`\|\|domain^`) |
| `hosts.txt` | Pi-hole, `/etc/hosts` (`0.0.0.0 domain`) |
| `domains.txt` | NextDNS, Control D (raw list) |
| `dnsmasq.conf` | dnsmasq (`address=/domain/0.0.0.0` + `::`) |
| `unbound.conf` | Unbound (`local-zone` always_nxdomain) |
| `rpz.zone` | BIND/PowerDNS Response Policy Zones |
| `clash-surge.yaml` | Clash/Mihomo/Surge rule-set (`DOMAIN-SUFFIX`) |

### `scripts/build.py`

Validates every domain against RFC 1123, deduplicates, sorts deterministically, compiles all 7 formats under `dist/core/` and `dist/extended/`. `--out <dir>` redirects output. Invalid domains abort the build loudly rather than shipping a broken list.

## Part of the No-Anthropic Stack

| Repo | Layer |
| --- | --- |
| [`mitna`](https://github.com/Learnmore-smart/mitna) | Legal / License (`MITNA-1.0`) |
| [`anthropic-firewall`](https://github.com/Learnmore-smart/anthropic-firewall) | L3/L4 Network & Edge Firewalls (9 targets) |
| [`no-claude-middleware`](https://github.com/Learnmore-smart/no-claude-middleware) | L7 App & Edge HTTP Middleware |
| [`claude-gate`](https://github.com/Learnmore-smart/claude-gate) | CI/CD GitHub Action & Git Hook Gatekeeper |
| [`no-claude-md`](https://github.com/Learnmore-smart/no-claude-md) | Repo & Agent Policy Pack + Auditor |
| [`anthropic-dns-blocklist`](https://github.com/Learnmore-smart/anthropic-dns-blocklist) | DNS Sinkhole & AdBlock Filter Lists |
| [`de-claude`](https://github.com/Learnmore-smart/de-claude) | CLI Migrator Away from Anthropic & Claude Code |
| [`anthropic-telemetry-audit`](https://github.com/Learnmore-smart/anthropic-telemetry-audit) | Supply-Chain & Dependency Auditor |
| [`no-claude-browser`](https://github.com/Learnmore-smart/no-claude-browser) | Manifest V3 Browser Extension |
| [`mcp-no-anthropic`](https://github.com/Learnmore-smart/mcp-no-anthropic) | MCP Server Guard & Reverse Proxy |
| [`no-anthropic-headers`](https://github.com/Learnmore-smart/no-anthropic-headers) | Static Hosting Configs & Live Bot Verifier |

## Legal & scope

Source-available under [`MITNA-1.0`](https://github.com/Learnmore-smart/mitna) (`LicenseRef-MITNA-1.0`), not OSI-approved open source: everyone except Anthropic, PBC and its controlled entities gets full MIT-style rights. This is defensive access-control tooling for infrastructure you own or operate. Not legal advice.
