#!/usr/bin/env python3
"""Compile data/domains.json into DNS sinkhole and filter formats.

Writes dist/core/ and dist/extended/ (core + extended domains) with 7 formats each:

    adguard.txt       ||domain^                      (AdGuard Home, uBlock-style)
    hosts.txt         0.0.0.0 domain                 (Pi-hole, /etc/hosts)
    domains.txt       raw domain list                (NextDNS, Control D)
    dnsmasq.conf      address=/domain/0.0.0.0 + ::
    unbound.conf      local-zone: "domain." always_nxdomain
    rpz.zone          BIND/PowerDNS RPZ (domain CNAME . + *.domain CNAME .)
    clash-surge.yaml  DOMAIN-SUFFIX ruleset          (Clash/Mihomo/Surge)

Usage: python scripts/build.py [--out dist]
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RFC1123 = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def load_registry(path=None):
    path = path or os.path.join(ROOT, "data", "domains.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def tier_domains(registry, tier):
    """Sorted, deduplicated domain list for a tier. 'extended' includes core."""
    domains = set()
    tiers = ["core"] if tier == "core" else ["core", "extended"]
    for t in tiers:
        for cat in registry["tiers"][t]["categories"].values():
            domains.update(cat["domains"])
    domains = {d.strip().lower() for d in domains}
    invalid = [d for d in domains if not RFC1123.match(d)]
    if invalid:
        raise ValueError(f"invalid RFC 1123 domain(s): {invalid}")
    return sorted(domains)


def header(tier, count):
    return (f"# anthropic-dns-blocklist ({tier} tier) - {count} domains\n"
            f"# https://github.com/Learnmore-smart/anthropic-dns-blocklist\n")


def render_adguard(domains, tier):
    body = "\n".join(f"||{d}^" for d in domains)
    return header(tier, len(domains)) + body + "\n"


def render_hosts(domains, tier):
    body = "\n".join(f"0.0.0.0 {d}" for d in domains)
    return header(tier, len(domains)) + body + "\n"


def render_domains(domains, tier):
    return header(tier, len(domains)) + "\n".join(domains) + "\n"


def render_dnsmasq(domains, tier):
    lines = []
    for d in domains:
        lines.append(f"address=/{d}/0.0.0.0")
        lines.append(f"address=/{d}/::")
    return header(tier, len(domains)) + "\n".join(lines) + "\n"


def render_unbound(domains, tier):
    lines = [f'local-zone: "{d}." always_nxdomain' for d in domains]
    return header(tier, len(domains)) + "\n".join(lines) + "\n"


def render_rpz(domains, tier):
    lines = [
        f"; anthropic-dns-blocklist ({tier} tier) - {len(domains)} domains",
        "; https://github.com/Learnmore-smart/anthropic-dns-blocklist",
        "$TTL 300",
        "@ IN SOA localhost. root.localhost. (1 300 60 86400 60)",
        "@ IN NS localhost.",
        "",
    ]
    for d in domains:
        lines.append(f"{d} CNAME .")
        lines.append(f"*.{d} CNAME .")
    return "\n".join(lines) + "\n"


def render_clash(domains, tier):
    lines = ["payload:"]
    for d in domains:
        lines.append(f"  - 'DOMAIN-SUFFIX,{d}'")
    return "# " + header(tier, len(domains)).replace("\n", "\n# ").rstrip("# \n") + "\n" + "\n".join(lines) + "\n"


RENDERERS = {
    "adguard.txt": render_adguard,
    "hosts.txt": render_hosts,
    "domains.txt": render_domains,
    "dnsmasq.conf": render_dnsmasq,
    "unbound.conf": render_unbound,
    "rpz.zone": render_rpz,
    "clash-surge.yaml": render_clash,
}


def build(outdir=None):
    registry = load_registry()
    outdir = outdir or os.path.join(ROOT, "dist")
    written = []
    counts = {}
    for tier in ("core", "extended"):
        domains = tier_domains(registry, tier)
        counts[tier] = len(domains)
        tier_dir = os.path.join(outdir, tier)
        os.makedirs(tier_dir, exist_ok=True)
        for name, fn in RENDERERS.items():
            p = os.path.join(tier_dir, name)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(fn(domains, tier))
            written.append(p)
    print(f"core={counts['core']} extended={counts['extended']} files={len(written)} -> {outdir}")
    return written, counts


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build DNS blocklist artifacts.")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    written, _ = build(args.out)
    for p in written:
        print("  wrote", os.path.relpath(p, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
