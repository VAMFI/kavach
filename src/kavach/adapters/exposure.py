"""Adapter for socket exposure (`ss -tulnp`), `nft -j` rulesets, and exposure JSON."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from kavach.models import ExposureEntry, ExposureProfile
from kavach.redact import redact_text

_PROCESS_RE = re.compile(r'users:\(\("([^"]+)"')


def classify_bind_address(addr: str) -> str:
    """Classify a socket bind IP into public-internet, lan-vpn, loopback-only, or unknown."""
    clean = addr.strip().strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    if clean in ("0.0.0.0", "::", "*"):
        return "public-internet"
    if clean in ("127.0.0.1", "::1", "localhost"):
        return "loopback-only"
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return "unknown"
    if ip_obj.is_loopback:
        return "loopback-only"
    if ip_obj.is_private or ip_obj.is_link_local:
        return "lan-vpn"
    return "public-internet"


def _split_addr_port(local_addr: str) -> tuple[str, int | None]:
    """Split `ss` local address tokens including `[fe80::1]%vmbr1:33466` and `*:3128`."""
    token = local_addr.strip()
    if token.startswith("[") and "]" in token:
        close_idx = token.find("]")
        host = token[1:close_idx]
        rest = token[close_idx + 1 :]
        if ":" in rest:
            _, port_s = rest.rsplit(":", 1)
        else:
            return host, None
    elif ":" in token:
        host, port_s = token.rsplit(":", 1)
        if "%" in host:
            host = host.split("%", 1)[0]
    else:
        return token, None
    try:
        return host, int(port_s)
    except ValueError:
        return host, None


def _expr_has_drop_or_reject(expr_list: Any) -> bool:
    if not isinstance(expr_list, list):
        return False
    for expr in expr_list:
        if not isinstance(expr, dict):
            continue
        if "drop" in expr or "reject" in expr:
            return True
    return False


def parse_nft_ruleset_json(data: dict[str, Any]) -> dict[str, Any]:
    """Summarize `nft -j list ruleset` input protection, IPv4/IPv6 coverage, and engines."""
    items = data.get("nftables")
    if not isinstance(items, list):
        return {
            "nftables_present": False,
            "ipv4_protected": False,
            "ipv6_protected": False,
            "input_chains": [],
            "active_engines": [],
        }

    input_chains: dict[tuple[str, str, str], dict[str, Any]] = {}
    engines: set[str] = set()
    tables_count = 0

    for item in items:
        if not isinstance(item, dict):
            continue
        if "table" in item and isinstance(item["table"], dict):
            tables_count += 1
            tname = str(item["table"].get("name") or "")
            if tname.startswith("f2b"):
                engines.add("fail2ban")
            elif tname.startswith("crowdsec"):
                engines.add("crowdsec")
        elif "chain" in item and isinstance(item["chain"], dict):
            ch = item["chain"]
            if ch.get("hook") == "input":
                fam = str(ch.get("family") or "")
                tbl = str(ch.get("table") or "")
                cname = str(ch.get("name") or "")
                policy = str(ch.get("policy") or "accept").lower()
                input_chains[(fam, tbl, cname)] = {
                    "family": fam,
                    "table": tbl,
                    "chain": cname,
                    "policy": policy,
                    "has_terminal_drop": False,
                }
        elif "rule" in item and isinstance(item["rule"], dict):
            rule = item["rule"]
            key = (
                str(rule.get("family") or ""),
                str(rule.get("table") or ""),
                str(rule.get("chain") or ""),
            )
            if key in input_chains and _expr_has_drop_or_reject(rule.get("expr")):
                input_chains[key]["has_terminal_drop"] = True

    if tables_count > 0:
        engines.add("nftables")

    ipv4_protected = False
    ipv6_protected = False
    chain_summaries: list[dict[str, Any]] = []

    for ch in input_chains.values():
        protects = ch["policy"] in ("drop", "reject") or bool(ch["has_terminal_drop"])
        chain_summaries.append(ch)
        if not protects:
            continue
        fam = ch["family"]
        if fam in ("inet", "ip"):
            ipv4_protected = True
        if fam in ("inet", "ip6"):
            ipv6_protected = True

    return {
        "nftables_present": tables_count > 0,
        "ipv4_protected": ipv4_protected,
        "ipv6_protected": ipv6_protected,
        "input_chains": chain_summaries,
        "active_engines": sorted(engines),
    }


def parse_pve_cluster_fw(text: str) -> dict[str, Any]:
    """Parse `/etc/pve/firewall/cluster.fw` options and rule count read-only."""
    section = ""
    enable = False
    policy_in = ""
    policy_out = ""
    rules_count = 0

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().upper()
            continue
        if section == "OPTIONS" and ":" in line:
            key, val = line.split(":", 1)
            k = key.strip().lower()
            v = val.strip().upper()
            if k == "enable":
                enable = v in ("1", "TRUE", "YES", "ON")
            elif k == "policy_in":
                policy_in = v
            elif k == "policy_out":
                policy_out = v
        elif section == "RULES":
            rules_count += 1

    if not policy_in:
        policy_in = "DROP" if enable else "ACCEPT"
    if not policy_out:
        policy_out = "ACCEPT"
    return {
        "enable": enable,
        "policy_in": policy_in,
        "policy_out": policy_out,
        "rules_count": rules_count,
    }


def parse_firewall_context(
    nft_json: dict[str, Any] | None = None,
    pve_firewall_enabled: bool = False,
    pve_firewall_policy_in: str = "DROP",
    iptables_input_policy: str = "",
    ip6tables_input_policy: str = "",
    ufw_active: bool = False,
) -> dict[str, Any]:
    """Combine nftables, Proxmox pve-firewall, iptables/ip6tables, and ufw into one summary."""
    summary = parse_nft_ruleset_json(nft_json or {})
    engines = set(summary.get("active_engines") or [])
    ipv4_ok = bool(summary.get("ipv4_protected"))
    ipv6_ok = bool(summary.get("ipv6_protected"))

    pve_pol = (pve_firewall_policy_in or "DROP").strip().upper()
    if pve_firewall_enabled:
        engines.add("pve-firewall")
        summary["pve_firewall_policy_in"] = pve_pol
        if pve_pol in ("DROP", "REJECT"):
            ipv4_ok = True
            ipv6_ok = True

    if ufw_active:
        engines.add("ufw")
        ipv4_ok = True
        ipv6_ok = True

    if iptables_input_policy.upper() in ("DROP", "REJECT"):
        engines.add("iptables")
        ipv4_ok = True
    if ip6tables_input_policy.upper() in ("DROP", "REJECT"):
        engines.add("ip6tables")
        ipv6_ok = True

    summary["active_engines"] = sorted(engines)
    summary["ipv4_protected"] = ipv4_ok
    summary["ipv6_protected"] = ipv6_ok
    summary["ipv6_parity_gap"] = ipv4_ok and not ipv6_ok
    summary["default_inbound_policy"] = "drop" if (ipv4_ok and ipv6_ok) else ("partial" if ipv4_ok else "accept")
    return summary


def parse_ss_output(
    text: str,
    host: str = "localhost",
    default_inbound_policy: str = "unknown",
    include_udp: bool = False,
    firewall_summary: dict[str, Any] | None = None,
) -> ExposureProfile:
    """Parse `ss -tulnp` or `ss -tlnp` output into an ExposureProfile (TCP LISTEN by default)."""
    entries: list[ExposureEntry] = []
    allowed_states = ("LISTEN", "UNCONN") if include_udp else ("LISTEN",)

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("Netid", "State")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        # `ss -tlnp` omits the Netid column and starts directly with State (e.g. LISTEN/UNCONN).
        if parts[0].upper() in ("LISTEN", "UNCONN", "ESTAB"):
            proto = "tcp"
            state = parts[0].upper()
            local_addr = parts[3]
        else:
            if len(parts) < 5:
                continue
            proto = parts[0].lower()
            state = parts[1].upper()
            local_addr = parts[4]
        if state not in allowed_states:
            continue
        if not include_udp and proto.startswith("udp"):
            continue
        bind_addr, port = _split_addr_port(local_addr)
        if port is None:
            continue
        proc_match = _PROCESS_RE.search(line)
        process = redact_text(proc_match.group(1)) if proc_match else ""
        tier = classify_bind_address(bind_addr)
        entries.append(
            ExposureEntry(
                protocol=proto,
                bind_address=bind_addr,
                port=port,
                process=process,
                exposure_tier=tier,
                service=process,
            )
        )
    return ExposureProfile(
        host=redact_text(host),
        default_inbound_policy=default_inbound_policy,
        entries=entries,
        firewall_summary=dict(firewall_summary or {}),
    )


def parse_exposure_json(path: str | Path) -> ExposureProfile:
    """Load a structured ExposureProfile JSON file."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in exposure file: {p}")

    entries: list[ExposureEntry] = []
    raw_entries = data.get("entries") or data.get("services") or []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            bind_addr = str(item.get("bind_address") or "127.0.0.1")
            tier = str(item.get("exposure_tier") or classify_bind_address(bind_addr))
            entries.append(
                ExposureEntry(
                    protocol=str(item.get("protocol") or "tcp"),
                    bind_address=bind_addr,
                    port=int(item.get("port") or 0),
                    process=redact_text(str(item.get("process") or item.get("service") or "")),
                    exposure_tier=tier,
                    service=redact_text(str(item.get("service") or item.get("process") or "")),
                    artifact_hints=[redact_text(str(h)) for h in (item.get("artifact_hints") or [])],
                    notes=redact_text(str(item.get("notes") or "")),
                )
            )
    endpoints = [redact_text(str(ep)) for ep in (data.get("public_endpoints") or [])]
    fw_summary = data.get("firewall_summary") if isinstance(data.get("firewall_summary"), dict) else {}
    return ExposureProfile(
        host=redact_text(str(data.get("host") or "localhost")),
        default_inbound_policy=str(data.get("default_inbound_policy") or "unknown"),
        entries=entries,
        public_endpoints=endpoints,
        firewall_summary=fw_summary,
    )
