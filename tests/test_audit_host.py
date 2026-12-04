"""Tests for native read-only host audit, Proxmox checks, and nftables exposure."""

from __future__ import annotations

import unittest

from kavach.adapters.exposure import parse_nft_ruleset_json, parse_ss_output
from kavach.audit_host import (
    audit_apt_upgrades,
    audit_auditctl_rules,
    audit_pct_configs,
    audit_pveproxy_text,
    audit_sshd_text,
    audit_sysctl_map,
)


class TestAuditHostAndExposure(unittest.TestCase):
    def test_sshd_audit_respects_without_password_and_catches_weak_auth(self) -> None:
        safe_cfg = "\n".join(
            [
                "permitrootlogin without-password",
                "passwordauthentication no",
                "kbdinteractiveauthentication no",
                "permitemptypasswords no",
                "maxauthtries 3",
                "x11forwarding no",
                "gatewayports no",
            ]
        )
        self.assertEqual(audit_sshd_text(safe_cfg, host="srv-01"), [])

        weak_cfg = "\n".join(
            [
                "permitrootlogin yes",
                "passwordauthentication yes",
                "permitemptypasswords yes",
                "maxauthtries 6",
                "gatewayports yes",
            ]
        )
        findings = audit_sshd_text(weak_cfg, host="srv-01")
        rules = {f.rule_id for f in findings}
        self.assertEqual(
            rules,
            {
                "SSH-PERMIT-ROOT-LOGIN",
                "SSH-PASSWORD-AUTH",
                "SSH-EMPTY-PASSWORDS",
                "SSH-MAX-AUTH-TRIES",
                "SSH-GATEWAY-PORTS",
            },
        )

    def test_sysctl_audit_baseline(self) -> None:
        vals = {
            "net.ipv4.tcp_syncookies": "1",
            "net.ipv4.conf.all.accept_redirects": "1",
            "kernel.kptr_restrict": "0",
            "kernel.dmesg_restrict": "1",
            "fs.protected_hardlinks": "1",
            "fs.protected_symlinks": "1",
        }
        findings = audit_sysctl_map(vals, host="srv-01")
        rules = {f.rule_id for f in findings}
        self.assertIn("SYSCTL-NET-IPV4-CONF-ALL-ACCEPT_REDIRECTS", rules)
        self.assertIn("SYSCTL-KERNEL-KPTR_RESTRICT", rules)
        self.assertNotIn("SYSCTL-NET-IPV4-TCP_SYNCOOKIES", rules)

    def test_proxmox_pveproxy_trap_and_pct_unprivileged(self) -> None:
        trap_cfg = 'ALLOW_FROM="203.0.113.0/24"\nDENY_FROM="all"\nPOLICY="deny"\n'
        pve_findings = audit_pveproxy_text(trap_cfg, host="pve-node")
        self.assertEqual({f.rule_id for f in pve_findings}, {"PVE-PROXY-POLICY-TRAP"})

        empty_findings = audit_pveproxy_text("# default", host="pve-node")
        self.assertEqual({f.rule_id for f in empty_findings}, {"PVE-PROXY-UNRESTRICTED"})

        pct_findings = audit_pct_configs(
            {
                "101": "hostname: safe-app\nunprivileged: 1\n",
                "102": "hostname: legacy-app\nmemory: 2048\n",
            },
            host="pve-node",
        )
        self.assertEqual(len(pct_findings), 1)
        self.assertIn("102", pct_findings[0].title)

    def test_exposure_ipv6_zone_wildcard_and_udp_filter(self) -> None:
        ss_sample = "\n".join(
            [
                "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
                'udp UNCONN 0 0 [fe80::3ea8:2aff:fe11:9e8d]%vmbr1:33466 [::]:* users:(("langsrv",pid=10,fd=1))',
                'tcp LISTEN 0 128 *:3128 *:* users:(("spiceproxy",pid=20,fd=2))',
                'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=30,fd=3))',
            ]
        )
        tcp_only = parse_ss_output(ss_sample, host="pve-node", include_udp=False)
        self.assertEqual(len(tcp_only.entries), 2)
        self.assertEqual({e.port for e in tcp_only.entries}, {3128, 22})
        self.assertEqual({e.exposure_tier for e in tcp_only.entries}, {"public-internet"})

        with_udp = parse_ss_output(ss_sample, host="pve-node", include_udp=True)
        self.assertEqual(len(with_udp.entries), 3)
        udp_entry = next(e for e in with_udp.entries if e.port == 33466)
        self.assertEqual(udp_entry.exposure_tier, "lan-vpn")

    def test_nft_ruleset_json_terminal_drop_and_fail2ban(self) -> None:
        nft_data = {
            "nftables": [
                {"table": {"family": "inet", "name": "f2b-table"}},
                {"table": {"family": "inet", "name": "host_filter"}},
                {
                    "chain": {
                        "family": "inet",
                        "table": "host_filter",
                        "name": "input",
                        "type": "filter",
                        "hook": "input",
                        "policy": "accept",
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "host_filter",
                        "chain": "input",
                        "expr": [{"drop": None}],
                    }
                },
            ]
        }
        summary = parse_nft_ruleset_json(nft_data)
        self.assertTrue(summary["nftables_present"])
        self.assertTrue(summary["ipv4_protected"])
        self.assertTrue(summary["ipv6_protected"])
        self.assertEqual(summary["active_engines"], ["fail2ban", "nftables"])

    def test_apt_upgrades_and_auditctl_rules(self) -> None:
        apt_sec = "\n".join(
            [
                "Inst openssl [3.0.11] (3.0.14 Debian-Security:12/bookworm-security [amd64])",
                "Inst curl [7.88.1] (7.88.2 Debian:12/bookworm [amd64])",
            ]
        )
        f_sec, stats = audit_apt_upgrades(apt_sec, host="srv-01")
        self.assertEqual(stats["apt_pending_security"], 1)
        self.assertEqual([f.rule_id for f in f_sec], ["PATCH-PENDING-SECURITY"])

        # Non-root auditctl failure skips gracefully
        f_perm, cnt_perm = audit_auditctl_rules("You must be root", 255, host="srv-01")
        self.assertEqual(f_perm, [])
        self.assertEqual(cnt_perm, -1)

        f_none, cnt_none = audit_auditctl_rules("No rules\n", 0, host="srv-01")
        self.assertEqual([f.rule_id for f in f_none], ["RT-AUDITD-NO-RULES"])
        self.assertEqual(cnt_none, 0)

        f_ok, cnt_ok = audit_auditctl_rules("-w /etc/passwd -p wa -k identity\n", 0, host="srv-01")
        self.assertEqual(f_ok, [])
        self.assertEqual(cnt_ok, 1)


if __name__ == "__main__":
    unittest.main()
