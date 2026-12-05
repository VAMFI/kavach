"""Tests for native read-only host audit, Proxmox checks, and nftables exposure."""

from __future__ import annotations

import unittest

from kavach.adapters.exposure import parse_firewall_context, parse_nft_ruleset_json, parse_pve_cluster_fw, parse_ss_output
from kavach.audit_host import (
    audit_apt_upgrades,
    audit_auditctl_rules,
    audit_lxc_guest_snapshot,
    audit_pct_configs,
    audit_pve_certs,
    audit_pve_firewall_config,
    audit_pve_users_and_tokens,
    audit_pveproxy_text,
    audit_sshd_text,
    audit_sudoers_text,
    audit_sysctl_map,
    parse_pve_tfa_list,
    scan_loose_secret_file_modes,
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

    def test_pve_firewall_users_certs_sudoers_and_lxc_fleet(self) -> None:
        import tempfile
        from pathlib import Path

        fw_parsed = parse_pve_cluster_fw("[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\n[RULES]\nIN ACCEPT -p tcp -dport 22\n")
        self.assertTrue(fw_parsed["enable"])
        self.assertEqual(fw_parsed["policy_in"], "ACCEPT")
        self.assertEqual(fw_parsed["rules_count"], 1)

        fw_sum = parse_firewall_context(nft_json={}, pve_firewall_enabled=True, pve_firewall_policy_in="ACCEPT")
        self.assertFalse(fw_sum["ipv4_protected"])
        pve_fw_f = audit_pve_firewall_config("[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\n", firewall_summary=fw_sum)
        self.assertEqual([f.rule_id for f in pve_fw_f], ["PVE-FIREWALL-OPEN-POLICY"])
        self.assertEqual(pve_fw_f[0].raw_severity, "high")

        id_f = audit_pve_users_and_tokens(
            [{"userid": "root@pam", "enable": 1, "expire": 0}],
            {"root@pam": []},
            {"root@pam": [{"tokenid": "deploy", "privsep": 0, "expire": 0}]},
        )
        self.assertEqual(
            {f.rule_id for f in id_f},
            {"PVE-USER-NO-TFA", "PVE-TOKEN-PRIVSEP-DISABLED", "PVE-TOKEN-NO-EXPIRY"},
        )

        cert_f = audit_pve_certs(
            [
                {"filename": "pve-ssl.pem", "notafter": 1_000_500},
                {"filename": "pve-root-ca.pem", "notafter": 2_000_000_000},
            ],
            now_ts=1_000_000,
        )
        self.assertEqual([f.rule_id for f in cert_f], ["PVE-CERT-EXPIRING"])
        self.assertEqual(cert_f[0].raw_severity, "high")

        nic_f = audit_pct_configs(
            {
                "105": "hostname: app\nunprivileged: 1\nnet0: name=eth0,bridge=vmbr1,ip=dhcp\n",
                "131": "hostname: guarded\nunprivileged: 1\nnet0: name=eth0,bridge=vmbr1,firewall=1,ip=dhcp\n",
            }
        )
        self.assertEqual([f.rule_id for f in nic_f], ["PVE-LXC-NO-FIREWALL"])

        sudo_f = audit_sudoers_text("ops ALL=(ALL) NOPASSWD: ALL\n", "/etc/sudoers.d/ops")
        self.assertEqual([f.rule_id for f in sudo_f], ["AUTH-SUDOERS-NOPASSWD-ALL"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ex = root / ".env.example"
            ex.write_text("SAMPLE=1\n", encoding="utf-8")
            ex.chmod(0o644)
            real = root / ".env"
            real.write_text("SAMPLE=1\n", encoding="utf-8")
            real.chmod(0o640)
            perm_f = scan_loose_secret_file_modes([root])
            self.assertEqual(len(perm_f), 1)
            self.assertEqual(perm_f[0].rule_id, "FILE-SECRET-PERMS")

        guest_f = audit_lxc_guest_snapshot(
            vmid="105",
            hostname="api",
            os_name="Debian 12",
            sshd_t="passwordauthentication yes\npermitrootlogin without-password\n",
            apt_sim="Inst openssl [3.0.1] (3.0.2 Debian-Security:12/bookworm-security [amd64])\n",
            ss_out='State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\nLISTEN 0 128 *:20241 *:* users:(("cloudflared",pid=9,fd=4))\nLISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("node",pid=10,fd=5))\n',
            loose_perms_lines=["644 /opt/app/.env.example", "644 /opt/app/key.pem"],
            has_nic_firewall=False,
        )
        self.assertEqual(
            {f.rule_id for f in guest_f},
            {
                "LXC-SSH-PASSWORD-AUTH",
                "LXC-PATCH-PENDING-SECURITY",
                "LXC-WILDCARD-LISTENER",
                "LXC-FILE-SECRET-PERMS",
            },
        )

    def test_pve_tfa_parser_pvesh_json_and_pveum_text_fallback(self) -> None:
        users = [{"userid": "root@pam", "enable": 1, "expire": 0}]
        pvesh_ok = (
            '[{"entries":[{"created":1700000001,"id":"recovery","type":"recovery"},'
            '{"created":1700000000,"description":"phone","id":"11111111-2222-3333-4444-555555555555","type":"totp"}],'
            '"userid":"root@pam"}]'
        )
        self.assertEqual(audit_pve_users_and_tokens(users, parse_pve_tfa_list(pvesh_json=pvesh_ok), {}), [])

        pvesh_recovery_only = '[{"entries":[{"id":"recovery","type":"recovery"}],"userid":"root@pam"}]'
        self.assertEqual(
            [f.rule_id for f in audit_pve_users_and_tokens(users, parse_pve_tfa_list(pvesh_json=pvesh_recovery_only), {})],
            ["PVE-USER-NO-TFA"],
        )

        pvesh_disabled_totp = '[{"entries":[{"id":"t1","type":"totp","enable":false}],"userid":"root@pam"}]'
        self.assertEqual(
            [f.rule_id for f in audit_pve_users_and_tokens(users, parse_pve_tfa_list(pvesh_json=pvesh_disabled_totp), {})],
            ["PVE-USER-NO-TFA"],
        )

        pveum_txt = "recovery: recovery\n    \n\ntotp:     11111111-2222-3333-4444-555555555555\n    phone\n"
        self.assertEqual(
            audit_pve_users_and_tokens(users, parse_pve_tfa_list(pveum_text=pveum_txt, userid="root@pam"), {}),
            [],
        )
        self.assertEqual(
            [f.rule_id for f in audit_pve_users_and_tokens(users, parse_pve_tfa_list(pveum_text="", userid="root@pam"), {})],
            ["PVE-USER-NO-TFA"],
        )


if __name__ == "__main__":
    unittest.main()
