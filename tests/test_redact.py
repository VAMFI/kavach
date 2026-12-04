"""Tests for deterministic secret redaction."""

from __future__ import annotations

import unittest

from kavach.redact import redact_obj, redact_text


class TestRedaction(unittest.TestCase):
    def test_redacts_tokens_and_keys_constructed_dynamically(self) -> None:
        gh_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        fine_pat = "github_pat_" + "11ABCDEF_" + "X" * 20
        api_key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"
        aws_id = "AKIA" + "IOSFODNN7EXAMPLE"
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0In0." + "signature12345"
        pw_hash = "$6$" + "saltsalt$" + "hashedvalue1234567890"
        pem_block = (
            "-----BEGIN OPENSSH "
            + "PRIVATE KEY-----\nabcdef12345\n-----END OPENSSH "
            + "PRIVATE KEY-----"
        )

        sample = (
            f"gh={gh_pat} fine={fine_pat} openai={api_key} aws={aws_id} "
            f"jwt={jwt_tok} shadow={pw_hash}\n{pem_block}"
        )
        scrubbed = redact_text(sample)

        for secret in (gh_pat, fine_pat, api_key, aws_id, jwt_tok, pw_hash, "abcdef12345"):
            self.assertNotIn(secret, scrubbed)

        self.assertIn("[REDACTED:github_token]", scrubbed)
        self.assertIn("[REDACTED:github_pat]", scrubbed)
        self.assertIn("[REDACTED:api_key]", scrubbed)
        self.assertIn("[REDACTED:aws_access_key]", scrubbed)
        self.assertIn("[REDACTED:jwt]", scrubbed)
        self.assertIn("[REDACTED:password_hash]", scrubbed)
        self.assertIn("[REDACTED:private_key]", scrubbed)

    def test_redacts_nested_structures_and_kv_assignments(self) -> None:
        payload = {
            "env": "password=SuperSecretValue123",
            "headers": ["Authorization: Bearer " + "Z" * 24],
        }
        scrubbed = redact_obj(payload)
        self.assertNotIn("SuperSecretValue123", scrubbed["env"])
        self.assertNotIn("Z" * 24, scrubbed["headers"][0])
        self.assertIn("[REDACTED:secret]", scrubbed["env"])
        self.assertIn("[REDACTED:bearer_token]", scrubbed["headers"][0])

    def test_preserves_doc_placeholders_and_env_refs(self) -> None:
        samples = [
            '-H "x-antigravity-csrf-token: $ANTIGRAVITY_CSRF_TOKEN"',
            'Authenticate with `Authorization: <api-key>` or `Authorization: Bearer <api-key>`',
            'export API_KEY="${MY_API_KEY}"',
            'token: YOUR_TOKEN_HERE',
            'password=********',
        ]
        for line in samples:
            self.assertEqual(redact_text(line), line, f"Unexpected redaction for placeholder line: {line}")


if __name__ == "__main__":
    unittest.main()
