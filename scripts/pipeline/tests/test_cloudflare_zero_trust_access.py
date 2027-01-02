import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "cloudflare_zero_trust_access", ROOT / "scripts/pipeline/cloudflare-zero-trust-access.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def valid_manifest() -> dict:
    return {
        "apiVersion": "gitops.svc.plus/v1alpha1",
        "kind": "CloudflareZeroTrustAccess",
        "metadata": {
            "name": "example-zero-trust-access",
            "project": "example.test",
            "environment": "test",
        },
        "spec": {
            "provider": "cloudflare",
            "plan": "free",
            "account": {"name": "example-account", "id": "0123456789abcdef0123456789abcdef"},
            "zone": {"name": "example.test", "id": "fedcba9876543210fedcba9876543210"},
            "auth_domain": "team-test.cloudflareaccess.com",
            "identity_providers": [
                {
                    "name": "workforce-oidc",
                    "type": "oidc",
                    "issuer": "https://idp.example.test",
                    "auth_url": "https://idp.example.test/oauth/v2/authorize",
                    "token_url": "https://idp.example.test/oauth/v2/token",
                    "certs_url": "https://idp.example.test/oauth/v2/keys",
                    "callback_url": "https://team-test.cloudflareaccess.com/cdn-cgi/access/callback",
                    "pkce_enabled": True,
                    "scopes": ["openid", "profile", "email"],
                    "claims": ["email", "roles"],
                    "vault_ref": "kv/data/iam/test/cloudflare-access/workforce",
                    "vault_secret_keys": {
                        "client_id": "client_id",
                        "client_secret": "client_secret",
                    },
                }
            ],
            "service_tokens": [
                {
                    "name": "gateway-test",
                    "purpose": "workload",
                    "duration": "8760h",
                    "vault_ref": "kv/data/test/gateway/cf-access",
                    "vault_secret_keys": {
                        "client_id": "CF_ACCESS_CLIENT_ID",
                        "client_secret": "CF_ACCESS_CLIENT_SECRET",
                    },
                }
            ],
            "applications": [
                {
                    "name": "gateway-test",
                    "type": "self_hosted",
                    "domain": "gw.example.test",
                    "session_duration": "12h",
                    "allowed_idps": ["workforce-oidc"],
                    "policies": [
                        {
                            "name": "allow-workforce-oidc",
                            "decision": "allow",
                            "precedence": 1,
                            "include": {"email_domains": ["example.test"]},
                        },
                        {
                            "name": "allow-gateway-service-token",
                            "decision": "non_identity",
                            "precedence": 2,
                            "include": {"service_tokens": ["gateway-test"]},
                        },
                    ],
                }
            ],
        },
    }


class CloudflareZeroTrustAccessTests(unittest.TestCase):
    def test_valid_manifest_exports_non_sensitive_tfvars(self):
        doc = valid_manifest()
        tfvars = MODULE.validate_manifest(doc, expected_environment="test")
        self.assertEqual(tfvars["account_id"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(tfvars["auth_domain"], "team-test.cloudflareaccess.com")
        self.assertIn("workforce-oidc", tfvars["identity_providers"])
        self.assertIn("gateway-test", tfvars["service_tokens"])
        self.assertIn("gateway-test", tfvars["applications"])
        app = tfvars["applications"]["gateway-test"]
        self.assertEqual(app["session_duration"], "12h")
        self.assertFalse(app["auto_redirect_to_identity"])
        self.assertTrue(app["app_launcher_visible"])
        self.assertFalse(app["service_auth_401_redirect"])
        self.assertNotIn("identity_provider_credentials", tfvars)
        serialized = json.dumps(tfvars)
        self.assertNotIn("super-secret", serialized)

    def test_exports_cloudflared_cli_app_options_and_rejects_multi_idp_auto_redirect(self):
        doc = valid_manifest()
        doc["spec"]["applications"][0].update(
            {
                "session_duration": "8h",
                "auto_redirect_to_identity": True,
                "app_launcher_visible": False,
                "service_auth_401_redirect": False,
            }
        )
        tfvars = MODULE.validate_manifest(doc, expected_environment="test")
        app = tfvars["applications"]["gateway-test"]
        self.assertEqual(app["session_duration"], "8h")
        self.assertTrue(app["auto_redirect_to_identity"])
        self.assertFalse(app["app_launcher_visible"])

        second_idp = copy.deepcopy(doc["spec"]["identity_providers"][0])
        second_idp["name"] = "backup-oidc"
        doc["spec"]["identity_providers"].append(second_idp)
        doc["spec"]["applications"][0]["allowed_idps"].append("backup-oidc")
        with self.assertRaisesRegex(ValueError, "auto_redirect_to_identity requires allowed_idps"):
            MODULE.validate_manifest(doc, expected_environment="test")

    def test_rejects_inline_secret_value(self):
        doc = valid_manifest()
        doc["spec"]["identity_providers"][0]["client_secret"] = "leaked-value"
        with self.assertRaisesRegex(ValueError, "inline secret key 'client_secret'"):
            MODULE.validate_manifest(doc)

    def test_rejects_environment_mismatch(self):
        doc = valid_manifest()
        with self.assertRaisesRegex(ValueError, "environment mismatch"):
            MODULE.validate_manifest(doc, expected_environment="prod")

    def test_rejects_callback_url_mismatch(self):
        doc = valid_manifest()
        doc["spec"]["identity_providers"][0]["callback_url"] = "https://other.cloudflareaccess.com/cdn-cgi/access/callback"
        with self.assertRaisesRegex(ValueError, "callback_url"):
            MODULE.validate_manifest(doc)

    def test_rejects_missing_openid_scope(self):
        doc = valid_manifest()
        doc["spec"]["identity_providers"][0]["scopes"] = ["profile", "email"]
        with self.assertRaisesRegex(ValueError, "openid"):
            MODULE.validate_manifest(doc)

    def test_rejects_non_vault_kv_path(self):
        doc = valid_manifest()
        doc["spec"]["service_tokens"][0]["vault_ref"] = "plain/path"
        with self.assertRaisesRegex(ValueError, "kv/data/"):
            MODULE.validate_manifest(doc)

    def test_rejects_non_identity_without_service_token(self):
        doc = valid_manifest()
        doc["spec"]["applications"][0]["policies"][1]["include"] = {"email_domains": ["example.test"]}
        with self.assertRaisesRegex(ValueError, "non_identity"):
            MODULE.validate_manifest(doc)

    def test_rejects_unknown_service_token_ref(self):
        doc = valid_manifest()
        doc["spec"]["applications"][0]["policies"][1]["include"] = {"service_tokens": ["missing-token"]}
        with self.assertRaisesRegex(ValueError, "undeclared token"):
            MODULE.validate_manifest(doc)

    def test_rejects_duplicate_policy_name_and_precedence(self):
        doc = valid_manifest()
        dup_app = copy.deepcopy(doc["spec"]["applications"][0])
        dup_app["name"] = "second-app"
        dup_app["domain"] = "second.example.test"
        doc["spec"]["applications"].append(dup_app)
        with self.assertRaisesRegex(ValueError, "duplicate policy name"):
            MODULE.validate_manifest(doc)

        doc = valid_manifest()
        doc["spec"]["applications"][0]["policies"][1]["precedence"] = 1
        with self.assertRaisesRegex(ValueError, "duplicate precedence"):
            MODULE.validate_manifest(doc)

    def test_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "zero-trust-access.yaml"
            tfvars_out = Path(tmp) / "access.auto.tfvars.json"
            manifest.write_text(yaml.safe_dump(valid_manifest()), encoding="utf-8")
            doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            tfvars = MODULE.validate_manifest(doc, expected_environment="test")
            tfvars_out.write_text(json.dumps(tfvars), encoding="utf-8")
            self.assertEqual(json.loads(tfvars_out.read_text())["auth_domain"], "team-test.cloudflareaccess.com")


if __name__ == "__main__":
    unittest.main()
