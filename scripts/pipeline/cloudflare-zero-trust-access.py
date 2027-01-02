#!/usr/bin/env python3
"""Offline validator and non-sensitive tfvars exporter for GitOps CloudflareZeroTrustAccess YAML."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import yaml


ACCOUNT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
AUTH_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com$")
DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(/.*)?$")
HTTPS_URL_RE = re.compile(r"^https://[^/\s]+(/[^\s]*)?$")
DURATION_RE = re.compile(r"^([0-9]+(ns|us|µs|ms|s|m|h))+$")
VAULT_REF_RE = re.compile(r"^kv/data/.+$")

FORBIDDEN_SECRET_KEYS = {
    "client_secret",
    "secret_value",
    "api_token",
    "api_key",
    "private_key",
    "password",
    "cf_access_client_secret",
}
ALLOWED_DECISIONS = {"allow", "deny", "non_identity", "bypass"}
ALLOWED_RULE_KEYS = {
    "email_domains",
    "emails",
    "service_tokens",
    "any_valid_service_token",
    "groups",
    "login_methods",
    "oidc_claims",
}


def _scan_forbidden_secret_keys(node: Any, path: str = "$") -> None:
    """Reject inline secret value keys while allowing vault_secret_keys metadata mappings."""
    if isinstance(node, dict):
        for key, value in node.items():
            key_str = str(key)
            if key_str == "vault_secret_keys":
                continue
            if key_str.lower() in FORBIDDEN_SECRET_KEYS:
                raise ValueError(f"inline secret key '{key_str}' is forbidden at {path}.{key_str}; use vault_ref")
            _scan_forbidden_secret_keys(value, f"{path}.{key_str}")
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _scan_forbidden_secret_keys(item, f"{path}[{index}]")


def _require_non_empty_str(mapping: dict[str, Any], field: str, ctx: str) -> str:
    value = mapping.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{ctx}.{field} must be a non-empty string")
    return value.strip()


def _validate_selector(selector: Any, ctx: str, idp_names: set[str], token_names: set[str]) -> dict[str, Any]:
    if not isinstance(selector, dict):
        raise ValueError(f"{ctx} must be a mapping")
    unknown = set(selector.keys()) - ALLOWED_RULE_KEYS
    if unknown:
        raise ValueError(f"{ctx} contains unsupported selector keys: {sorted(unknown)}")
    normalized: dict[str, Any] = {
        "email_domains": [],
        "emails": [],
        "service_tokens": [],
        "any_valid_service_token": bool(selector.get("any_valid_service_token", False)),
        "groups": [],
        "login_methods": [],
        "oidc_claims": [],
    }
    for key in ("email_domains", "emails", "service_tokens", "groups", "login_methods"):
        items = selector.get(key, [])
        if not isinstance(items, list) or not all(isinstance(i, str) and i.strip() for i in items):
            raise ValueError(f"{ctx}.{key} must be a list of non-empty strings")
        normalized[key] = [i.strip() for i in items]
    for tok in normalized["service_tokens"]:
        if tok not in token_names:
            raise ValueError(f"{ctx}.service_tokens references undeclared token '{tok}'")
    for method in normalized["login_methods"]:
        if method not in idp_names:
            raise ValueError(f"{ctx}.login_methods references undeclared identity provider '{method}'")
    claims = selector.get("oidc_claims", [])
    if not isinstance(claims, list):
        raise ValueError(f"{ctx}.oidc_claims must be a list")
    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            raise ValueError(f"{ctx}.oidc_claims[{idx}] must be a mapping")
        idp_ref = _require_non_empty_str(claim, "identity_provider", f"{ctx}.oidc_claims[{idx}]")
        if idp_ref not in idp_names:
            raise ValueError(f"{ctx}.oidc_claims[{idx}] references undeclared identity provider '{idp_ref}'")
        claim_name = _require_non_empty_str(claim, "claim_name", f"{ctx}.oidc_claims[{idx}]")
        claim_value = _require_non_empty_str(claim, "claim_value", f"{ctx}.oidc_claims[{idx}]")
        normalized["oidc_claims"].append(
            {"identity_provider": idp_ref, "claim_name": claim_name, "claim_value": claim_value}
        )
    return normalized


def _selector_count(selector: dict[str, Any]) -> int:
    return (
        len(selector["email_domains"])
        + len(selector["emails"])
        + len(selector["service_tokens"])
        + (1 if selector["any_valid_service_token"] else 0)
        + len(selector["groups"])
        + len(selector["login_methods"])
        + len(selector["oidc_claims"])
    )


def _validate_vault_secret_keys(raw: Any, ctx: str, default: dict[str, str]) -> dict[str, str]:
    if raw is None:
        return dict(default)
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{ctx}.vault_secret_keys must be a non-empty mapping")
    result: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise ValueError(f"{ctx}.vault_secret_keys entries must map non-empty strings")
        result[k.strip()] = v.strip()
    return result


def validate_manifest(doc: dict[str, Any], expected_environment: str = "") -> dict[str, Any]:
    """Validate a CloudflareZeroTrustAccess declaration and return non-sensitive Terraform vars."""
    if not isinstance(doc, dict):
        raise ValueError("GitOps declaration must be a mapping")
    _scan_forbidden_secret_keys(doc)

    if doc.get("apiVersion") != "gitops.svc.plus/v1alpha1":
        raise ValueError("apiVersion must be 'gitops.svc.plus/v1alpha1'")
    if doc.get("kind") != "CloudflareZeroTrustAccess":
        raise ValueError("kind must be 'CloudflareZeroTrustAccess'")

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a mapping")
    environment = _require_non_empty_str(metadata, "environment", "metadata")
    if expected_environment and environment != expected_environment:
        raise ValueError(f"environment mismatch: expected '{expected_environment}', found '{environment}'")

    spec = doc.get("spec")
    if not isinstance(spec, dict):
        raise ValueError("spec must be a mapping")
    if spec.get("provider") != "cloudflare":
        raise ValueError("spec.provider must be 'cloudflare'")
    if spec.get("plan") != "free":
        raise ValueError("spec.plan must be 'free'")

    account = spec.get("account")
    if not isinstance(account, dict):
        raise ValueError("spec.account must be a mapping")
    account_id = _require_non_empty_str(account, "id", "spec.account")
    if not ACCOUNT_ID_RE.fullmatch(account_id):
        raise ValueError("spec.account.id must be a 32-character lowercase hex Cloudflare account ID")

    zone = spec.get("zone")
    if zone is not None:
        if not isinstance(zone, dict):
            raise ValueError("spec.zone must be a mapping")
        zone_id = _require_non_empty_str(zone, "id", "spec.zone")
        if not ACCOUNT_ID_RE.fullmatch(zone_id):
            raise ValueError("spec.zone.id must be a 32-character lowercase hex Cloudflare zone ID")

    auth_domain = _require_non_empty_str(spec, "auth_domain", "spec")
    if not AUTH_DOMAIN_RE.fullmatch(auth_domain):
        raise ValueError("spec.auth_domain must be a valid *.cloudflareaccess.com hostname")
    expected_callback = f"https://{auth_domain}/cdn-cgi/access/callback"

    raw_idps = spec.get("identity_providers")
    if not isinstance(raw_idps, list) or not raw_idps:
        raise ValueError("spec.identity_providers must be a non-empty list")

    identity_providers: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(raw_idps):
        ctx = f"spec.identity_providers[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a mapping")
        name = _require_non_empty_str(item, "name", ctx)
        if name in identity_providers:
            raise ValueError(f"duplicate identity provider name '{name}'")
        if item.get("type") != "oidc":
            raise ValueError(f"{ctx}.type must be 'oidc' for Generic OIDC IdP")
        issuer = _require_non_empty_str(item, "issuer", ctx)
        auth_url = _require_non_empty_str(item, "auth_url", ctx)
        token_url = _require_non_empty_str(item, "token_url", ctx)
        certs_url = _require_non_empty_str(item, "certs_url", ctx)
        for field_name, url_val in (("issuer", issuer), ("auth_url", auth_url), ("token_url", token_url), ("certs_url", certs_url)):
            if not HTTPS_URL_RE.fullmatch(url_val):
                raise ValueError(f"{ctx}.{field_name} must be an HTTPS URL")
        callback_url = item.get("callback_url")
        if callback_url is not None:
            if not isinstance(callback_url, str) or callback_url.strip() != expected_callback:
                raise ValueError(f"{ctx}.callback_url must match '{expected_callback}'")
            callback_url = callback_url.strip()
        pkce_enabled = item.get("pkce_enabled", True)
        if not isinstance(pkce_enabled, bool):
            raise ValueError(f"{ctx}.pkce_enabled must be a boolean")
        scopes = item.get("scopes", ["openid", "profile", "email"])
        if not isinstance(scopes, list) or not all(isinstance(s, str) and s.strip() for s in scopes) or "openid" not in scopes:
            raise ValueError(f"{ctx}.scopes must be a list of strings containing 'openid'")
        claims = item.get("claims", [])
        if not isinstance(claims, list) or not all(isinstance(c, str) and c.strip() for c in claims):
            raise ValueError(f"{ctx}.claims must be a list of non-empty strings")
        vault_ref = _require_non_empty_str(item, "vault_ref", ctx)
        if not VAULT_REF_RE.fullmatch(vault_ref):
            raise ValueError(f"{ctx}.vault_ref must match 'kv/data/...'")
        vault_secret_keys = _validate_vault_secret_keys(
            item.get("vault_secret_keys"), ctx, {"client_id": "client_id", "client_secret": "client_secret"}
        )
        identity_providers[name] = {
            "name": name,
            "issuer": issuer,
            "auth_url": auth_url,
            "token_url": token_url,
            "certs_url": certs_url,
            "callback_url": callback_url,
            "pkce_enabled": pkce_enabled,
            "scopes": [s.strip() for s in scopes],
            "claims": [c.strip() for c in claims],
            "vault_ref": vault_ref,
            "vault_secret_keys": vault_secret_keys,
        }

    raw_tokens = spec.get("service_tokens", [])
    if not isinstance(raw_tokens, list):
        raise ValueError("spec.service_tokens must be a list")
    service_tokens: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(raw_tokens):
        ctx = f"spec.service_tokens[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a mapping")
        name = _require_non_empty_str(item, "name", ctx)
        if name in service_tokens:
            raise ValueError(f"duplicate service token name '{name}'")
        purpose = str(item.get("purpose", "workload")).strip() or "workload"
        duration = str(item.get("duration", "8760h")).strip()
        if duration != "forever" and not DURATION_RE.fullmatch(duration):
            raise ValueError(f"{ctx}.duration must be a valid Go/CF duration or 'forever'")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(f"{ctx}.enabled must be a boolean")
        vault_ref = _require_non_empty_str(item, "vault_ref", ctx)
        if not VAULT_REF_RE.fullmatch(vault_ref):
            raise ValueError(f"{ctx}.vault_ref must match 'kv/data/...'")
        vault_secret_keys = _validate_vault_secret_keys(
            item.get("vault_secret_keys"),
            ctx,
            {"client_id": "CF_ACCESS_CLIENT_ID", "client_secret": "CF_ACCESS_CLIENT_SECRET"},
        )
        service_tokens[name] = {
            "name": name,
            "purpose": purpose,
            "duration": duration,
            "enabled": enabled,
            "vault_ref": vault_ref,
            "vault_secret_keys": vault_secret_keys,
        }

    raw_apps = spec.get("applications", [])
    if not isinstance(raw_apps, list):
        raise ValueError("spec.applications must be a list")
    idp_names = set(identity_providers.keys())
    token_names = set(service_tokens.keys())
    seen_policy_names: set[str] = set()
    applications: dict[str, dict[str, Any]] = {}
    for idx, app in enumerate(raw_apps):
        ctx = f"spec.applications[{idx}]"
        if not isinstance(app, dict):
            raise ValueError(f"{ctx} must be a mapping")
        name = _require_non_empty_str(app, "name", ctx)
        if name in applications:
            raise ValueError(f"duplicate application name '{name}'")
        app_type = str(app.get("type", "self_hosted")).strip()
        if app_type != "self_hosted":
            raise ValueError(f"{ctx}.type must be 'self_hosted'")
        domain = _require_non_empty_str(app, "domain", ctx)
        if not DOMAIN_RE.fullmatch(domain):
            raise ValueError(f"{ctx}.domain must be a valid hostname (optional path)")
        session_duration = str(app.get("session_duration", "12h")).strip()
        if not DURATION_RE.fullmatch(session_duration):
            raise ValueError(f"{ctx}.session_duration must be a valid duration")
        allowed_idps = app.get("allowed_idps")
        if not isinstance(allowed_idps, list) or not allowed_idps:
            raise ValueError(f"{ctx}.allowed_idps must be a non-empty list")
        for idp_ref in allowed_idps:
            if not isinstance(idp_ref, str) or idp_ref not in idp_names:
                raise ValueError(f"{ctx}.allowed_idps references undeclared identity provider '{idp_ref}'")

        auto_redirect_to_identity = app.get("auto_redirect_to_identity", False)
        if not isinstance(auto_redirect_to_identity, bool):
            raise ValueError(f"{ctx}.auto_redirect_to_identity must be a boolean")
        if auto_redirect_to_identity and len(allowed_idps) != 1:
            raise ValueError(f"{ctx}.auto_redirect_to_identity requires allowed_idps to contain exactly one IdP")
        app_launcher_visible = app.get("app_launcher_visible", True)
        if not isinstance(app_launcher_visible, bool):
            raise ValueError(f"{ctx}.app_launcher_visible must be a boolean")
        service_auth_401_redirect = app.get("service_auth_401_redirect", False)
        if not isinstance(service_auth_401_redirect, bool):
            raise ValueError(f"{ctx}.service_auth_401_redirect must be a boolean")

        raw_policies = app.get("policies")
        if not isinstance(raw_policies, list) or not raw_policies:
            raise ValueError(f"{ctx}.policies must be a non-empty list")
        seen_precedences: set[int] = set()
        policies: list[dict[str, Any]] = []
        for p_idx, pol in enumerate(raw_policies):
            p_ctx = f"{ctx}.policies[{p_idx}]"
            if not isinstance(pol, dict):
                raise ValueError(f"{p_ctx} must be a mapping")
            p_name = _require_non_empty_str(pol, "name", p_ctx)
            if p_name in seen_policy_names:
                raise ValueError(f"duplicate policy name '{p_name}' across applications")
            seen_policy_names.add(p_name)
            decision = _require_non_empty_str(pol, "decision", p_ctx)
            if decision not in ALLOWED_DECISIONS:
                raise ValueError(f"{p_ctx}.decision must be one of {sorted(ALLOWED_DECISIONS)}")
            precedence = pol.get("precedence")
            if isinstance(precedence, bool) or not isinstance(precedence, int) or precedence < 1:
                raise ValueError(f"{p_ctx}.precedence must be a positive integer")
            if precedence in seen_precedences:
                raise ValueError(f"duplicate precedence {precedence} in application '{name}'")
            seen_precedences.add(precedence)
            include = _validate_selector(pol.get("include"), f"{p_ctx}.include", idp_names, token_names)
            if _selector_count(include) == 0:
                raise ValueError(f"{p_ctx}.include must declare at least one rule")
            if decision == "non_identity" and not (include["service_tokens"] or include["any_valid_service_token"]):
                raise ValueError(f"{p_ctx} with decision=non_identity must match service tokens")
            require = (
                _validate_selector(pol["require"], f"{p_ctx}.require", idp_names, token_names)
                if pol.get("require") is not None
                else None
            )
            exclude = (
                _validate_selector(pol["exclude"], f"{p_ctx}.exclude", idp_names, token_names)
                if pol.get("exclude") is not None
                else None
            )
            policies.append(
                {
                    "name": p_name,
                    "decision": decision,
                    "precedence": precedence,
                    "include": include,
                    "require": require,
                    "exclude": exclude,
                }
            )
        applications[name] = {
            "name": name,
            "type": app_type,
            "domain": domain,
            "session_duration": session_duration,
            "allowed_idps": list(allowed_idps),
            "auto_redirect_to_identity": auto_redirect_to_identity,
            "app_launcher_visible": app_launcher_visible,
            "service_auth_401_redirect": service_auth_401_redirect,
            "policies": policies,
        }

    return {
        "account_id": account_id,
        "auth_domain": auth_domain,
        "identity_providers": identity_providers,
        "service_tokens": service_tokens,
        "applications": applications,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--environment", default="")
    parser.add_argument("--export-tfvars", type=Path)
    args = parser.parse_args()
    try:
        doc = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))
        tfvars = validate_manifest(doc, expected_environment=args.environment)
        if args.export_tfvars:
            args.export_tfvars.write_text(json.dumps(tfvars, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            "Cloudflare Zero Trust Access declaration valid: "
            f"idps={len(tfvars['identity_providers'])}, "
            f"service_tokens={len(tfvars['service_tokens'])}, "
            f"applications={len(tfvars['applications'])}; zero secrets read"
        )
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        raise SystemExit(f"cloudflare zero trust access contract: {error}") from None


if __name__ == "__main__":
    main()
