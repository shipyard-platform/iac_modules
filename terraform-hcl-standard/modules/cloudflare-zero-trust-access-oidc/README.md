# Cloudflare Zero Trust Access (Free) Generic OIDC Module

Reusable Terraform/OpenTofu module managing **Cloudflare Zero Trust Access Free tier** resources using the Cloudflare provider `~> 5.0` (`cloudflare/cloudflare`):

- `cloudflare_zero_trust_access_identity_provider` (`type = "oidc"`, PKCE enabled, custom `scopes` / `claims`)
- `cloudflare_zero_trust_access_service_token` (machine auth for workloads/CI; credentials isolated in a `sensitive = true` output)
- `cloudflare_zero_trust_access_policy` (reusable v5 account-scoped policies supporting human email/domain/OIDC-claim rules and `non_identity` service-token rules)
- `cloudflare_zero_trust_access_application` (self-hosted apps linked to OIDC IdPs and ordered policies)

## Ownership & Secret Boundaries

Follows `execution-ownership-migration`:

- **Plaintext topology** (`account_id`, `auth_domain`, OIDC endpoints, applications, policies, and non-sensitive `vault_ref` paths) comes strictly from GitOps declarations (`resources/<project>/<env>/cloudflare/zero-trust-access.yaml`). This module contains **no hardcoded environments, domains, account IDs, or secrets**.
- **OIDC client secrets** are NEVER stored in Git or `.tfvars`. Populate `identity_provider_credentials` exclusively from Vault KV (`data "vault_kv_secret_v2"`) in your root module or via ephemeral runtime `TF_VAR_*` injection.
- **Service token secrets**: Cloudflare provider v5.x does not flag `client_secret` as sensitive in its resource schema, so this module exposes `client_id`/`client_secret` exclusively in `output.service_token_credentials` (`sensitive = true`). Non-sensitive `output.service_tokens` emits only metadata (`id`, `name`, `purpose`, `duration`, `enabled`, `expires_at`, `vault_ref`, `vault_secret_keys`).

## Caller Pattern (Vault KV → Module)

```hcl
data "vault_kv_secret_v2" "cf_access_idp" {
  mount = "kv"
  name  = "iam/<env>/cloudflare-access/workforce"
}

module "zero_trust_access" {
  source = "./terraform-hcl-standard/modules/cloudflare-zero-trust-access-oidc"

  account_id         = var.account_id
  auth_domain        = var.auth_domain
  identity_providers = var.identity_providers
  service_tokens     = var.service_tokens
  applications       = var.applications

  identity_provider_credentials = {
    workforce-oidc = {
      client_id     = data.vault_kv_secret_v2.cf_access_idp.data["client_id"]
      client_secret = data.vault_kv_secret_v2.cf_access_idp.data["client_secret"]
    }
  }
}
```

## Offline Validation

```bash
# 1. Validate GitOps YAML declaration (offline, zero CF credentials)
python3 scripts/pipeline/cloudflare-zero-trust-access.py \
  --manifest /path/to/gitops/resources/<project>/<env>/cloudflare/zero-trust-access.yaml \
  --environment <env>

# 2. Format, validate, and run mock-provider Terraform tests
cd terraform-hcl-standard/modules/cloudflare-zero-trust-access-oidc
terraform fmt -check -recursive
terraform init -backend=false -input=false
terraform validate
terraform test
```

No live Cloudflare API calls or `apply` are performed by `terraform test`.
