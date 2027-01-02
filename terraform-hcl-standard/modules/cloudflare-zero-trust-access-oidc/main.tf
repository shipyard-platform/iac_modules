locals {
  policy_entries = flatten([
    for app_key, app in var.applications : [
      for policy in app.policies : {
        key     = "${app_key}:${policy.name}"
        app_key = app_key
        policy  = policy
      }
    ]
  ])

  policies = {
    for entry in local.policy_entries : entry.key => entry
  }

  # Build Cloudflare v5 nested policy rule lists cleanly from typed selector objects.
  policy_rules = {
    for key, entry in local.policies : key => {
      include = concat(
        [for domain in entry.policy.include.email_domains : { email_domain = { domain = domain } }],
        [for email in entry.policy.include.emails : { email = { email = email } }],
        [for tok in entry.policy.include.service_tokens : { service_token = { token_id = cloudflare_zero_trust_access_service_token.this[tok].id } }],
        entry.policy.include.any_valid_service_token ? [{ any_valid_service_token = {} }] : [],
        [for group_id in entry.policy.include.groups : { group = { id = group_id } }],
        [for idp_key in entry.policy.include.login_methods : { login_method = { id = cloudflare_zero_trust_access_identity_provider.oidc[idp_key].id } }],
        [for claim in entry.policy.include.oidc_claims : {
          oidc = {
            identity_provider_id = cloudflare_zero_trust_access_identity_provider.oidc[claim.identity_provider].id
            claim_name           = claim.claim_name
            claim_value          = claim.claim_value
          }
        }],
      )
      require = entry.policy.require == null ? null : concat(
        [for domain in entry.policy.require.email_domains : { email_domain = { domain = domain } }],
        [for email in entry.policy.require.emails : { email = { email = email } }],
        [for tok in entry.policy.require.service_tokens : { service_token = { token_id = cloudflare_zero_trust_access_service_token.this[tok].id } }],
        entry.policy.require.any_valid_service_token ? [{ any_valid_service_token = {} }] : [],
        [for group_id in entry.policy.require.groups : { group = { id = group_id } }],
        [for idp_key in entry.policy.require.login_methods : { login_method = { id = cloudflare_zero_trust_access_identity_provider.oidc[idp_key].id } }],
        [for claim in entry.policy.require.oidc_claims : {
          oidc = {
            identity_provider_id = cloudflare_zero_trust_access_identity_provider.oidc[claim.identity_provider].id
            claim_name           = claim.claim_name
            claim_value          = claim.claim_value
          }
        }],
      )
      exclude = entry.policy.exclude == null ? null : concat(
        [for domain in entry.policy.exclude.email_domains : { email_domain = { domain = domain } }],
        [for email in entry.policy.exclude.emails : { email = { email = email } }],
        [for tok in entry.policy.exclude.service_tokens : { service_token = { token_id = cloudflare_zero_trust_access_service_token.this[tok].id } }],
        entry.policy.exclude.any_valid_service_token ? [{ any_valid_service_token = {} }] : [],
        [for group_id in entry.policy.exclude.groups : { group = { id = group_id } }],
        [for idp_key in entry.policy.exclude.login_methods : { login_method = { id = cloudflare_zero_trust_access_identity_provider.oidc[idp_key].id } }],
        [for claim in entry.policy.exclude.oidc_claims : {
          oidc = {
            identity_provider_id = cloudflare_zero_trust_access_identity_provider.oidc[claim.identity_provider].id
            claim_name           = claim.claim_name
            claim_value          = claim.claim_value
          }
        }],
      )
    }
  }
}

resource "cloudflare_zero_trust_access_identity_provider" "oidc" {
  for_each = var.identity_providers

  account_id = var.account_id
  name       = each.value.name
  type       = "oidc"

  config = {
    auth_url      = each.value.auth_url
    token_url     = each.value.token_url
    certs_url     = each.value.certs_url
    client_id     = var.identity_provider_credentials[each.key].client_id
    client_secret = var.identity_provider_credentials[each.key].client_secret
    pkce_enabled  = each.value.pkce_enabled
    scopes        = each.value.scopes
    claims        = length(each.value.claims) > 0 ? each.value.claims : null
  }
}

resource "cloudflare_zero_trust_access_service_token" "this" {
  for_each = var.service_tokens

  account_id = var.account_id
  name       = each.value.name
  duration   = each.value.duration
  enabled    = each.value.enabled
  tags       = length(each.value.tags) > 0 ? each.value.tags : null
}

resource "cloudflare_zero_trust_access_policy" "this" {
  for_each = local.policies

  account_id = var.account_id
  name       = each.value.policy.name
  decision   = each.value.policy.decision
  include    = local.policy_rules[each.key].include
  require    = local.policy_rules[each.key].require != null && length(local.policy_rules[each.key].require) > 0 ? local.policy_rules[each.key].require : null
  exclude    = local.policy_rules[each.key].exclude != null && length(local.policy_rules[each.key].exclude) > 0 ? local.policy_rules[each.key].exclude : null
}

resource "cloudflare_zero_trust_access_application" "self_hosted" {
  for_each = var.applications

  account_id                = var.account_id
  name                      = each.value.name
  type                      = each.value.type
  domain                    = each.value.domain
  session_duration          = each.value.session_duration
  allowed_idps              = [for idp_key in each.value.allowed_idps : cloudflare_zero_trust_access_identity_provider.oidc[idp_key].id]
  auto_redirect_to_identity = each.value.auto_redirect_to_identity
  app_launcher_visible      = each.value.app_launcher_visible
  service_auth_401_redirect = each.value.service_auth_401_redirect
  tags                      = length(each.value.tags) > 0 ? each.value.tags : null

  policies = [
    for p in each.value.policies : {
      id         = cloudflare_zero_trust_access_policy.this["${each.key}:${p.name}"].id
      precedence = p.precedence
    }
  ]
}
