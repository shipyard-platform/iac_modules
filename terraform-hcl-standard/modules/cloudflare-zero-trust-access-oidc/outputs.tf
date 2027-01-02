output "identity_providers" {
  description = "Non-sensitive metadata for created Cloudflare Zero Trust Generic OIDC Identity Providers."
  value = {
    for key, idp in cloudflare_zero_trust_access_identity_provider.oidc : key => {
      id                = idp.id
      name              = idp.name
      type              = idp.type
      issuer            = var.identity_providers[key].issuer
      callback_url      = idp.config.redirect_url
      pkce_enabled      = var.identity_providers[key].pkce_enabled
      scopes            = var.identity_providers[key].scopes
      claims            = var.identity_providers[key].claims
      vault_ref         = var.identity_providers[key].vault_ref
      vault_secret_keys = var.identity_providers[key].vault_secret_keys
    }
  }
}

output "applications" {
  description = "Non-sensitive metadata for created Cloudflare Zero Trust self-hosted Access Applications."
  value = {
    for key, app in cloudflare_zero_trust_access_application.self_hosted : key => {
      id               = app.id
      aud              = app.aud
      name             = app.name
      type             = app.type
      domain           = app.domain
      session_duration = app.session_duration
      allowed_idps     = app.allowed_idps
      policy_ids       = [for p in var.applications[key].policies : cloudflare_zero_trust_access_policy.this["${key}:${p.name}"].id]
    }
  }
}

output "policies" {
  description = "Non-sensitive metadata for created Cloudflare Zero Trust reusable Access Policies."
  value = {
    for key, policy in cloudflare_zero_trust_access_policy.this : key => {
      id       = policy.id
      name     = policy.name
      decision = policy.decision
      app_key  = local.policies[key].app_key
    }
  }
}

output "service_tokens" {
  description = "Non-sensitive metadata for created Cloudflare Zero Trust Access Service Tokens. Contains zero client_id or client_secret values."
  value = {
    for key, tok in cloudflare_zero_trust_access_service_token.this : key => {
      id                = tok.id
      name              = tok.name
      purpose           = var.service_tokens[key].purpose
      duration          = tok.duration
      enabled           = tok.enabled
      expires_at        = tok.expires_at
      vault_ref         = var.service_tokens[key].vault_ref
      vault_secret_keys = var.service_tokens[key].vault_secret_keys
    }
  }
}

output "service_token_credentials" {
  description = "Sensitive Access Service Token credentials to be persisted exclusively into each token's declared Vault KV path. Marked sensitive because cloudflare v5 provider does not mark client_secret sensitive in schema."
  sensitive   = true
  value = {
    for key, tok in cloudflare_zero_trust_access_service_token.this : key => {
      client_id         = sensitive(tok.client_id)
      client_secret     = sensitive(tok.client_secret)
      expires_at        = tok.expires_at
      vault_ref         = var.service_tokens[key].vault_ref
      vault_secret_keys = var.service_tokens[key].vault_secret_keys
    }
  }
}
