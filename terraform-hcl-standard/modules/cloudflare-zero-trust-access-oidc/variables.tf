variable "account_id" {
  description = "Cloudflare account ID (32-character lowercase hex) owning the Zero Trust Access resources."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.account_id))
    error_message = "account_id must be a 32-character lowercase hexadecimal Cloudflare account ID."
  }
}

variable "auth_domain" {
  description = "Cloudflare Zero Trust team auth domain (for example, <team>.cloudflareaccess.com). No default is allowed."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]*\\.cloudflareaccess\\.com$", var.auth_domain))
    error_message = "auth_domain must be a valid *.cloudflareaccess.com hostname."
  }
}

variable "identity_providers" {
  description = "Non-sensitive Generic OIDC Identity Provider declarations keyed by logical name (from GitOps YAML). Secrets are supplied separately via identity_provider_credentials."
  type = map(object({
    name              = string
    issuer            = string
    auth_url          = string
    token_url         = string
    certs_url         = string
    callback_url      = optional(string)
    pkce_enabled      = optional(bool, true)
    scopes            = optional(list(string), ["openid", "profile", "email"])
    claims            = optional(list(string), [])
    vault_ref         = string
    vault_secret_keys = optional(map(string), { client_id = "client_id", client_secret = "client_secret" })
  }))

  validation {
    condition     = length(var.identity_providers) > 0
    error_message = "At least one Generic OIDC identity provider must be declared."
  }

  validation {
    condition = alltrue([
      for _, idp in var.identity_providers : (
        trimspace(idp.name) != "" &&
        can(regex("^https://[^/]+(/.*)?$", idp.issuer)) &&
        can(regex("^https://[^/]+/.+$", idp.auth_url)) &&
        can(regex("^https://[^/]+/.+$", idp.token_url)) &&
        can(regex("^https://[^/]+/.+$", idp.certs_url)) &&
        (idp.callback_url == null || idp.callback_url == "https://${var.auth_domain}/cdn-cgi/access/callback") &&
        contains(idp.scopes, "openid") &&
        can(regex("^kv/data/.+$", idp.vault_ref))
      )
    ])
    error_message = "Every identity provider must define non-empty name, HTTPS issuer/auth_url/token_url/certs_url, callback_url matching https://<auth_domain>/cdn-cgi/access/callback (when set), openid scope, and a kv/data/... vault_ref."
  }
}

variable "identity_provider_credentials" {
  description = "Sensitive OIDC client credentials keyed by logical IdP name matching var.identity_providers. Populate exclusively from Vault KV (e.g., data.vault_kv_secret_v2) or ephemeral TF_VAR injection; never commit values."
  type = map(object({
    client_id     = string
    client_secret = string
  }))
  sensitive = true

  validation {
    condition = alltrue([
      for idp_key in keys(var.identity_providers) : (
        contains(keys(var.identity_provider_credentials), idp_key) &&
        trimspace(var.identity_provider_credentials[idp_key].client_id) != "" &&
        trimspace(var.identity_provider_credentials[idp_key].client_secret) != ""
      )
    ])
    error_message = "identity_provider_credentials must supply non-empty client_id and client_secret for every key in identity_providers."
  }
}

variable "service_tokens" {
  description = "Cloudflare Zero Trust Access Service Tokens for workload/CI machine authentication, keyed by logical name."
  type = map(object({
    name              = string
    purpose           = optional(string, "workload")
    duration          = optional(string, "8760h")
    enabled           = optional(bool, true)
    tags              = optional(map(string), {})
    vault_ref         = string
    vault_secret_keys = optional(map(string), { client_id = "CF_ACCESS_CLIENT_ID", client_secret = "CF_ACCESS_CLIENT_SECRET" })
  }))
  default = {}

  validation {
    condition = alltrue([
      for _, tok in var.service_tokens : (
        trimspace(tok.name) != "" &&
        (tok.duration == "forever" || can(regex("^([0-9]+(ns|us|µs|ms|s|m|h))+$", tok.duration))) &&
        can(regex("^kv/data/.+$", tok.vault_ref))
      )
    ])
    error_message = "Every service token must define a non-empty name, a valid duration (e.g. 8760h, 720h, or forever), and a kv/data/... vault_ref."
  }
}

variable "applications" {
  description = "Cloudflare Zero Trust Access self-hosted applications and reusable policies, keyed by logical app name."
  type = map(object({
    name                      = string
    type                      = optional(string, "self_hosted")
    domain                    = string
    session_duration          = optional(string, "12h")
    allowed_idps              = list(string)
    auto_redirect_to_identity = optional(bool, false)
    app_launcher_visible      = optional(bool, true)
    service_auth_401_redirect = optional(bool, false)
    tags                      = optional(set(string), [])
    policies = list(object({
      name       = string
      decision   = string
      precedence = number
      include = object({
        email_domains           = optional(list(string), [])
        emails                  = optional(list(string), [])
        service_tokens          = optional(list(string), [])
        any_valid_service_token = optional(bool, false)
        groups                  = optional(list(string), [])
        login_methods           = optional(list(string), [])
        oidc_claims = optional(list(object({
          identity_provider = string
          claim_name        = string
          claim_value       = string
        })), [])
      })
      require = optional(object({
        email_domains           = optional(list(string), [])
        emails                  = optional(list(string), [])
        service_tokens          = optional(list(string), [])
        any_valid_service_token = optional(bool, false)
        groups                  = optional(list(string), [])
        login_methods           = optional(list(string), [])
        oidc_claims = optional(list(object({
          identity_provider = string
          claim_name        = string
          claim_value       = string
        })), [])
      }))
      exclude = optional(object({
        email_domains           = optional(list(string), [])
        emails                  = optional(list(string), [])
        service_tokens          = optional(list(string), [])
        any_valid_service_token = optional(bool, false)
        groups                  = optional(list(string), [])
        login_methods           = optional(list(string), [])
        oidc_claims = optional(list(object({
          identity_provider = string
          claim_name        = string
          claim_value       = string
        })), [])
      }))
    }))
  }))
  default = {}

  validation {
    condition = alltrue([
      for _, app in var.applications : (
        trimspace(app.name) != "" &&
        app.type == "self_hosted" &&
        can(regex("^[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}(/.*)?$", app.domain)) &&
        can(regex("^([0-9]+(ns|us|µs|ms|s|m|h))+$", app.session_duration)) &&
        length(app.allowed_idps) > 0 &&
        alltrue([for idp_key in app.allowed_idps : contains(keys(var.identity_providers), idp_key)]) &&
        length(app.policies) > 0 &&
        length(distinct([for p in app.policies : p.precedence])) == length(app.policies) &&
        alltrue([for p in app.policies : p.precedence >= 1 && floor(p.precedence) == p.precedence]) &&
        (!app.auto_redirect_to_identity || length(app.allowed_idps) == 1)
      )
    ])
    error_message = "Every application must be type=self_hosted, have a valid domain and session_duration, reference declared allowed_idps, define policies with unique positive integer precedences, and set auto_redirect_to_identity=true only when allowed_idps has exactly one IdP."
  }

  validation {
    condition = length(distinct(flatten([
      for _, app in var.applications : [for p in app.policies : p.name]
      ]))) == length(flatten([
      for _, app in var.applications : [for p in app.policies : p.name]
    ]))
    error_message = "Policy names must be globally unique across all applications because Cloudflare v5 reusable Access policies are account-scoped."
  }

  validation {
    condition = alltrue(flatten([
      for _, app in var.applications : [
        for p in app.policies : (
          trimspace(p.name) != "" &&
          contains(["allow", "deny", "non_identity", "bypass"], p.decision) &&
          (
            length(p.include.email_domains) +
            length(p.include.emails) +
            length(p.include.service_tokens) +
            (p.include.any_valid_service_token ? 1 : 0) +
            length(p.include.groups) +
            length(p.include.login_methods) +
            length(p.include.oidc_claims)
          ) > 0 &&
          alltrue([for t in p.include.service_tokens : contains(keys(var.service_tokens), t)]) &&
          alltrue([for m in p.include.login_methods : contains(keys(var.identity_providers), m)]) &&
          alltrue([for c in p.include.oidc_claims : contains(keys(var.identity_providers), c.identity_provider) && trimspace(c.claim_name) != "" && trimspace(c.claim_value) != ""]) &&
          (p.require == null || (
            alltrue([for t in p.require.service_tokens : contains(keys(var.service_tokens), t)]) &&
            alltrue([for m in p.require.login_methods : contains(keys(var.identity_providers), m)]) &&
            alltrue([for c in p.require.oidc_claims : contains(keys(var.identity_providers), c.identity_provider) && trimspace(c.claim_name) != "" && trimspace(c.claim_value) != ""])
          )) &&
          (p.exclude == null || (
            alltrue([for t in p.exclude.service_tokens : contains(keys(var.service_tokens), t)]) &&
            alltrue([for m in p.exclude.login_methods : contains(keys(var.identity_providers), m)]) &&
            alltrue([for c in p.exclude.oidc_claims : contains(keys(var.identity_providers), c.identity_provider) && trimspace(c.claim_name) != "" && trimspace(c.claim_value) != ""])
          )) &&
          (
            p.decision != "non_identity" ||
            (length(p.include.service_tokens) > 0 || p.include.any_valid_service_token)
          )
        )
      ]
    ]))
    error_message = "Every policy must use a valid decision (allow, deny, non_identity, bypass), at least one explicit include rule, valid service_tokens/identity_providers references, and non_identity policies must match service tokens."
  }
}
