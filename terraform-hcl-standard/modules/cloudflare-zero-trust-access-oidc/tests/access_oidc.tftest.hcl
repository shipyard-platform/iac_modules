# Offline contract tests using Terraform mock_provider (no Cloudflare credentials or apply).
mock_provider "cloudflare" {
  override_during = plan

  mock_resource "cloudflare_zero_trust_access_identity_provider" {
    defaults = {
      id = "11111111-1111-1111-1111-111111111111"
      config = {
        redirect_url = "https://team-test.cloudflareaccess.com/cdn-cgi/access/callback"
      }
    }
  }

  mock_resource "cloudflare_zero_trust_access_service_token" {
    defaults = {
      id            = "22222222-2222-2222-2222-222222222222"
      client_id     = "mock-client-id.access"
      client_secret = "mock-client-secret-value"
      expires_at    = "2028-01-01T00:00:00Z"
    }
  }

  mock_resource "cloudflare_zero_trust_access_policy" {
    defaults = {
      id = "33333333-3333-3333-3333-333333333333"
    }
  }

  mock_resource "cloudflare_zero_trust_access_application" {
    defaults = {
      id  = "44444444-4444-4444-4444-444444444444"
      aud = "mock-application-aud-tag"
    }
  }
}

variables {
  account_id  = "0123456789abcdef0123456789abcdef"
  auth_domain = "team-test.cloudflareaccess.com"

  identity_providers = {
    workforce-oidc = {
      name         = "workforce-oidc"
      issuer       = "https://idp.example.test"
      auth_url     = "https://idp.example.test/oauth/v2/authorize"
      token_url    = "https://idp.example.test/oauth/v2/token"
      certs_url    = "https://idp.example.test/oauth/v2/keys"
      callback_url = "https://team-test.cloudflareaccess.com/cdn-cgi/access/callback"
      pkce_enabled = true
      scopes       = ["openid", "profile", "email"]
      claims       = ["email", "roles"]
      vault_ref    = "kv/data/iam/test/cloudflare-access/workforce"
    }
  }

  identity_provider_credentials = {
    workforce-oidc = {
      client_id     = "oidc-client-id-from-vault"
      client_secret = "oidc-client-secret-from-vault"
    }
  }

  service_tokens = {
    gateway-workload = {
      name      = "gateway-workload"
      purpose   = "workload"
      duration  = "8760h"
      vault_ref = "kv/data/test/gateway/cf-access"
    }
  }

  applications = {
    gateway-app = {
      name             = "gateway-app"
      type             = "self_hosted"
      domain           = "gw.example.test"
      session_duration = "12h"
      allowed_idps     = ["workforce-oidc"]
      policies = [
        {
          name       = "allow-workforce-oidc"
          decision   = "allow"
          precedence = 1
          include = {
            email_domains = ["example.test"]
            oidc_claims = [
              {
                identity_provider = "workforce-oidc"
                claim_name        = "roles"
                claim_value       = "platform:admin"
              }
            ]
          }
        },
        {
          name       = "allow-gateway-service-token"
          decision   = "non_identity"
          precedence = 2
          include = {
            service_tokens = ["gateway-workload"]
          }
        }
      ]
    }
  }
}

run "valid_oidc_access_stack" {
  command = plan

  assert {
    condition     = cloudflare_zero_trust_access_identity_provider.oidc["workforce-oidc"].type == "oidc"
    error_message = "Identity provider must use Generic OIDC type."
  }

  assert {
    condition     = cloudflare_zero_trust_access_identity_provider.oidc["workforce-oidc"].config.pkce_enabled == true
    error_message = "PKCE must be enabled by default for Generic OIDC."
  }

  assert {
    condition     = contains(cloudflare_zero_trust_access_identity_provider.oidc["workforce-oidc"].config.scopes, "openid")
    error_message = "Generic OIDC scopes must include openid."
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_policy.this) == 2
    error_message = "Expected two reusable Access policies."
  }

  assert {
    condition     = cloudflare_zero_trust_access_policy.this["gateway-app:allow-gateway-service-token"].decision == "non_identity"
    error_message = "Service token policy must use non_identity decision."
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_policy.this["gateway-app:allow-gateway-service-token"].include) == 1
    error_message = "Service token policy must include exactly one token selector."
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.self_hosted["gateway-app"].type == "self_hosted"
    error_message = "Application must be self_hosted."
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_application.self_hosted["gateway-app"].policies) == 2
    error_message = "Application must link both reusable policies."
  }

  assert {
    condition     = !contains(keys(output.service_tokens["gateway-workload"]), "client_secret") && !contains(keys(output.service_tokens["gateway-workload"]), "client_id")
    error_message = "Non-sensitive service_tokens output must never leak client_id or client_secret."
  }

  assert {
    condition     = output.service_tokens["gateway-workload"].vault_ref == "kv/data/test/gateway/cf-access"
    error_message = "Non-sensitive service_tokens output must preserve Vault KV path metadata."
  }
}

run "cloudflared_cli_sso_app_options" {
  command = plan
  variables {
    applications = {
      cli-app = {
        name                      = "cli-app"
        type                      = "self_hosted"
        domain                    = "cli.example.test"
        session_duration          = "8h"
        allowed_idps              = ["workforce-oidc"]
        auto_redirect_to_identity = true
        app_launcher_visible      = false
        service_auth_401_redirect = false
        policies = [
          {
            name       = "allow-cli-workforce"
            decision   = "allow"
            precedence = 1
            include    = { email_domains = ["example.test"] }
          }
        ]
      }
    }
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.self_hosted["cli-app"].session_duration == "8h"
    error_message = "Application session_duration must propagate for cloudflared CLI token lifetime."
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.self_hosted["cli-app"].auto_redirect_to_identity == true
    error_message = "auto_redirect_to_identity must be enabled for seamless cloudflared access login."
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.self_hosted["cli-app"].app_launcher_visible == false
    error_message = "app_launcher_visible must propagate cleanly."
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.self_hosted["cli-app"].service_auth_401_redirect == false
    error_message = "service_auth_401_redirect must propagate cleanly."
  }
}

run "reject_auto_redirect_with_multiple_idps" {
  command = plan
  variables {
    identity_providers = {
      workforce-oidc = {
        name      = "workforce-oidc"
        issuer    = "https://idp1.example.test"
        auth_url  = "https://idp1.example.test/oauth/v2/authorize"
        token_url = "https://idp1.example.test/oauth/v2/token"
        certs_url = "https://idp1.example.test/oauth/v2/keys"
        vault_ref = "kv/data/iam/test/cloudflare-access/workforce-1"
      }
      backup-oidc = {
        name      = "backup-oidc"
        issuer    = "https://idp2.example.test"
        auth_url  = "https://idp2.example.test/oauth/v2/authorize"
        token_url = "https://idp2.example.test/oauth/v2/token"
        certs_url = "https://idp2.example.test/oauth/v2/keys"
        vault_ref = "kv/data/iam/test/cloudflare-access/workforce-2"
      }
    }
    identity_provider_credentials = {
      workforce-oidc = { client_id = "id-1", client_secret = "secret-1" }
      backup-oidc    = { client_id = "id-2", client_secret = "secret-2" }
    }
    applications = {
      cli-app = {
        name                      = "cli-app"
        type                      = "self_hosted"
        domain                    = "cli.example.test"
        allowed_idps              = ["workforce-oidc", "backup-oidc"]
        auto_redirect_to_identity = true
        policies = [
          {
            name       = "allow-cli-workforce"
            decision   = "allow"
            precedence = 1
            include    = { email_domains = ["example.test"] }
          }
        ]
      }
    }
  }
  expect_failures = [var.applications]
}

run "reject_bad_account_id" {
  command = plan
  variables {
    account_id = "not-a-hex-account-id"
  }
  expect_failures = [var.account_id]
}

run "reject_bad_auth_domain" {
  command = plan
  variables {
    auth_domain = "login.example.test"
  }
  expect_failures = [var.auth_domain]
}

run "reject_http_oidc_endpoint" {
  command = plan
  variables {
    identity_providers = {
      workforce-oidc = {
        name      = "workforce-oidc"
        issuer    = "https://idp.example.test"
        auth_url  = "http://idp.example.test/oauth/v2/authorize"
        token_url = "https://idp.example.test/oauth/v2/token"
        certs_url = "https://idp.example.test/oauth/v2/keys"
        vault_ref = "kv/data/iam/test/cloudflare-access/workforce"
      }
    }
  }
  expect_failures = [var.identity_providers]
}

run "reject_callback_url_mismatch" {
  command = plan
  variables {
    identity_providers = {
      workforce-oidc = {
        name         = "workforce-oidc"
        issuer       = "https://idp.example.test"
        auth_url     = "https://idp.example.test/oauth/v2/authorize"
        token_url    = "https://idp.example.test/oauth/v2/token"
        certs_url    = "https://idp.example.test/oauth/v2/keys"
        callback_url = "https://other-team.cloudflareaccess.com/cdn-cgi/access/callback"
        vault_ref    = "kv/data/iam/test/cloudflare-access/workforce"
      }
    }
  }
  expect_failures = [var.identity_providers]
}

run "reject_missing_idp_credentials" {
  command = plan
  variables {
    identity_provider_credentials = {}
  }
  expect_failures = [var.identity_provider_credentials]
}

run "reject_non_vault_ref_service_token" {
  command = plan
  variables {
    service_tokens = {
      gateway-workload = {
        name      = "gateway-workload"
        vault_ref = "plaintext/secret"
      }
    }
  }
  expect_failures = [var.service_tokens]
}

run "reject_non_identity_without_service_token" {
  command = plan
  variables {
    applications = {
      gateway-app = {
        name         = "gateway-app"
        type         = "self_hosted"
        domain       = "gw.example.test"
        allowed_idps = ["workforce-oidc"]
        policies = [
          {
            name       = "bad-non-identity"
            decision   = "non_identity"
            precedence = 1
            include = {
              email_domains = ["example.test"]
            }
          }
        ]
      }
    }
  }
  expect_failures = [var.applications]
}

run "reject_unknown_service_token_reference" {
  command = plan
  variables {
    applications = {
      gateway-app = {
        name         = "gateway-app"
        type         = "self_hosted"
        domain       = "gw.example.test"
        allowed_idps = ["workforce-oidc"]
        policies = [
          {
            name       = "missing-token-ref"
            decision   = "non_identity"
            precedence = 1
            include = {
              service_tokens = ["does-not-exist"]
            }
          }
        ]
      }
    }
  }
  expect_failures = [var.applications]
}

run "reject_duplicate_policy_names_across_apps" {
  command = plan
  variables {
    applications = {
      app-a = {
        name         = "app-a"
        type         = "self_hosted"
        domain       = "a.example.test"
        allowed_idps = ["workforce-oidc"]
        policies = [
          {
            name       = "shared-policy-name"
            decision   = "allow"
            precedence = 1
            include    = { email_domains = ["example.test"] }
          }
        ]
      }
      app-b = {
        name         = "app-b"
        type         = "self_hosted"
        domain       = "b.example.test"
        allowed_idps = ["workforce-oidc"]
        policies = [
          {
            name       = "shared-policy-name"
            decision   = "allow"
            precedence = 1
            include    = { email_domains = ["example.test"] }
          }
        ]
      }
    }
  }
  expect_failures = [var.applications]
}
