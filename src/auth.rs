// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:CLI
// SPDX-License-Identifier: Apache-2.0

//! Device flow authentication - OAuth 2.0 Device Authorization Grant (RFC 8628).

use std::fs;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{credentials_path, sentin8_auth_url, Sentin8Config};
/// Build a TLS-verified HTTPS client against the platform CA (never
/// `danger_accept_invalid_certs` - the platform TLS rule; the Acme
/// Root CA is the trust anchor and lives in the OS trust store or the
/// derived acme data dir). Falls back to the default client when the CA
/// file cannot be read (the OS store still verifies platform leaves in
/// a provisioned environment).
pub fn verified_https_client() -> reqwest::Client {
    let builder = reqwest::Client::builder();
    // The published platform chain copy (`{secrets}/acme-ca/root-ca.crt`,
    // root + intermediate) - the PUBLIC, mode-agnostic trust anchor
    // `make infra-tls` republishes from the active family.
    // The legacy `{acme_dir}/ca/root-ca.crt` path is dead since 
    // moved the CA stores to per-mode dirs.
    //
    // `try_platform_ca_path()` only reports an OPERATOR-SET env override;
    // it does not fall back to the published file. Relying on it alone
    // left the client with no anchor on a dev host (the OS store does not
    // carry the platform root), so every call died with a TLS
    // `HandshakeFailure` while `curl --cacert` against the same host
    // worked - the exact divergence this fallback removes.
    let ca_path = std::env::var("SENTIN8_TLS_CA_PEM")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(sentin8::auth::m2m::try_platform_ca_path)
        .or_else(published_platform_ca_path)
        .filter(|p| fs::read(p).is_ok());
    let builder = match ca_path.map(|path| fs::read(&path)) {
        Some(Ok(pem)) => match reqwest::Certificate::from_pem(&pem) {
            Ok(cert) => builder.add_root_certificate(cert),
            Err(_) => builder,
        },
        _ => builder,
    };
    builder.build().unwrap_or_default()
}

/// The published platform CA chain the fleet's secrets tree carries
/// (`{SENTIN8_SECRETS_DIR}/acme-ca/root-ca.crt`, root + intermediate).
///
/// Returned only when the file exists; `None` leaves the client on the OS
/// trust store (a packaged host that installed the root).
fn published_platform_ca_path() -> Option<String> {
    let candidate = format!(
        "{}/acme-ca/root-ca.crt",
        sentin8::config::secrets_dir()
    );
    if fs::read(&candidate).is_ok() {
        return Some(candidate);
    }
    None
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub sentin8_auth_url: String,
    pub user: Option<UserInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub email: Option<String>,
    pub subject_id: String,
    pub scopes: Vec<String>,
    pub org_id: Option<String>,
    pub env_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeviceAuthResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: u64,
}

#[derive(Debug, Serialize)]
struct DeviceAuthRequest {
    client_id: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeviceTokenRequest {
    grant_type: String,
    device_code: String,
    client_id: String,
}

/// Password grant request (RFC 6749 4.3). Used for non-interactive
/// operator sign-in - CI, rig seeding, and scripted runs where the device
/// flow's browser approval cannot happen. The bootstrap admin keeps the
/// SQL-seed credential (`a@m.n` / `pass`) until the operator rotates it
/// (`db finalize`), so this is the supported automation path, not a
/// backdoor.
#[derive(Debug, Serialize)]
struct PasswordTokenRequest {
    grant_type: String,
    username: String,
    password: String,
    client_id: String,
    scope: String,
}

/// Non-interactive sign-in via the RFC 6749 password grant.
///
/// The device flow requires a human to approve in a browser, which makes
/// every scripted path (rig seeding, CI, a re-seed after a fleet reset)
/// manual. The bootstrap operator identity keeps an SQL-seed credential
/// until `db finalize` rotates it, so this grant IS the documented
/// automation path - not an elevated backdoor: it yields exactly the
/// scopes the same user would get from the device flow.
pub async fn signin_password(
    sentin8_auth_url_override: Option<&str>,
    client_id: &str,
    scope: &str,
    username: &str,
    password: &str,
) -> anyhow::Result<()> {
    let sentin8_auth_url = sentin8_auth_url_override
        .map(String::from)
        .unwrap_or_else(sentin8_auth_url);
    println!("Authenticating against {sentin8_auth_url} (password grant)");

    // Merge the discovered command scopes exactly as the device flow does,
    // so a token minted here can drive the same admin APIs.
    let discovered_scopes = discover_command_scopes().await;
    let full_scope = if discovered_scopes.is_empty() {
        scope.to_string()
    } else {
        format!("{scope} {discovered_scopes}")
    };

    let token_url = format!("{sentin8_auth_url}/oauth/token");
    let resp = verified_https_client()
        .post(&token_url)
        .form(&PasswordTokenRequest {
            grant_type: "password".into(),
            username: username.into(),
            password: password.into(),
            client_id: client_id.into(),
            scope: full_scope,
        })
        .send()
        .await?;

    let status = resp.status();
    let raw = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!(
            "password grant failed (HTTP {status}): {}",
            raw.chars().take(500).collect::<String>()
        );
    }
    let token: TokenResponse = serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "password grant: non-JSON response ({e}); body: {}",
            raw.chars().take(500).collect::<String>()
        )
    })?;
    let expires_at = chrono::Utc::now() + chrono::Duration::seconds(token.expires_in as i64);
    let access_token = token.access_token.clone();
    let creds = Credentials {
        access_token: token.access_token,
        refresh_token: token.refresh_token.unwrap_or_default(),
        token_type: token.token_type,
        expires_at,
        sentin8_auth_url: sentin8_auth_url.clone(),
        user: decode_user_info(&access_token),
    };
    save_credentials(&creds)?;
    // Keep the config in step with the domain we just authenticated
    // against: a stale `sentin8_auth_url` there sends every later refresh
    // to the previous fleet's domain (the exact failure a domain switch
    // produces, and this is what repairs it). Best-effort - a successful
    // sign-in must not fail on an unwritable config.
    let _ = crate::config::set("sentin8_auth_url", &sentin8_auth_url);
    println!("✓ Signed in");
    if let Some(email) = &creds.user.as_ref().and_then(|u| u.email.as_ref()) {
        println!("  User: {email}");
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: u64,
    #[serde(default)]
    #[allow(dead_code)]
    scope: Option<String>,
}

#[derive(Debug, Serialize)]
struct RefreshTokenRequest {
    grant_type: String,
    refresh_token: String,
    client_id: String,
}

/// Initiate the device flow sign-in.
pub async fn signin(
    sentin8_auth_url_override: Option<&str>,
    client_id: &str,
    scope: &str,
) -> anyhow::Result<()> {
    let sentin8_auth_url = sentin8_auth_url_override
        .map(String::from)
        .unwrap_or_else(sentin8_auth_url);
    println!("Authenticating against {sentin8_auth_url}");

    // Discover all available command scopes from the database so the token
    // has the right scopes for every service's admin API. The requested
    // scope is merged with the user's role scopes by the auth server.
    let discovered_scopes = discover_command_scopes().await;
    let full_scope = if discovered_scopes.is_empty() {
        scope.to_string()
    } else {
        format!("{scope} {discovered_scopes}")
    };
    if !discovered_scopes.is_empty() {
        println!("  Requesting scopes: {full_scope}");
    }

    // Step 1: Request device code (platform-CA-verified transport).
    let resp = verified_https_client()
        .post(format!("{sentin8_auth_url}/oauth/device"))
        .form(&DeviceAuthRequest {
            client_id: client_id.into(),
            scope: full_scope,
            audience: Some("sentin8".into()),
        })
        .send()
        .await?;

    if !resp.status().is_success() {
        anyhow::bail!("device authorization failed: HTTP {}", resp.status());
    }

    let device: DeviceAuthResponse = resp.json().await?;
    let display_url = device
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&device.verification_uri);

    println!("\n╔══════════════════════════════════════════════════╗");
    println!("║  Visit: {display_url}");
    println!("║  Enter code: {}", device.user_code);
    println!("╚══════════════════════════════════════════════════╝");
    println!(
        "\nWaiting for approval (polling every {}s, expires in {}s)...",
        device.interval, device.expires_in
    );

    // Step 2: Poll for token.
    let poll_interval = Duration::from_secs(device.interval);
    let deadline = std::time::Instant::now() + Duration::from_secs(device.expires_in);
    let http = reqwest::Client::new();
    let token_url = format!("{sentin8_auth_url}/oauth/token");

    loop {
        if std::time::Instant::now() > deadline {
            anyhow::bail!("device code expired");
        }
        tokio::time::sleep(poll_interval).await;

        let resp = http
            .post(&token_url)
            .form(&DeviceTokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
                device_code: device.device_code.clone(),
                client_id: client_id.into(),
            })
            .send()
            .await?;

        let status = resp.status();
        // Read the body as TEXT first: a non-JSON answer (an ingress HTML
        // error page, a 421/502 from the proxy) previously failed inside
        // `resp.json()` with a bare serde error ("expected value at line 1
        // column 1"), which names neither the status nor the actual body -
        // the failure looked like a parser bug rather than a transport or
        // policy refusal. Report status + body verbatim instead.
        let raw = resp.text().await?;
        let body: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            anyhow::anyhow!(
                "device token poll: non-JSON response (HTTP {status}): {e}; body: {}",
                raw.chars().take(500).collect::<String>()
            )
        })?;
        if status.is_success() {
            let token: TokenResponse = serde_json::from_value(body)?;
            let expires_at =
                chrono::Utc::now() + chrono::Duration::seconds(token.expires_in as i64);
            let access_token = token.access_token.clone();
            let creds = Credentials {
                access_token: token.access_token,
                refresh_token: token.refresh_token.unwrap_or_default(),
                token_type: token.token_type,
                expires_at,
                sentin8_auth_url: sentin8_auth_url.clone(),
                user: decode_user_info(&access_token),
            };
            save_credentials(&creds)?;
            println!("\n✓ Signed in");
            if let Some(email) = &creds.user.as_ref().and_then(|u| u.email.as_ref()) {
                println!("  User: {email}");
            }
            return Ok(());
        }

        // Check for pending vs error.
        let error = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
        match error {
            "authorization_pending" | "slow_down" => continue,
            "expired_token" => anyhow::bail!("device code expired"),
            "access_denied" => anyhow::bail!("access denied by user"),
            _ => anyhow::bail!("token error: {}", body),
        }
    }
}

/// Sign up a new user via `POST /v1/sign-up`, then optionally initiate
/// device-flow sign-in so the user gets an OAuth token.
pub async fn signup(
    sentin8_auth_url_override: Option<&str>,
    email: &str,
    password: &str,
    first_name: Option<&str>,
    last_name: Option<&str>,
    auto_signin: bool,
) -> anyhow::Result<()> {
    let sentin8_auth_url = sentin8_auth_url_override
        .map(String::from)
        .unwrap_or_else(sentin8_auth_url);
    println!("Signing up against {sentin8_auth_url}");

    // Tenant resolution rides the auth URL's own hostname: a sign-up
    // against a tenant host (e.g. the OIDF rig's cert env
    // auth.cert.conformance-local.local.sentin8.dev) must provision the
    // user in THAT tenant, not the System env. The URL host IS the
    // x-sentin8-hostname the TLS layer would stamp on a browser visit.
    let hostname = reqwest::Url::parse(&sentin8_auth_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| crate::config::platform_url("sentin8:auth"));

    let client = verified_https_client();

    let body = serde_json::json!({
        "email": email,
        "password": password,
        "first_name": first_name,
        "last_name": last_name,
    });

    let resp = client
        .post(format!("{sentin8_auth_url}/v1/sign-up"))
        .header("content-type", "application/json")
        .header("x-sentin8-hostname", &hostname)
        .json(&body)
        .send()
        .await?;

    let status = resp.status();
    if status.is_success() {
        println!("✓ Account created: {email}");
    } else if status == reqwest::StatusCode::CONFLICT {
        anyhow::bail!("email already registered: {email}");
    } else {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("signup failed: HTTP {status}: {text}");
    }

    if auto_signin {
        println!("\nInitiating device-flow sign-in...");
        signin(
            Some(&sentin8_auth_url),
            "sentin8-cli",
            "openid profile email offline_access",
        )
        .await?;
    } else {
        println!("\nTo sign in, run: sentin8 signin");
    }

    Ok(())
}

/// Sign out - revoke token and clear credentials.
pub async fn signout() -> anyhow::Result<()> {
    let creds = load_credentials();
    if let Some(creds) = creds {
        // RFC 7009 requires an authenticated caller; `sentin8-cli` is a
        // public client (auth method `none`), so its client_id IS its
        // credential - without it the revoke answers 401 and the OP session
        // survives the sign-out. The refresh token is revoked first: it is
        // what carries the OP session (the session rows are revoked with
        // it), the access token is only denylisted.
        let client = reqwest::Client::new();
        for token in [creds.refresh_token.as_str(), creds.access_token.as_str()] {
            if token.is_empty() {
                continue;
            }
            let _ = client
                .post(format!("{}/oauth/revoke", creds.sentin8_auth_url))
                .form(&[("token", token), ("client_id", "sentin8-cli")])
                .send()
                .await;
        }
    }
    let path = credentials_path();
    let _ = fs::remove_file(&path);
    println!("✓ Signed out");
    Ok(())
}

/// Show current user, scopes, and expiry.
pub fn whoami() -> anyhow::Result<()> {
    let creds = load_credentials()
        .ok_or_else(|| anyhow::anyhow!("not signed in. Run 'sentin8 signin'."))?;
    if let Some(user) = &creds.user {
        if let Some(email) = &user.email {
            println!("User:    {email}");
        }
        println!("Subject: {}", user.subject_id);
        println!("Scopes:  {}", user.scopes.join(", "));
    } else {
        println!("User:    (token claims not decoded)");
    }
    println!(
        "Expires: {}",
        creds.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    let now = chrono::Utc::now();
    if creds.expires_at <= now {
        println!("Status:  EXPIRED - run 'sentin8 signin' or use a command to auto-refresh");
    } else {
        println!("Status:  active");
    }
    Ok(())
}

/// Load credentials, refreshing if expired. Returns the access token.
pub async fn get_valid_token() -> anyhow::Result<String> {
    let mut creds = load_credentials()
        .ok_or_else(|| anyhow::anyhow!("not signed in. Run 'sentin8 signin' to authenticate."))?;
    let now = chrono::Utc::now();
    if creds.expires_at <= now {
        // Try refresh.
        match refresh_token(&mut creds).await {
            Ok(()) => {}
            Err(e) => {
                anyhow::bail!("token expired and refresh failed: {e}. Run 'sentin8 signin'.");
            }
        }
    }
    Ok(creds.access_token)
}

/// Blocking variant of [`get_valid_token`] for call sites that cannot await
/// (reqwest `RequestBuilder` middleware-style wrapping). Uses
/// `block_in_place` inside the multi-threaded tokio runtime; on a
/// current-thread runtime it reads cached credentials without refreshing
/// (best-effort attach - an expired token just gets rejected by the
/// endpoint and the caller degrades gracefully).
pub fn get_valid_token_blocking() -> anyhow::Result<String> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(get_valid_token())),
        Err(_) => {
            // No runtime in scope (e.g. sync CLI path) - cache read only.
            load_credentials()
                .map(|c| c.access_token)
                .ok_or_else(|| anyhow::anyhow!("not signed in"))
        }
    }
}

/// Refresh the access token using the refresh token.
async fn refresh_token(creds: &mut Credentials) -> anyhow::Result<()> {
    if creds.refresh_token.is_empty() {
        anyhow::bail!("no refresh token available");
    }
    let client_id = Sentin8Config::load()
        .client_id
        .unwrap_or_else(|| "sentin8-cli".into());
    let resp = reqwest::Client::new()
        .post(format!("{}/oauth/token", creds.sentin8_auth_url))
        .form(&RefreshTokenRequest {
            grant_type: "refresh_token".into(),
            refresh_token: creds.refresh_token.clone(),
            client_id,
        })
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("refresh failed: HTTP {}", resp.status());
    }
    let token: TokenResponse = resp.json().await?;
    creds.access_token = token.access_token;
    if let Some(rt) = token.refresh_token {
        creds.refresh_token = rt;
    }
    creds.expires_at = chrono::Utc::now() + chrono::Duration::seconds(token.expires_in as i64);
    save_credentials(creds)?;
    Ok(())
}

fn save_credentials(creds: &Credentials) -> anyhow::Result<()> {
    let path = credentials_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(creds)?;
    fs::write(&path, json)?;
    // Set file permissions to 0600 (Unix only).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Discover all available command scopes from the sys service's
/// `GET /v1/scopes/catalog` endpoint. Returns a space-separated string
/// of all distinct scopes. Falls back to an empty string if unreachable.
async fn discover_command_scopes() -> String {
    // Resolve the sys service URL from the environment or the fleet domain.
    let sys_url = std::env::var("SENTIN8_SYS_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| crate::config::platform_url("sentin8:sys"));

    // Query the scope catalog - this is a public endpoint that doesn't
    // require authentication (it returns the platform's well-known scopes).
    let client = verified_https_client();

    let connect = tokio::time::timeout(
        Duration::from_secs(3),
        client.get(format!("{sys_url}/v1/scopes/catalog")).send(),
    )
    .await;

    let resp = match connect {
        Ok(Ok(r)) => r,
        _ => return String::new(),
    };

    if !resp.status().is_success() {
        return String::new();
    }

    // The response is a JSON array of scope strings, or an object with
    // a "scopes" key containing the array.
    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return String::new(),
    };

    let scopes: Vec<String> = if let Some(arr) = body.as_array() {
        arr.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    } else if let Some(obj) = body.as_object() {
        if let Some(arr) = obj.get("scopes").and_then(|v| v.as_array()) {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if scopes.is_empty() {
        String::new()
    } else {
        scopes.join(" ")
    }
}

fn load_credentials() -> Option<Credentials> {
    let path = credentials_path();
    let content = fs::read_to_string(&path).ok()?;
    serde_json::from_str(&content).ok()
}

/// Decode basic user info from a JWT access token (no signature verification -
/// display only).
pub fn decode_user_info(token: &str) -> Option<UserInfo> {
    let claims: serde_json::Value = sentin8::auth::jwt::decode_payload(token).ok()?;
    Some(UserInfo {
        email: claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(String::from),
        subject_id: claims
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        scopes: claims
            .get("scope")
            .and_then(|v| v.as_str())
            .map(|s| s.split_whitespace().map(String::from).collect())
            .unwrap_or_default(),
        org_id: claims
            .get("org_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        env_id: claims
            .get("env_id")
            .and_then(|v| v.as_str())
            .map(String::from),
    })
}

/// System env UUID (ops) - the default env for platform-scoped commands.
pub const SYSTEM_ENV_ID: &str = "00000000-0000-0000-0000-000000000002";

/// Check whether a target env_id is the system env (ops).
fn is_system_env(env_id: &str) -> bool {
    env_id == SYSTEM_ENV_ID
        || env_id == "ops"
        || env_id.to_lowercase() == "00000000-0000-0000-0000-000000000002"
}

/// Obtain a token for calling a target service in a specific env.
///
/// For platform-scoped commands (target env = system/ops), the CLI's own
/// device-flow user token is used directly - no delegation needed.
///
/// For tenant env-scoped commands, the CLI requests a delegated token via
/// the Delegation Gateway (`POST /delegate/access-token`). The CLI's user
/// token serves as the `act_sub`/`act_email` identity, and the CLI's M2M
/// client (`cli-delegator`) cert-bound token is used as the M2M token for
/// the delegation call. If the M2M client is not yet registered, falls back
/// to the user token directly (with a warning) - this preserves backward
/// compatibility during the transition period.
///
/// See `sentin8-sentin8-cli-technical-design.md` §3.2.
pub async fn get_token_for_env(
    target_env_id: &str,
    scope: &str,
    audience: &str,
) -> anyhow::Result<String> {
    // Platform-scoped: use the stored user token directly.
    if is_system_env(target_env_id) {
        return get_valid_token().await;
    }

    // Env-scoped: attempt delegation via the Delegation Gateway.
    let user_token = get_valid_token().await?;

    // Decode the user's identity from their token for the `act` claim.
    let user_info = decode_user_info(&user_token)
        .ok_or_else(|| anyhow::anyhow!("failed to decode user token for delegation"))?;

    // auth DESIGN §4.3f: the `cli-delegator` CERTIFICATE is
    // the identity - the mTLS transport presents it on the delegation
    // call; Auth's TLS layer authenticates the handshake and mints the
    // cert-bound delegated token. If the certificate cannot be ensured
    // (first run without the enrollment claim), fall back to the user
    // token (delegation degrades; works only platform-scoped).
    let auth_url = crate::config::sentin8_auth_url();

    let delegator_transport = get_cli_delegator_transport(&auth_url).await;
    if let Err(e) = &delegator_transport {
        tracing_debug(&format!(
            "cli-delegator transport unavailable ({e}), falling back to user token"
        ));
    }

    // Attempt delegation on the cert-presenting transport.
    let delegator_transport = match delegator_transport {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "Warning: delegation transport unavailable ({e}), using user token directly. \
                 Run 'sentin8-cli signin' if the token is expired."
            );
            return Ok(user_token);
        }
    };
    match delegator_transport
        .post(format!(
            "{}/delegate/access-token",
            auth_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "act_sub": user_info.subject_id,
            "act_email": user_info.email,
            "env_id": target_env_id,
            "scope": scope,
            "audience": audience,
        }))
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                anyhow::bail!("delegation failed: {status} {body}");
            }
            #[derive(serde::Deserialize)]
            struct DelegatedResponse {
                access_token: String,
            }
            let delegated: DelegatedResponse = resp.json().await?;
            tracing_debug(&format!(
                "delegated token obtained for env {} (scope={}, aud={})",
                target_env_id, scope, audience
            ));
            Ok(delegated.access_token)
        }
        Err(e) => {
            // Fall back to the user token with a warning. This allows
            // commands to work when the delegation endpoint is not yet
            // available or the user has direct access to the target env.
            eprintln!(
                "Warning: delegation failed ({e}), using user token directly. \
                 Run 'sentin8-cli signin' if the token is expired."
            );
            Ok(user_token)
        }
    }
}

/// Obtain a token for a target env from the CLI's cross-env surfaces
/// (`call` / `do`), delegating for a tenant env (hardening §3.23.4).
///
/// A user token is bound to the env it was minted in (the SYSTEM env for a
/// CLI sign-in). Cross-env access requires a delegated token minted for the
/// target env (the Delegation Gateway runs the `may_act` env-access check
/// and downscopes to the caller's entitled scopes). The system env keeps the
/// stored user token. If delegation fails, the user token is returned so a
/// platform-admin caller still works (it is admitted by the platform-admin
/// rule) and a non-admin caller gets the service's 403.
pub async fn get_token_for_env_auto(target_env_id: &str) -> anyhow::Result<String> {
    if is_system_env(target_env_id) {
        return get_valid_token().await;
    }
    let user_token = get_valid_token().await?;
    let user_info = decode_user_info(&user_token);
    // Request the caller's own scopes; the gateway intersects them with the
    // user's live entitlement.
    let scope = user_info
        .as_ref()
        .map(|u| u.scopes.join(" "))
        .unwrap_or_default();
    match get_token_for_env(target_env_id, &scope, "").await {
        Ok(token) => Ok(token),
        Err(e) => {
            tracing_debug(&format!(
                "delegation for env {target_env_id} failed ({e}); using user token"
            ));
            Ok(user_token)
        }
    }
}

/// Minimal logging without a tracing dependency - prints to stderr if
/// `SENTIN8_CLI_DEBUG` is set.
fn tracing_debug(msg: &str) {
    if std::env::var("SENTIN8_CLI_DEBUG").is_ok() {
        eprintln!("[debug] {msg}");
    }
}

/// Build the cert-presenting transport for the `cli-delegator` workload
/// (auth DESIGN §4.3f) - the certificate IS the identity:
/// load-or-mint from Acme (`cli-delegator` is grant-declared), then the
/// mTLS transport presents it on every call; Auth's TLS layer
/// authenticates the handshake. No M2M token exists on this path.
///
/// Returns the transport, or an error if issuance fails.
async fn get_cli_delegator_transport(auth_url: &str) -> anyhow::Result<reqwest::Client> {
    let _ = dotenvy::dotenv();
    // The delegation identity mints through the same bootstrap-enrollment
    // claim as the event producer (the workload is service-owned by
    // `sentin8:cli`) - without it a fresh machine cannot obtain the
    // certificate (hardening §3.23.4).
    ensure_bootstrap_enrollment_for_mint()?;

    let ca_cert_path = std::env::var("SENTIN8_CLI_CA_CERT_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(sentin8::auth::m2m::try_platform_ca_path)
        .unwrap_or_else(sentin8::auth::m2m::platform_ca_path);
    let cert =
        sentin8::auth::m2m::ensure_workload_certificate(auth_url, "cli-delegator", &ca_cert_path)
            .await
            .map_err(|e| anyhow::anyhow!("cli-delegator certificate: {e}"))?;
    let mtls = sentin8::middleware::mtls::MtlsConfig::new(
        &cert.ca_cert_path,
        &cert.cert_path,
        &cert.key_path,
    );
    sentin8::middleware::mtls::build_mtls_client(&mtls)
        .map_err(|e| anyhow::anyhow!("cli-delegator transport: {e}"))
}

/// Cert-presenting transport for the CLI's EVENT-PRODUCER workload
/// (`cli-producer`) (auth DESIGN §4.3f): the certificate IS
/// the identity - load-or-mint from Acme (the `cli-producer` grant row
/// is seeded by the e2e fleet setup / operator tooling), then the mTLS
/// transport presents it; Bus's TLS layer authenticates the handshake
/// and the registry map authorizes `sentin8:bus:produce` + stamps the
/// `sentin8` vertical for the ownership gate.
///
/// Returns the transport, or an error if issuance fails.
pub async fn get_cli_producer_transport(auth_url: &str) -> anyhow::Result<reqwest::Client> {
    let _ = dotenvy::dotenv();
    ensure_bootstrap_enrollment_for_mint()?;

    let ca_cert_path = std::env::var("SENTIN8_CLI_CA_CERT_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(sentin8::auth::m2m::try_platform_ca_path)
        .unwrap_or_else(|| {
            // The published platform chain copy - mode-agnostic and
            // public (the legacy `{acme_dir}/ca/root-ca.crt` path is dead
            // since its per-mode split).
            format!("{}/acme-ca/root-ca.crt", sentin8::config::secrets_dir())
        });
    let cert =
        sentin8::auth::m2m::ensure_workload_certificate(auth_url, "cli-producer", &ca_cert_path)
            .await
            .map_err(|e| anyhow::anyhow!("cli-producer certificate: {e}"))?;
    let mtls = sentin8::middleware::mtls::MtlsConfig::new(
        &cert.ca_cert_path,
        &cert.cert_path,
        &cert.key_path,
    );
    sentin8::middleware::mtls::build_mtls_client(&mtls)
        .map_err(|e| anyhow::anyhow!("cli-producer transport: {e}"))
}

/// Export the captain-brokered bootstrap enrollment claim for a FIRST-BIRTH
/// M2M mint (bus DESIGN §4.3, CLI-producer path).
///
/// The CLI is not captain-spawned: it never receives a claim from captain,
/// so a first-birth cert mint at acme (`POST /v1/client-cert`) would be
/// rejected 401 - the SDK's mint chain forwards the enrollment headers
/// exactly when the env is set. The record brokered by captain is sealed at
/// rest (`{run_dir}/bootstrap-enrollment.json.enc`, AES-256-GCM under the
/// bootstrap/auth master key; captain DESIGN §7): unseal it with the SAME
/// derivation acme uses for verification and derive THIS process's own
/// claim for the `sentin8:cli` service (design §3.2 rule 6) - the raw
/// secret is never exported. A live claim beats a stale one - when the env
/// vars are already present but outside the TTL, re-derive from the record
/// (it is re-stamped by the captain's monitor).
fn ensure_bootstrap_enrollment_for_mint() -> anyhow::Result<()> {
    use sentin8::config::bootstrap;

    // The service identity the CLI's workloads (`cli-producer`,
    // `sentin8-cli-tls`) are owned by.
    const CLI_SERVICE: &str = "sentin8:cli";

    // Launcher parity (captain DESIGN §7): captain propagates the PUBLIC
    // Acme Root-CA path into every child; the SDK's DCR/mTLS channels read
    // `SENTIN8_TLS_CA_PEM` from the environment fail-closed.
    // A standalone CLI has neither - derive the PUBLISHED CHAIN COPY
    // (`{secrets}/acme-ca/root-ca.crt`) and export it for THIS process so
    // the identity channels never abort on a missing env var. The copy is
    // the mode-agnostic public anchor `make infra-tls` maintains;
    // the legacy `{acme_dir}/ca/root-ca.crt` is dead since
    // its per-mode split.
    let secrets_dir = sentin8::config::secrets_dir();
    let derived = format!("{secrets_dir}/acme-ca/root-ca.crt");
    for var in ["SENTIN8_TLS_CA_PEM", "SENTIN8_TLS_CLIENT_CA_PEM"] {
        let unset = std::env::var(var)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true);
        if unset {
            // SAFETY(dev-tooling): process-startup export of a PUBLIC cert
            // path - the same value captain sets for its children.
            std::env::set_var(var, &derived);
            tracing_debug(&format!("exported {var}={derived} (launcher parity)"));
        }
    }

    let fresh_env = std::env::var("SENTIN8_BOOTSTRAP_ENROLLMENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .zip(
            std::env::var("SENTIN8_BOOTSTRAP_ENROLLMENT_TS")
                .ok()
                .and_then(|ts| ts.parse::<i64>().ok()),
        )
        .filter(|(claim, ts)| bootstrap::claim_is_valid(claim, *ts));
    if fresh_env.is_some() {
        tracing_debug("bootstrap enrollment claim: fresh env copy - using it");
        return Ok(());
    }

    // Not exported (or stale): unseal the captain-maintained record.
    let material = std::env::var("SENTIN8_BOOTSTRAP_MASTER_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("SENTIN8_AUTH_MASTER_KEY").ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no master key for the bootstrap enrollment record - set \
                 SENTIN8_BOOTSTRAP_MASTER_KEY (or SENTIN8_AUTH_MASTER_KEY)"
            )
        })?;
    let key = sentin8::crypto::derive_key(material.as_bytes());
    let record_path = sentin8::config::bootstrap::enrollment_record_path();
    let envelope = fs::read_to_string(&record_path).map_err(|e| {
        anyhow::anyhow!(
            "bootstrap enrollment record unreadable at {}: {e} - \
             is the fleet running (captain seals it at boot)?",
            record_path.display()
        )
    })?;
    let plaintext = sentin8::crypto::open_str(&key, &envelope)
        .map_err(|e| anyhow::anyhow!("bootstrap enrollment unseal failed: {e}"))?;
    let plaintext = String::from_utf8(plaintext)
        .map_err(|e| anyhow::anyhow!("bootstrap enrollment record: invalid utf8: {e}"))?;
    let record: serde_json::Value = serde_json::from_str(&plaintext)
        .map_err(|e| anyhow::anyhow!("bootstrap enrollment record parse: {e}"))?;
    let secret = record["secret"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("bootstrap enrollment record: missing secret"))?;
    let ts = record["generated_at"]
        .as_i64()
        .ok_or_else(|| anyhow::anyhow!("bootstrap enrollment record: missing generated_at"))?;
    if !bootstrap::claim_is_valid(secret, ts) {
        anyhow::bail!(
            "bootstrap enrollment claim (record) is outside its TTL - restart \
             the fleet to re-stamp"
        )
    }
    // SAFETY(dev-tooling): one-shot process-startup export of a claim the
    // caller already holds on disk - same channel captain uses for
    // workloads. The exported value is the per-service CLAIM, not the raw
    // secret (design §3.2 rule 6); the raw secret never reaches the env.
    let claim = bootstrap::derive_claim(secret, CLI_SERVICE);
    std::env::set_var(bootstrap::ENV_ENROLLMENT, &claim);
    std::env::set_var(bootstrap::ENV_ENROLLMENT_SERVICE, CLI_SERVICE);
    std::env::set_var(bootstrap::ENV_ENROLLMENT_TS, ts.to_string());
    tracing_debug("bootstrap enrollment claim: derived for the CLI service");
    Ok(())
}
