// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:CLI
// SPDX-License-Identifier: Apache-2.0

//! Shared Sentin8:Command client for terminal and automation use.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use serde_json::Value;
use uuid::Uuid;

use crate::auth;

async fn request(
    method: &str,
    path: &str,
    env_id: Uuid,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let config = sentin8::config::Sentin8Config::from_env();
    let host = config.platform_domain("sentin8:command");
    let token = auth::get_valid_token().await?;
    let client = auth::verified_https_client();
    let url = format!("https://{host}{path}");
    let mut request = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
        "PUT" => client.put(url),
        _ => anyhow::bail!("unsupported Command method: {method}"),
    };
    request = request
        .bearer_auth(token)
        .header("X-Sentin8-Env-Id", env_id.to_string());
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status();
    let body = response
        .json::<Value>()
        .await
        .unwrap_or_else(|_| Value::Null);
    anyhow::ensure!(
        status.is_success(),
        "Command returned HTTP {status}: {body}"
    );
    Ok(body)
}

fn print_json(value: &Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Open or resume a Command conversation and run an optional interactive loop.
///
/// The first message creates a server-owned conversation. Subsequent turns are
/// independently validated by Command. Enter `:quit` to end the terminal loop.
///
/// # Errors
///
/// Returns an error for invalid blueprint files, unresolved chats, stale
/// revisions, or failed Command/API responses.
pub async fn chat(
    env_id: Uuid,
    org_id: Option<Uuid>,
    deployment: String,
    blueprint: Option<PathBuf>,
    model: String,
    resume: Option<Uuid>,
    message: Option<String>,
) -> anyhow::Result<()> {
    let mut record = if let Some(id) = resume {
        request("GET", &format!("/v1/environment-chats/{id}"), env_id, None).await?
    } else {
        let org_id = org_id.ok_or_else(|| anyhow::anyhow!("--org is required for a new chat"))?;
        let path =
            blueprint.ok_or_else(|| anyhow::anyhow!("--blueprint is required for a new chat"))?;
        let blueprint: Value = serde_json::from_slice(&fs::read(&path)?)?;
        request(
            "POST",
            "/v1/environment-chats",
            env_id,
            Some(serde_json::json!({
                "title": format!("Command center: {deployment}"),
                "deployment": deployment,
                "org_id": org_id,
                "target_env_id": env_id,
                "blueprint": blueprint
            })),
        )
        .await?
    };
    print_json(&record)?;

    let id = record
        .get("id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| anyhow::anyhow!("Command conversation response omitted id"))?;
    if let Some(input) = message {
        let turn = send_turn(env_id, id, &record, &model, &input).await?;
        record = turn.get("chat").cloned().unwrap_or(turn);
        print_json(&record)?;
        return Ok(());
    }

    let stdin = io::stdin();
    loop {
        print!("command> ");
        io::stdout().flush()?;
        let mut input = String::new();
        if stdin.read_line(&mut input)? == 0 || input.trim() == ":quit" {
            break;
        }
        if input.trim().is_empty() {
            continue;
        }
        let turn = send_turn(env_id, id, &record, &model, input.trim()).await?;
        record = turn.get("chat").cloned().unwrap_or_else(|| turn.clone());
        print_json(&turn)?;
    }
    Ok(())
}

async fn send_turn(
    env_id: Uuid,
    id: Uuid,
    chat: &Value,
    model: &str,
    input: &str,
) -> anyhow::Result<Value> {
    let revision = chat
        .get("revision")
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("Command conversation response omitted revision"))?;
    request(
        "POST",
        &format!("/v1/environment-chats/{id}/turns"),
        env_id,
        Some(serde_json::json!({
            "expected_revision": revision,
            "input": input,
            "model": model
        })),
    )
    .await
}

/// Freeze one accepted conversation revision into an immutable plan.
///
/// # Errors
///
/// Returns an error on a stale revision, unsupported owner contract, or failed
/// owner preflight.
pub async fn plan(env_id: Uuid, chat_id: Uuid, revision: i64) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            "/v1/environment-change-plans",
            env_id,
            Some(serde_json::json!({
                "conversation_id": chat_id,
                "draft_revision": revision
            })),
        )
        .await?,
    )
}

/// Approve or reject an exact plan digest under live policy.
///
/// # Errors
///
/// Returns an error when the digest, plan state, or approver authority changed.
pub async fn approve(
    env_id: Uuid,
    plan_id: Uuid,
    digest: String,
    decision: String,
) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            &format!("/v1/environment-change-plans/{plan_id}/decisions"),
            env_id,
            Some(serde_json::json!({
                "digest": digest,
                "decision": decision
            })),
        )
        .await?,
    )
}

/// Execute and verify every ordered step for an approved plan digest.
///
/// # Errors
///
/// Returns an error if the plan is not approved or its digest no longer matches.
pub async fn apply(env_id: Uuid, plan_id: Uuid, digest: String) -> anyhow::Result<()> {
    let run = request(
        "POST",
        "/v1/environment-change-runs",
        env_id,
        Some(serde_json::json!({
            "plan_id": plan_id,
            "digest": digest
        })),
    )
    .await?;
    print_json(&run)?;
    let run_id = run
        .get("id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| anyhow::anyhow!("Command run response omitted id"))?;
    let steps = run
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("Command run response omitted steps"))?;
    for position in steps {
        let position = position
            .as_i64()
            .ok_or_else(|| anyhow::anyhow!("Command run step position is invalid"))?
            as i32;
        execute_step(env_id, run_id, position).await?;
    }
    verify(env_id, run_id).await
}

/// Print current run state.
///
/// # Errors
///
/// Returns an error for a missing or invisible run.
pub async fn status(env_id: Uuid, run_id: Uuid) -> anyhow::Result<()> {
    print_json(
        &request(
            "GET",
            &format!("/v1/environment-change-runs/{run_id}"),
            env_id,
            None,
        )
        .await?,
    )
}

/// Execute one server-generated run step under the current user's authority.
///
/// # Errors
///
/// Returns an error for an ineligible step, changed owner precondition, or an
/// unknown owner outcome that requires reconciliation.
pub async fn execute_step(env_id: Uuid, run_id: Uuid, position: i32) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            &format!("/v1/environment-change-runs/{run_id}/steps/{position}/execute"),
            env_id,
            None,
        )
        .await?,
    )
}

/// Reconcile one unknown step through its declared owner read-back API.
///
/// # Errors
///
/// Returns an error unless the owner explicitly reports the effect present or absent.
pub async fn resume_step(env_id: Uuid, run_id: Uuid, position: i32) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            &format!("/v1/environment-change-runs/{run_id}/steps/{position}/resume"),
            env_id,
            None,
        )
        .await?,
    )
}

/// Verify every completed step through owner read-back.
///
/// # Errors
///
/// Returns an error while any step is incomplete or cannot be owner-verified.
pub async fn verify(env_id: Uuid, run_id: Uuid) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            &format!("/v1/environment-change-runs/{run_id}/verify"),
            env_id,
            None,
        )
        .await?,
    )
}

/// Execute one owner-declared human-invocable operation.
///
/// # Errors
///
/// Returns an error for hidden, disabled, or non-invocable operations.
pub async fn operation(
    env_id: Uuid,
    operation_id: String,
    request_body: Value,
) -> anyhow::Result<()> {
    print_json(&operation_json(env_id, operation_id, request_body).await?)
}

async fn operation_json(
    env_id: Uuid,
    operation_id: String,
    request_body: Value,
) -> anyhow::Result<Value> {
    request(
        "POST",
        &format!("/v1/environment-operations/{operation_id}/execute"),
        env_id,
        Some(serde_json::json!({
            "env_id": env_id,
            "request": request_body
        })),
    )
    .await
}

/// Build an organization and its first environment through explicit owner contracts.
///
/// # Errors
///
/// Returns an error if either lifecycle operation is hidden, denied, or not owner-evidenced.
pub async fn build(
    host_env_id: Uuid,
    org_slug: String,
    org_name: String,
    env_slug: String,
    env_name: String,
) -> anyhow::Result<()> {
    print_json(
        &request(
            "POST",
            "/v1/environment-builds",
            host_env_id,
            Some(serde_json::json!({
                "org_slug": org_slug,
                "org_name": org_name,
                "env_slug": env_slug,
                "env_name": env_name
            })),
        )
        .await?,
    )
}

/// Export a redacted blueprint with explicit destination binding paths.
///
/// # Errors
///
/// Returns an error for an invisible source conversation or invalid export response.
pub async fn export(env_id: Uuid, chat_id: Uuid) -> anyhow::Result<()> {
    print_json(
        &request(
            "GET",
            &format!("/v1/environment-chats/{chat_id}/export"),
            env_id,
            None,
        )
        .await?,
    )
}

/// Create a fresh target conversation from an exact, fully bound export.
///
/// # Errors
///
/// Returns an error for changed exports, missing bindings, or invalid target fields.
#[allow(clippy::too_many_arguments)]
pub async fn promote(
    env_id: Uuid,
    org_id: Uuid,
    deployment: String,
    organization: String,
    environment: String,
    export_path: PathBuf,
    bindings_path: PathBuf,
) -> anyhow::Result<()> {
    let export: Value = serde_json::from_slice(&fs::read(export_path)?)?;
    let bindings: Value = serde_json::from_slice(&fs::read(bindings_path)?)?;
    let blueprint = export
        .get("blueprint")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("export omitted blueprint"))?;
    let digest = export
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("export omitted digest"))?;
    print_json(
        &request(
            "POST",
            "/v1/environment-promotions",
            env_id,
            Some(serde_json::json!({
                "blueprint": blueprint,
                "digest": digest,
                "bindings": bindings,
                "deployment": deployment,
                "organization": organization,
                "environment": environment,
                "org_id": org_id,
                "env_id": env_id
            })),
        )
        .await?,
    )
}
