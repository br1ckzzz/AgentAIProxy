use std::path::Path;
use std::sync::atomic::Ordering;

use agent_ai_proxy_app_manager::antigravity::{
    AntigravityTokenSecret, CapturedAntigravityAccount, ClassicCredentialPayload,
    ClientSwitchStatus, SwitchTarget, default_antigravity_tools_accounts_dir,
    default_ide_state_db_path, default_ide_state_db_paths, discover_all_local_accounts,
    fetch_antigravity_quota, hot_switch_classic, import_accounts_from_path, is_token_expiring_soon,
    merge_quota_snapshots, read_classic_credential, read_ide_account_from_db,
    read_live_antigravity_login_email, refresh_google_access_token, switch_ide_account,
};
use agent_ai_proxy_core::{AntigravityAccount, AntigravityQuotaSnapshot, LogLevel, redact_secrets};

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

fn find_account_by_email<'a>(
    accounts: &'a [AntigravityAccount],
    email: &str,
) -> Option<&'a AntigravityAccount> {
    let needle = email.trim();
    if needle.is_empty() {
        return None;
    }
    accounts
        .iter()
        .find(|a| a.email.trim().eq_ignore_ascii_case(needle))
}

/// Normalizes a stored `active_antigravity_account_id` against the current accounts list,
/// resolving exact IDs, case/whitespace variants, or raw-email legacy values into the
/// canonical `AntigravityAccount::id`.
pub(super) fn resolve_valid_active_account_id(
    accounts: &[AntigravityAccount],
    active_id: Option<&str>,
) -> Option<String> {
    let raw = active_id.map(str::trim).filter(|s| !s.is_empty())?;
    if let Some(exact) = accounts.iter().find(|a| a.id == raw) {
        return Some(exact.id.clone());
    }
    if let Some(ci) = accounts
        .iter()
        .find(|a| a.id.trim().eq_ignore_ascii_case(raw))
    {
        return Some(ci.id.clone());
    }
    find_account_by_email(accounts, raw).map(|a| a.id.clone())
}

/// Reconciles `active_antigravity_account_id` against live Antigravity client credentials
/// without letting a stale `app_storage.json` (`agy.onboarding.lastLoginUsername`) overwrite
/// a freshly switched Classic or IDE account.
///
/// Priority:
/// 1. Live Classic credential (`gemini:antigravity-unified` / `gemini:antigravity`)
/// 2. Live IDE SQLite active login (`state.vscdb`)
/// 3. Fallback `app_storage.json` onboarding username (only when no active account is set yet,
///    or neither Classic nor IDE matches and `current_active_id` is invalid)
pub(super) fn reconcile_active_antigravity_account_id(
    accounts: &[AntigravityAccount],
    current_active_id: Option<&str>,
    live_classic_email: Option<&str>,
    live_ide_email: Option<&str>,
    live_onboarding_email: Option<&str>,
) -> Option<String> {
    let current_resolved = resolve_valid_active_account_id(accounts, current_active_id);
    let current_acc = current_resolved
        .as_deref()
        .and_then(|id| accounts.iter().find(|a| a.id == id));

    let classic = live_classic_email.map(str::trim).filter(|s| !s.is_empty());
    let ide = live_ide_email.map(str::trim).filter(|s| !s.is_empty());
    let onboarding = live_onboarding_email
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(cur) = current_acc {
        let cur_email = cur.email.trim();
        let has_live_client = classic.is_some() || ide.is_some();
        if !has_live_client {
            // Never let stale `app_storage.json` overwrite an already-valid selected account.
            return Some(cur.id.clone());
        }
        let matches_classic = classic.is_some_and(|e| cur_email.eq_ignore_ascii_case(e));
        let matches_ide = ide.is_some_and(|e| cur_email.eq_ignore_ascii_case(e));
        if matches_classic || matches_ide {
            return Some(cur.id.clone());
        }
        // User switched externally inside Antigravity (neither live client matches stored ID).
        for candidate in [classic, ide, onboarding].into_iter().flatten() {
            if let Some(matched) = find_account_by_email(accounts, candidate) {
                return Some(matched.id.clone());
            }
        }
        return Some(cur.id.clone());
    }

    // No valid active account stored yet — pick first live client match in priority order.
    for candidate in [classic, ide, onboarding].into_iter().flatten() {
        if let Some(matched) = find_account_by_email(accounts, candidate) {
            return Some(matched.id.clone());
        }
    }
    None
}

impl AppCoordinator {
    pub(super) fn account_secret_key(account_id: &str) -> String {
        format!("antigravity:account:{account_id}")
    }

    pub(super) fn save_account_secret(
        &self,
        account_id: &str,
        token: &AntigravityTokenSecret,
    ) -> Result<()> {
        let json = serde_json::to_string(token)?;
        self.secrets
            .put(&Self::account_secret_key(account_id), &json)?;
        Ok(())
    }

    pub(super) fn load_account_secret(&self, account_id: &str) -> Result<AntigravityTokenSecret> {
        let raw = self
            .secrets
            .get(&Self::account_secret_key(account_id))?
            .ok_or_else(|| {
                DesktopError::NotFound(format!(
                    "OAuth token for Antigravity account `{account_id}` is missing in DPAPI store"
                ))
            })?;
        let token: AntigravityTokenSecret = serde_json::from_str(&raw)?;
        Ok(token)
    }

    pub(super) fn make_account_id(email: &str) -> String {
        let slug: String = email
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let trimmed = slug.trim_matches('-');
        let prefix = if trimmed.is_empty() {
            "account"
        } else {
            &trimmed[..trimmed.len().min(32)]
        };
        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("ag-{prefix}-{}-{seq}", unix_millis_u64() % 100_000)
    }

    pub(super) fn upsert_captured_account(
        &self,
        captured: CapturedAntigravityAccount,
        make_active: bool,
    ) -> Result<AntigravityAccount> {
        let now_ms = unix_millis_u64();
        let email_clean = captured.email.trim().to_string();
        if email_clean.is_empty() {
            return Err(DesktopError::InvalidInput(
                "Antigravity account email cannot be empty".to_string(),
            ));
        }

        let (account_id, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let existing_idx = cfg
                .antigravity_accounts
                .iter()
                .position(|a| a.email.eq_ignore_ascii_case(&email_clean));
            let id = match existing_idx {
                Some(idx) => {
                    let acc = &mut cfg.antigravity_accounts[idx];
                    if captured.name.is_some() {
                        acc.name = captured.name.clone();
                    }
                    if captured.project_id.is_some() {
                        acc.project_id = captured.project_id.clone();
                    }
                    if captured.token.expiry.is_some() {
                        acc.expiry_iso = captured.token.expiry.clone();
                    }
                    acc.source = captured.source.clone();
                    if make_active {
                        acc.last_used_ms = now_ms;
                    }
                    if let Some(new_q) = captured.quota.clone() {
                        let should_merge = match &acc.quota {
                            None => true,
                            Some(old_q) => {
                                new_q.error.is_none()
                                    && (old_q.error.is_some()
                                        || new_q.fetched_at_ms >= old_q.fetched_at_ms
                                        || (old_q.groups.is_empty() && !new_q.groups.is_empty())
                                        || (old_q.tier.is_none() && new_q.tier.is_some()))
                            }
                        };
                        if should_merge {
                            acc.quota = Some(merge_quota_snapshots(acc.quota.as_ref(), new_q));
                        }
                    }
                    acc.id.clone()
                }
                None => {
                    let new_id = Self::make_account_id(&email_clean);
                    cfg.antigravity_accounts.push(AntigravityAccount {
                        id: new_id.clone(),
                        email: email_clean,
                        name: captured.name,
                        project_id: captured.project_id,
                        expiry_iso: captured.token.expiry.clone(),
                        source: captured.source,
                        last_used_ms: if make_active { now_ms } else { 0 },
                        quota: captured.quota,
                    });
                    new_id
                }
            };
            if make_active {
                cfg.active_antigravity_account_id = Some(id.clone());
            }
            (id, cfg.clone())
        };

        let mut merged_token = captured.token;
        if let Ok(prev) = self.load_account_secret(&account_id) {
            if merged_token.refresh_token.is_empty() {
                merged_token.refresh_token = prev.refresh_token;
            }
            if merged_token.access_token.is_empty() {
                merged_token.access_token = prev.access_token;
            }
            if merged_token.id_token.is_none() {
                merged_token.id_token = prev.id_token;
            }
        }
        self.save_account_secret(&account_id, &merged_token)?;
        self.persist_config(&updated_cfg)?;
        let saved = updated_cfg
            .antigravity_accounts
            .into_iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| DesktopError::NotFound("saved account missing".to_string()))?;
        Ok(saved)
    }

    pub(super) async fn sync_live_antigravity_tokens(&self) {
        if self.is_test {
            return;
        }
        let Ok((live_pairs, live_classic_email, live_ide_email, live_onboarding_email)) =
            tokio::task::spawn_blocking(|| {
                let classic_email = read_classic_credential()
                    .ok()
                    .flatten()
                    .and_then(|c| c.resolved_email());
                let ide_email = default_ide_state_db_paths()
                    .into_iter()
                    .find_map(|p| read_ide_account_from_db(&p).ok().flatten().map(|a| a.email));
                let onboarding_email = read_live_antigravity_login_email();
                (
                    discover_all_local_accounts(),
                    classic_email,
                    ide_email,
                    onboarding_email,
                )
            })
            .await
        else {
            return;
        };

        let stored = self.snapshot_config().antigravity_accounts;
        for live in live_pairs {
            let Some(existing) = stored
                .iter()
                .find(|a| a.email.trim().eq_ignore_ascii_case(live.email.trim()))
            else {
                continue;
            };
            let live_exp = live
                .token
                .expiry
                .as_deref()
                .and_then(agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs)
                .unwrap_or(0);
            let prev_exp = existing
                .expiry_iso
                .as_deref()
                .and_then(agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs)
                .unwrap_or(0);
            if !live.token.access_token.is_empty() || !live.token.refresh_token.is_empty() {
                let should_update_token = match self.load_account_secret(&existing.id) {
                    Ok(prev) => {
                        live_exp > prev_exp
                            || (prev.access_token.is_empty() && !live.token.access_token.is_empty())
                            || (!live.token.refresh_token.is_empty()
                                && prev.refresh_token.is_empty())
                    }
                    Err(_) => true,
                };
                if should_update_token {
                    let mut merged = live.token.clone();
                    if let Ok(prev) = self.load_account_secret(&existing.id) {
                        if merged.refresh_token.is_empty() {
                            merged.refresh_token = prev.refresh_token;
                        }
                        if merged.id_token.is_none() {
                            merged.id_token = prev.id_token;
                        }
                    }
                    let _ = self.save_account_secret(&existing.id, &merged);
                }
            }

            let existing_has_stale_auth_err = existing
                .quota
                .as_ref()
                .and_then(|q| q.error.as_deref())
                .is_some_and(|e| e.contains("401") || e.contains("403"));
            let synced_quota_is_better = match (&existing.quota, &live.quota) {
                (None, Some(nq)) => nq.error.is_none(),
                (Some(pq), Some(nq)) => {
                    nq.error.is_none()
                        && (pq.error.is_some()
                            || pq.token_expired
                            || nq.fetched_at_ms > pq.fetched_at_ms
                            || (pq.groups.is_empty() && !nq.groups.is_empty())
                            || (pq.tier.is_none() && nq.tier.is_some()))
                }
                _ => false,
            };
            if synced_quota_is_better || live_exp > prev_exp {
                let updated_cfg = {
                    let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(acc) = cfg
                        .antigravity_accounts
                        .iter_mut()
                        .find(|a| a.id == existing.id)
                    {
                        if let Some(exp) = &live.token.expiry {
                            let new_s =
                                agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs(
                                    exp,
                                )
                                .unwrap_or(0);
                            let old_s = acc
                                .expiry_iso
                                .as_deref()
                                .and_then(
                                    agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs,
                                )
                                .unwrap_or(0);
                            if new_s > old_s {
                                acc.expiry_iso = Some(exp.clone());
                            }
                        }
                        if synced_quota_is_better && let Some(mut nq) = live.quota {
                            nq.token_expired = false;
                            let mut merged = merge_quota_snapshots(acc.quota.as_ref(), nq);
                            merged.token_expired = false;
                            acc.quota = Some(merged);
                            acc.source = live.source;
                        } else if live_exp > prev_exp
                            && let Some(ref mut q) = acc.quota
                        {
                            q.token_expired = false;
                            if existing_has_stale_auth_err {
                                q.error = None;
                            }
                        }
                        if acc.project_id.is_none() {
                            acc.project_id = live.project_id;
                        }
                        if acc.name.is_none() {
                            acc.name = live.name;
                        }
                    }
                    cfg.clone()
                };
                let _ = self.persist_config(&updated_cfg);
            }
        }

        let changed_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let next_active = reconcile_active_antigravity_account_id(
                &cfg.antigravity_accounts,
                cfg.active_antigravity_account_id.as_deref(),
                live_classic_email.as_deref(),
                live_ide_email.as_deref(),
                live_onboarding_email.as_deref(),
            );
            if cfg.active_antigravity_account_id != next_active {
                cfg.active_antigravity_account_id = next_active;
                Some(cfg.clone())
            } else {
                None
            }
        };
        if let Some(updated_cfg) = changed_cfg {
            let _ = self.persist_config(&updated_cfg);
            self.emit_route_state();
        }
    }

    pub(super) async fn resolve_fresh_account_token(
        &self,
        account_id: &str,
        force_refresh: bool,
    ) -> Result<AntigravityTokenSecret> {
        let mut secret = self.load_account_secret(account_id)?;
        if self.is_test || secret.refresh_token.trim().is_empty() {
            return Ok(secret);
        }
        let needs_refresh = force_refresh
            || secret.access_token.trim().is_empty()
            || is_token_expiring_soon(secret.expiry.as_deref());
        if !needs_refresh {
            return Ok(secret);
        }

        let client_id = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_secret = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let (Some(cid), Some(csec)) = (client_id, client_secret)
            && let Ok((new_access, new_exp_in, new_exp_iso)) = refresh_google_access_token(
                &secret.refresh_token,
                &cid,
                &csec,
                Some(self.bridge.bound_port()),
            )
            .await
        {
            secret.access_token = new_access;
            secret.expires_in = new_exp_in.or(secret.expires_in);
            secret.expiry = new_exp_iso.or(secret.expiry);
            let _ = self.save_account_secret(account_id, &secret);
            let updated_cfg = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(acc) = cfg
                    .antigravity_accounts
                    .iter_mut()
                    .find(|a| a.id == account_id)
                {
                    acc.expiry_iso = secret.expiry.clone();
                }
                cfg.clone()
            };
            let _ = self.persist_config(&updated_cfg);
        }

        Ok(secret)
    }

    pub async fn list_antigravity_accounts(&self) -> Vec<AntigravityAccount> {
        self.sync_live_antigravity_tokens().await;
        self.snapshot_config().antigravity_accounts
    }

    pub async fn capture_current_antigravity_account(
        &self,
        target: &str,
    ) -> Result<AntigravityAccount> {
        if self.is_test {
            return Err(DesktopError::NotFound(
                "live Antigravity credential capture is disabled in test mode".to_string(),
            ));
        }
        let target_norm = target.trim().to_ascii_lowercase();
        let captured = tokio::task::spawn_blocking(move || -> Result<CapturedAntigravityAccount> {
            let try_classic = matches!(target_norm.as_str(), "" | "auto" | "classic");
            let try_ide = matches!(target_norm.as_str(), "" | "auto" | "ide");

            if try_classic
                && let Ok(Some(cred)) = read_classic_credential()
                && let Some(email) = cred.resolved_email()
            {
                return Ok(CapturedAntigravityAccount {
                    email,
                    name: None,
                    project_id: cred.token.project_id,
                    source: "classic".to_string(),
                    token: AntigravityTokenSecret {
                        access_token: cred.token.access_token,
                        refresh_token: cred.token.refresh_token,
                        token_type: cred.token.token_type,
                        expiry: cred.token.expiry,
                        expires_in: cred.token.expires_in,
                        id_token: cred.token.id_token,
                        writer_id: cred.writer_id,
                        auth_method: cred.auth_method,
                    },
                    quota: None,
                });
            }

            if try_ide {
                for db_path in default_ide_state_db_paths() {
                    if let Ok(Some(ide_acc)) = read_ide_account_from_db(&db_path) {
                        return Ok(ide_acc);
                    }
                }
            }

            let not_found_msg = if cfg!(windows) {
                "Не найден активный аккаунт Antigravity (ни в Windows Credential Manager, ни в Antigravity IDE)."
            } else {
                "Не найден активный аккаунт Antigravity (проверены Secret Service / Keyring и ~/.config/Antigravity/User/globalStorage/state.vscdb)."
            };
            Err(DesktopError::NotFound(not_found_msg.to_string()))
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("capture task failed: {e}")))??;

        let saved = self.upsert_captured_account(captured, true)?;
        let refreshed = self
            .refresh_antigravity_quotas(Some(saved.id.clone()))
            .await?;
        let out = refreshed
            .into_iter()
            .find(|a| a.id == saved.id)
            .unwrap_or(saved);
        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!(
                "Captured Antigravity account `{}` ({})",
                out.email, out.source
            ),
        );
        self.refresh_tray_now();
        Ok(out)
    }

    pub async fn import_antigravity_tools_accounts(&self) -> Result<Vec<AntigravityAccount>> {
        if self.is_test {
            let dir = default_antigravity_tools_accounts_dir()
                .ok_or_else(|| DesktopError::NotFound("USERPROFILE is not set".to_string()))?;
            return self.import_antigravity_tools_accounts_from_dir(&dir).await;
        }
        self.scan_all_antigravity_accounts().await
    }

    pub async fn scan_all_antigravity_accounts(&self) -> Result<Vec<AntigravityAccount>> {
        if self.is_test {
            return Ok(self.snapshot_config().antigravity_accounts);
        }
        let discovered = tokio::task::spawn_blocking(discover_all_local_accounts)
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("scan task failed: {e}")))?;

        if discovered.is_empty() {
            return Err(DesktopError::NotFound(
                "На ПК не найдено аккаунтов Antigravity (проверены .antigravity-agent/cloud_accounts.db, .antigravity_tools, AntigravityManager, Antigravity IDE и Classic)."
                    .to_string(),
            ));
        }

        let count = discovered.len();
        for item in discovered {
            let _ = self.upsert_captured_account(item, false)?;
        }
        self.sync_live_antigravity_tokens().await;

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!("Discovered and imported {count} local Antigravity account(s)"),
        );
        self.refresh_tray_now();
        Ok(self.snapshot_config().antigravity_accounts)
    }

    pub async fn import_antigravity_accounts_from_path(
        &self,
        path: &str,
    ) -> Result<Vec<AntigravityAccount>> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "Укажите путь к папке или файлу аккаунтов".to_string(),
            ));
        }
        self.import_antigravity_tools_accounts_from_dir(Path::new(trimmed))
            .await
    }

    pub async fn import_antigravity_tools_accounts_from_dir(
        &self,
        dir: &Path,
    ) -> Result<Vec<AntigravityAccount>> {
        let dir_owned = dir.to_path_buf();
        let imported = tokio::task::spawn_blocking(move || import_accounts_from_path(&dir_owned))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("import task failed: {e}")))??;

        if imported.is_empty() {
            return Err(DesktopError::NotFound(format!(
                "В `{}` не найдено аккаунтов Antigravity (.json, cloud_accounts.db или state.vscdb).",
                dir.display()
            )));
        }

        let count = imported.len();
        for item in imported {
            let _ = self.upsert_captured_account(item, false)?;
        }
        self.sync_live_antigravity_tokens().await;

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!("Imported {count} account(s) from {}", dir.display()),
        );
        self.refresh_tray_now();
        Ok(self.snapshot_config().antigravity_accounts)
    }

    pub async fn switch_antigravity_account(
        &self,
        account_id: &str,
        target: &str,
        allow_restart_fallback: bool,
    ) -> Result<AntigravitySwitchResult> {
        let parsed_target = SwitchTarget::parse(target)?;
        let cfg = self.snapshot_config();
        let account = cfg
            .antigravity_accounts
            .iter()
            .find(|a| a.id == account_id.trim())
            .cloned()
            .ok_or_else(|| {
                DesktopError::NotFound(format!("Antigravity account `{account_id}` not found"))
            })?;

        let secret = self.resolve_fresh_account_token(&account.id, false).await?;
        let apps = self.scan_apps().await.unwrap_or_default();
        let classic_app = apps
            .iter()
            .find(|a| a.id == "google-antigravity" || a.id == "antigravity-classic")
            .cloned();
        let ide_app = apps.iter().find(|a| a.id == "antigravity-ide").cloned();
        let bridge_port = self.bridge.bound_port();

        let email = account.email.clone();
        let name = account.name.clone();
        let secret_for_blocking = secret.clone();

        let (classic_status, ide_status) = if self.is_test {
            (
                matches!(parsed_target, SwitchTarget::Classic | SwitchTarget::Both).then(|| {
                    ClientSwitchStatus {
                        mode: "written_offline".to_string(),
                        restarted_client: false,
                        detail: "test mode switch".to_string(),
                    }
                }),
                matches!(parsed_target, SwitchTarget::Ide | SwitchTarget::Both).then(|| {
                    ClientSwitchStatus {
                        mode: "written_offline".to_string(),
                        restarted_client: false,
                        detail: "test mode switch".to_string(),
                    }
                }),
            )
        } else {
            tokio::task::spawn_blocking(
                move || -> Result<(Option<ClientSwitchStatus>, Option<ClientSwitchStatus>)> {
                    let c_res =
                        if matches!(parsed_target, SwitchTarget::Classic | SwitchTarget::Both) {
                            let payload = ClassicCredentialPayload::from_account(
                                &email,
                                &secret_for_blocking,
                            );
                            match hot_switch_classic(
                                &payload,
                                classic_app.as_ref(),
                                bridge_port,
                                allow_restart_fallback,
                            ) {
                                Ok(status) => Some(status),
                                Err(err)
                                    if cfg!(not(windows))
                                        && parsed_target == SwitchTarget::Both
                                        && default_ide_state_db_path()
                                            .is_some_and(|p| p.is_file()) =>
                                {
                                    Some(ClientSwitchStatus {
                                        mode: "skipped".to_string(),
                                        restarted_client: false,
                                        detail: format!(
                                            "Secret Service пропущен ({err}); используется база state.vscdb."
                                        ),
                                    })
                                }
                                Err(err) => return Err(err.into()),
                            }
                        } else {
                            None
                        };

                    let i_res = if matches!(parsed_target, SwitchTarget::Ide | SwitchTarget::Both) {
                        let db_path = default_ide_state_db_path().ok_or_else(|| {
                            DesktopError::NotFound(
                                "Конфигурационная папка Antigravity IDE не найдена".to_string(),
                            )
                        })?;
                        if db_path.is_file() {
                            Some(switch_ide_account(
                                &db_path,
                                &email,
                                name.as_deref(),
                                &secret_for_blocking,
                                ide_app.as_ref(),
                                bridge_port,
                            )?)
                        } else if parsed_target == SwitchTarget::Ide {
                            return Err(DesktopError::NotFound(format!(
                                "База Antigravity IDE не найдена по пути `{}`",
                                db_path.display()
                            )));
                        } else {
                            Some(ClientSwitchStatus {
                                mode: "skipped".to_string(),
                                restarted_client: false,
                                detail: "Antigravity IDE state.vscdb не найден — пропущено."
                                    .to_string(),
                            })
                        }
                    } else {
                        None
                    };

                    Ok((c_res, i_res))
                },
            )
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("switch task failed: {e}")))??
        };

        let now_ms = unix_millis_u64();
        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            c.active_antigravity_account_id = Some(account.id.clone());
            if let Some(acc) = c
                .antigravity_accounts
                .iter_mut()
                .find(|a| a.id == account.id)
            {
                acc.last_used_ms = now_ms;
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!(
                "Switched Antigravity account to `{}` (target={}, classic={:?}, ide={:?})",
                account.email,
                target,
                classic_status.as_ref().map(|s| s.mode.as_str()),
                ide_status.as_ref().map(|s| s.mode.as_str())
            ),
        );

        Ok(AntigravitySwitchResult {
            account_id: account.id,
            email: account.email,
            target: target.to_string(),
            classic: classic_status,
            ide: ide_status,
        })
    }

    pub async fn refresh_antigravity_quotas(
        &self,
        account_id: Option<String>,
    ) -> Result<Vec<AntigravityAccount>> {
        self.sync_live_antigravity_tokens().await;
        let targets: Vec<AntigravityAccount> = {
            let accounts = self.snapshot_config().antigravity_accounts;
            match account_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => accounts.into_iter().filter(|a| a.id == id).collect(),
                None => accounts,
            }
        };

        if self.is_test {
            return Ok(self.snapshot_config().antigravity_accounts);
        }

        let bridge_port = Some(self.bridge.bound_port());
        let mut updates: Vec<(String, Option<String>, AntigravityQuotaSnapshot)> =
            Vec::with_capacity(targets.len());

        for acc in targets {
            let secret = match self.resolve_fresh_account_token(&acc.id, false).await {
                Ok(s) => s,
                Err(e) => {
                    let mut snap = acc.quota.unwrap_or_default();
                    snap.error = Some(redact_secrets(&e.to_string()));
                    updates.push((acc.id, acc.project_id, snap));
                    continue;
                }
            };

            let mut quota_res = fetch_antigravity_quota(
                &secret.access_token,
                acc.project_id.as_deref(),
                bridge_port,
            )
            .await;

            if let Err(ref err) = quota_res
                && err.to_string().contains("HTTP 401")
                && let Ok(refreshed) = self.resolve_fresh_account_token(&acc.id, true).await
                && refreshed.access_token != secret.access_token
            {
                quota_res = fetch_antigravity_quota(
                    &refreshed.access_token,
                    acc.project_id.as_deref(),
                    bridge_port,
                )
                .await;
            }

            match quota_res {
                Ok((proj, mut snap)) => {
                    snap.token_expired = false;
                    snap.error = None;
                    let mut merged = merge_quota_snapshots(acc.quota.as_ref(), snap);
                    merged.token_expired = false;
                    merged.error = None;
                    updates.push((acc.id, proj.or(acc.project_id), merged));
                }
                Err(err) => {
                    let mut snap = acc.quota.unwrap_or_default();
                    let raw_msg = redact_secrets(&err.to_string());
                    if raw_msg.contains("HTTP 401") {
                        snap.token_expired = true;
                        snap.error =
                            Some("Квоты из кэша — 1-часовой токен доступа истёк".to_string());
                        self.logger.push(
                            LogLevel::Warn,
                            "Antigravity",
                            format!(
                                "Quota refresh returned HTTP 401 for `{}`: preserving cached tier/models with token_expired=true",
                                acc.email
                            ),
                        );
                    } else {
                        snap.token_expired = false;
                        snap.error = Some(raw_msg);
                    }
                    updates.push((acc.id, acc.project_id, snap));
                }
            }
        }

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            for (id, proj, snap) in updates {
                if let Some(acc) = c.antigravity_accounts.iter_mut().find(|a| a.id == id) {
                    acc.project_id = proj;
                    acc.quota = Some(snap);
                }
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.refresh_tray_now();
        Ok(updated_cfg.antigravity_accounts)
    }

    pub async fn delete_antigravity_account(&self, account_id: &str) -> Result<bool> {
        let id_clean = account_id.trim();
        let (removed, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let before = cfg.antigravity_accounts.len();
            cfg.antigravity_accounts.retain(|a| a.id != id_clean);
            let removed = cfg.antigravity_accounts.len() < before;
            if cfg.active_antigravity_account_id.as_deref() == Some(id_clean) {
                cfg.active_antigravity_account_id = None;
            }
            (removed, cfg.clone())
        };
        if removed {
            let _ = self.secrets.delete(&Self::account_secret_key(id_clean));
            self.persist_config(&updated_cfg)?;
            self.refresh_tray_now();
        }
        Ok(removed)
    }

    pub async fn save_antigravity_oauth_client(
        &self,
        client_id: Option<String>,
        client_secret: Option<String>,
    ) -> Result<bool> {
        let cid = client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let csec = client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        match (cid, csec) {
            (Some(id), Some(sec)) => {
                self.secrets.put(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY, &id)?;
                self.secrets.put(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY, &sec)?;
                Ok(true)
            }
            (None, None) => {
                let _ = self.secrets.delete(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY);
                let _ = self.secrets.delete(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY);
                Ok(false)
            }
            _ => Err(DesktopError::InvalidInput(
                "Укажите оба поля (OAuth Client ID и Client Secret) или оставьте оба пустыми для очистки."
                    .to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_account(id: &str, email: &str) -> AntigravityAccount {
        AntigravityAccount {
            id: id.to_string(),
            email: email.to_string(),
            name: None,
            project_id: None,
            expiry_iso: None,
            source: "classic".to_string(),
            last_used_ms: 0,
            quota: None,
        }
    }

    #[test]
    fn active_account_is_not_clobbered_by_stale_onboarding_email_after_classic_switch() {
        let accounts = vec![
            sample_account("ag-alice-1", "alice@example.com"),
            sample_account("ag-bob-2", "bob@example.com"),
        ];

        // User switched Classic to Bob; Credential Manager now reports Bob, while IDE & app_storage.json still say Alice.
        let active = reconcile_active_antigravity_account_id(
            &accounts,
            Some("ag-bob-2"),
            Some("BOB@Example.COM "),
            Some("alice@example.com"),
            Some("alice@example.com"),
        );
        assert_eq!(active.as_deref(), Some("ag-bob-2"));
    }

    #[test]
    fn active_account_is_not_clobbered_when_no_live_clients_are_readable() {
        let accounts = vec![
            sample_account("ag-alice-1", "alice@example.com"),
            sample_account("ag-bob-2", "bob@example.com"),
        ];

        // Classic & IDE unavailable, stale onboarding email says Alice -> keep Bob.
        let active = reconcile_active_antigravity_account_id(
            &accounts,
            Some("ag-bob-2"),
            None,
            None,
            Some("alice@example.com"),
        );
        assert_eq!(active.as_deref(), Some("ag-bob-2"));
    }

    #[test]
    fn external_account_switch_updates_active_id_and_handles_case_whitespace() {
        let accounts = vec![
            sample_account("ag-alice-1", "alice@example.com"),
            sample_account("ag-bob-2", "bob@example.com"),
            sample_account("ag-carol-3", "carol@example.com"),
        ];

        // Stored was Alice, user signed in externally as Carol in Classic.
        let active = reconcile_active_antigravity_account_id(
            &accounts,
            Some("ag-alice-1"),
            Some("  Carol@Example.com "),
            None,
            Some("alice@example.com"),
        );
        assert_eq!(active.as_deref(), Some("ag-carol-3"));
    }

    #[test]
    fn fresh_scan_and_stale_id_resolve_from_live_credentials_in_priority_order() {
        let accounts = vec![
            sample_account("ag-alice-1", "alice@example.com"),
            sample_account("ag-bob-2", "bob@example.com"),
        ];

        // Fresh scan (`None`) picks Classic over IDE and onboarding.
        assert_eq!(
            reconcile_active_antigravity_account_id(
                &accounts,
                None,
                Some("bob@example.com"),
                Some("alice@example.com"),
                Some("alice@example.com"),
            )
            .as_deref(),
            Some("ag-bob-2")
        );

        // Stale/deleted ID falls back to IDE when Classic is absent.
        assert_eq!(
            reconcile_active_antigravity_account_id(
                &accounts,
                Some("ag-deleted-99"),
                None,
                Some(" ALICE@EXAMPLE.COM "),
                None,
            )
            .as_deref(),
            Some("ag-alice-1")
        );

        // Legacy email stored as ID normalizes cleanly to canonical `id`.
        assert_eq!(
            resolve_valid_active_account_id(&accounts, Some("  BOB@example.com ")).as_deref(),
            Some("ag-bob-2")
        );
    }
}
