mod db;
mod macos_security;

use db::{StoredPendingMutation, StoredVaultItemRow, SyncPageInput, VaultDb};
use macos_security::{BiometricsStatus, HardwarePublicJwk};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};

#[tauri::command]
fn db_save_vault_meta(
    db: State<'_, VaultDb>,
    owner_key: String,
    vault_id: String,
    key_version: i64,
    revision: i64,
    envelope_json: String,
) -> Result<(), String> {
    db.save_vault_meta(&owner_key, &vault_id, key_version, revision, &envelope_json)
}

#[tauri::command]
fn db_load_vault_meta(db: State<'_, VaultDb>, owner_key: String) -> Result<Option<String>, String> {
    db.load_vault_meta(&owner_key)
}

#[tauri::command]
fn db_list_vault_items(
    db: State<'_, VaultDb>,
    vault_id: String,
) -> Result<Vec<StoredVaultItemRow>, String> {
    db.list_active_items(&vault_id)
}

#[tauri::command]
fn db_upsert_vault_item(
    db: State<'_, VaultDb>,
    item_id: String,
    vault_id: String,
    key_version: i64,
    revision: i64,
    client_revision: i64,
    envelope_json: String,
) -> Result<(), String> {
    db.upsert_local_item(
        &item_id,
        &vault_id,
        key_version,
        revision,
        client_revision,
        &envelope_json,
    )
}

#[tauri::command]
fn db_mark_item_deleted(
    db: State<'_, VaultDb>,
    item_id: String,
    deleted_at: i64,
) -> Result<(), String> {
    db.mark_item_deleted(&item_id, deleted_at)
}

#[tauri::command]
fn db_enqueue_mutation(
    db: State<'_, VaultDb>,
    mutation: StoredPendingMutation,
) -> Result<(), String> {
    db.enqueue_mutation(&mutation)
}

#[tauri::command]
fn db_list_pending_mutations(
    db: State<'_, VaultDb>,
    vault_id: String,
) -> Result<Vec<StoredPendingMutation>, String> {
    db.list_pending_mutations(&vault_id)
}

#[tauri::command]
fn db_ack_mutation(
    db: State<'_, VaultDb>,
    mutation_id: String,
    item_id: String,
    revision: i64,
    sequence: i64,
) -> Result<(), String> {
    db.ack_mutation(&mutation_id, &item_id, revision, sequence)
}

#[tauri::command]
fn db_remove_mutation(db: State<'_, VaultDb>, mutation_id: String) -> Result<(), String> {
    db.remove_mutation(&mutation_id)
}

#[tauri::command]
fn db_get_sync_cursor(db: State<'_, VaultDb>, vault_id: String) -> Result<Option<String>, String> {
    db.get_sync_cursor(&vault_id)
}

#[tauri::command]
fn db_clear_sync_cursor(db: State<'_, VaultDb>, vault_id: String) -> Result<(), String> {
    db.clear_sync_cursor(&vault_id)
}

#[tauri::command]
fn db_apply_sync_pages(
    db: State<'_, VaultDb>,
    pages: Vec<SyncPageInput>,
    final_cursor: String,
    head: i64,
) -> Result<(), String> {
    db.apply_sync_pages(&pages, &final_cursor, head)
}

#[tauri::command]
fn db_wipe_all(db: State<'_, VaultDb>) -> Result<(), String> {
    db.wipe_all()
}

#[tauri::command]
fn biometrics_status() -> BiometricsStatus {
    macos_security::biometrics_status()
}

#[tauri::command]
fn biometrics_authenticate(reason: String) -> Result<bool, String> {
    macos_security::biometrics_authenticate(&reason)
}

#[tauri::command]
fn biometrics_store_vault_key(
    db: State<'_, VaultDb>,
    account: String,
    secret: String,
) -> Result<bool, String> {
    if macos_security::biometrics_store_vault_key(&account, &secret).unwrap_or(false) {
        let _ = db.kv_delete(&format!("bio:{account}"));
        return Ok(true);
    }
    if account.starts_with("recovery:") {
        return Err("Biometric recovery requires a Touch ID protected Keychain item".into());
    }
    db.kv_set(&format!("bio:{account}"), &secret)?;
    Ok(true)
}

#[tauri::command]
fn biometrics_has_vault_key(db: State<'_, VaultDb>, account: String) -> Result<bool, String> {
    if macos_security::biometrics_has_vault_key(&account).unwrap_or(false) {
        return Ok(true);
    }
    if account.starts_with("recovery:") {
        return Ok(false);
    }
    Ok(db.kv_get(&format!("bio:{account}"))?.is_some())
}

#[tauri::command]
fn biometrics_load_vault_key(
    db: State<'_, VaultDb>,
    account: String,
    reason: String,
) -> Result<Option<String>, String> {
    if macos_security::biometrics_has_vault_key(&account).unwrap_or(false) {
        return macos_security::biometrics_load_vault_key(&account, &reason);
    }
    if account.starts_with("recovery:") {
        return Ok(None);
    }
    if db.kv_get(&format!("bio:{account}"))?.is_none() {
        return Ok(None);
    }
    if !macos_security::biometrics_authenticate(&reason)? {
        return Ok(None);
    }
    db.kv_get(&format!("bio:{account}"))
}

#[tauri::command]
fn biometrics_clear_vault_key(
    db: State<'_, VaultDb>,
    account: Option<String>,
) -> Result<bool, String> {
    let cleared = macos_security::biometrics_clear_vault_key(account.as_deref());
    if account
        .as_deref()
        .is_some_and(|key| key.starts_with("recovery:"))
        && !cleared?
    {
        return Err("Could not remove biometric recovery".into());
    }
    match account {
        Some(acc) => {
            db.kv_delete(&format!("bio:{acc}"))?;
        }
        None => {
            db.kv_delete_prefix("bio:")?;
        }
    }
    Ok(true)
}

#[tauri::command]
fn se_dpop_has_key() -> bool {
    macos_security::se_dpop_has_key()
}

#[tauri::command]
fn se_dpop_get_or_create_public_jwk() -> Option<HardwarePublicJwk> {
    macos_security::se_dpop_get_or_create_public_jwk()
}

#[tauri::command]
fn se_dpop_sign(payload_b64url: String) -> Result<String, String> {
    macos_security::se_dpop_sign(&payload_b64url)
}

#[tauri::command]
fn se_dpop_delete_key() -> bool {
    macos_security::se_dpop_delete_key()
}

#[tauri::command]
fn clipboard_copy_concealed(
    text: String,
    clear_after_seconds: u64,
    local_only: bool,
) -> Result<bool, String> {
    macos_security::clipboard_copy_concealed(&text, clear_after_seconds, local_only)
}

#[tauri::command]
fn save_export(data: Vec<u8>, extension: String) -> Result<bool, String> {
    if extension != "zip" && extension != "json" {
        return Err("Invalid export type".into());
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn passluma_save_export(bytes: *const u8, length: usize, zip: i32) -> i32;
        }
        return match unsafe {
            passluma_save_export(data.as_ptr(), data.len(), i32::from(extension == "zip"))
        } {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err("Unable to save export".into()),
        };
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = data;
        Err("File export requires macOS".into())
    }
}

#[tauri::command]
fn save_file_bytes(data: Vec<u8>, file_name: String) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_name = std::ffi::CString::new(file_name)
            .map_err(|_| "Invalid file name".to_string())?;
        unsafe extern "C" {
            fn passluma_save_file_bytes(
                bytes: *const u8,
                length: usize,
                file_name: *const std::ffi::c_char,
            ) -> i32;
        }
        return match unsafe {
            passluma_save_file_bytes(data.as_ptr(), data.len(), c_name.as_ptr())
        } {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err("Unable to save file".into()),
        };
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data, file_name);
        Err("File saving requires macOS".into())
    }
}

#[tauri::command]
fn write_safari_sync_state(signed_in: bool, email: Option<String>) -> bool {
    macos_security::write_safari_sync_state(signed_in, email.as_deref())
}

#[tauri::command]
fn sync_autofill_catalog(catalog_json: String) -> bool {
    macos_security::sync_autofill_catalog(&catalog_json)
}

#[tauri::command]
fn clear_autofill_catalog() -> bool {
    macos_security::clear_autofill_catalog()
}

#[tauri::command]
fn open_support(page: String) -> Result<(), String> {
    let url = match page.as_str() {
        "guide" => "https://passluma.com/support",
        "troubleshooting" => "https://passluma.com/support#troubleshooting",
        "privacy" => "https://passluma.com/privacy",
        "terms" => "https://passluma.com/privacy#terms",
        _ => return Err("Unknown support page".into()),
    };
    macos_security::open_external_url(url)
}

#[tauri::command]
fn clipboard_clear(only_if_unchanged: bool) -> bool {
    macos_security::clipboard_clear(only_if_unchanged)
}

#[tauri::command]
fn session_store_save(db: State<'_, VaultDb>, key: String, value: String) -> Result<bool, String> {
    if macos_security::keychain_set(&key, &value).unwrap_or(false) {
        let _ = db.kv_delete(&format!("sess:{key}"));
        return Ok(true);
    }
    if key.starts_with("pin:") {
        return Err("PIN unlock requires Keychain access".into());
    }
    db.kv_set(&format!("sess:{key}"), &value)?;
    Ok(true)
}

#[tauri::command]
fn session_store_load(db: State<'_, VaultDb>, key: String) -> Result<Option<String>, String> {
    if let Ok(Some(v)) = macos_security::keychain_get(&key) {
        return Ok(Some(v));
    }
    if key.starts_with("pin:") {
        return Ok(None);
    }
    db.kv_get(&format!("sess:{key}"))
}

#[tauri::command]
fn session_store_delete(db: State<'_, VaultDb>, key: String) -> Result<bool, String> {
    let removed = macos_security::keychain_delete(&key);
    if key.starts_with("pin:") && !removed? {
        return Err("Unable to clear PIN from Keychain".into());
    }
    db.kv_delete(&format!("sess:{key}"))?;
    Ok(true)
}

#[tauri::command]
fn session_store_wipe(db: State<'_, VaultDb>) -> Result<bool, String> {
    let _ = macos_security::keychain_wipe_all();
    db.kv_delete_prefix("sess:")?;
    db.kv_delete_prefix("bio:")?;
    Ok(true)
}

#[derive(serde::Serialize, Clone)]
struct TurnstileResultPayload {
    ok: bool,
    token: Option<String>,
    reason: Option<String>,
}

fn extract_turnstile_token_from_fragment(fragment: &str) -> Option<String> {
    for pair in fragment.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "turnstileToken" && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[tauri::command]
fn auth_close_turnstile_check(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("turnstile-check") {
        let _ = win.close();
    }
    Ok(())
}

#[tauri::command]
fn auth_open_turnstile_check(app: tauri::AppHandle, verify_url: String) -> Result<(), String> {
    let parsed =
        tauri::Url::parse(&verify_url).map_err(|_| "Invalid verification URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err("Verification URL must use HTTPS".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    let allowed_host = host == "passluma.com" || host.ends_with(".passluma.com");
    if !allowed_host || parsed.path() != "/verify-browser.html" {
        return Err("Untrusted verification URL".to_string());
    }

    if let Some(existing) = app.get_webview_window("turnstile-check") {
        let _ = existing.close();
    }

    let delivered = Arc::new(AtomicBool::new(false));
    let nav_delivered = Arc::clone(&delivered);
    let nav_app = app.clone();

    let win = WebviewWindowBuilder::new(&app, "turnstile-check", WebviewUrl::External(parsed))
        .title("Security check")
        .inner_size(420.0, 500.0)
        .resizable(false)
        .minimizable(false)
        .maximizable(false)
        .always_on_top(true)
        .center()
        // Prevent third-party Turnstile scripts from calling RTCPeerConnection/mDNS
        // inside WKWebView, which triggers macOS's "find devices on local networks" prompt.
        .initialization_script_for_all_frames(
            "try { Object.defineProperty(window, 'RTCPeerConnection', { value: undefined, configurable: false }); Object.defineProperty(window, 'webkitRTCPeerConnection', { value: undefined, configurable: false }); Object.defineProperty(window, 'RTCDataChannel', { value: undefined, configurable: false }); } catch (_) {}",
        )
        .on_navigation(move |url| {
            if url.scheme() == "passluma" && url.host_str() == Some("turnstile") {
                if !nav_delivered.swap(true, Ordering::SeqCst) {
                    let token = url
                        .fragment()
                        .and_then(extract_turnstile_token_from_fragment);
                    let payload = match token {
                        Some(tok) => TurnstileResultPayload {
                            ok: true,
                            token: Some(tok),
                            reason: None,
                        },
                        None => TurnstileResultPayload {
                            ok: false,
                            token: None,
                            reason: Some("missing_token".to_string()),
                        },
                    };
                    let _ = nav_app.emit("passluma://turnstile-result", payload);
                    if let Some(w) = nav_app.get_webview_window("turnstile-check") {
                        let _ = w.close();
                    }
                }
                return false;
            }
            url.scheme() == "https" || url.scheme() == "about"
        })
        .build()
        .map_err(|e| format!("Could not open security check: {e}"))?;

    let close_delivered = Arc::clone(&delivered);
    let close_app = app.clone();
    win.on_window_event(move |event| {
        if matches!(event, WindowEvent::Destroyed) && !close_delivered.swap(true, Ordering::SeqCst)
        {
            let _ = close_app.emit(
                "passluma://turnstile-result",
                TurnstileResultPayload {
                    ok: false,
                    token: None,
                    reason: Some("cancelled".to_string()),
                },
            );
        }
    });

    let _ = win.set_focus();
    Ok(())
}

fn trigger_quick_access(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let _ = app.emit("passluma://quick-access", ());
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let quick_access_shortcut =
        Shortcut::new(Some(Modifiers::SUPER | Modifiers::SHIFT), Code::KeyL);

    tauri::Builder::default()
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(move |app, shortcut, event| {
                    if event.state() == ShortcutState::Pressed && shortcut == &quick_access_shortcut
                    {
                        trigger_quick_access(app);
                    }
                })
                .build(),
        )
        .setup(move |app| {
            let app_data = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("Could not resolve app data dir: {e}"))?;
            let db_path = app_data.join("passluma-vault.db");
            let vault_db = VaultDb::open(db_path)?;
            app.manage(vault_db);

            // Register macOS Menu Bar quick-access tray icon & menu
            if let Ok(quick_item) = MenuItem::with_id(
                app,
                "quick_access",
                "Quick Access (⌘⇧L)",
                true,
                None::<&str>,
            ) {
                if let (Ok(open_item), Ok(lock_item), Ok(quit_item)) = (
                    MenuItem::with_id(app, "open_vault", "Open PassLuma", true, None::<&str>),
                    MenuItem::with_id(app, "lock_vault", "Lock Vault", true, None::<&str>),
                    MenuItem::with_id(app, "quit_app", "Quit PassLuma", true, None::<&str>),
                ) {
                    if let Ok(menu) =
                        Menu::with_items(app, &[&quick_item, &open_item, &lock_item, &quit_item])
                    {
                        let mut builder = TrayIconBuilder::new()
                            .menu(&menu)
                            .show_menu_on_left_click(true)
                            .tooltip("PassLuma")
                            .on_menu_event(|app_handle, event| match event.id.as_ref() {
                                "quick_access" => trigger_quick_access(app_handle),
                                "open_vault" => {
                                    if let Some(window) = app_handle.get_webview_window("main") {
                                        let _ = window.show();
                                        let _ = window.unminimize();
                                        let _ = window.set_focus();
                                    }
                                }
                                "lock_vault" => {
                                    let _ = macos_security::clipboard_clear(false);
                                    let _ = app_handle.emit(
                                        "passluma://system-lock",
                                        "menu_bar_lock".to_string(),
                                    );
                                }
                                "quit_app" => {
                                    let _ = macos_security::clipboard_clear(false);
                                    app_handle.exit(0);
                                }
                                _ => {}
                            });
                        if let Some(icon) = app.default_window_icon() {
                            builder = builder.icon(icon.clone());
                        }
                        let _ = builder.build(app);
                    }
                }
            }

            // Register global Cmd+Shift+L hotkey (best-effort if already claimed by OS/app)
            let _ = app.global_shortcut().register(quick_access_shortcut);

            let handle = app.handle().clone();
            macos_security::register_system_lock_listener(move |reason| {
                let _ = handle.emit("passluma://system-lock", reason.to_string());
            });

            let url_handle = app.handle().clone();
            macos_security::register_deep_link_listener(move |url| {
                if let Some(window) = url_handle.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
                let _ = url_handle.emit("passluma://deep-link", url.to_string());
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            db_save_vault_meta,
            db_load_vault_meta,
            db_list_vault_items,
            db_upsert_vault_item,
            db_mark_item_deleted,
            db_enqueue_mutation,
            db_list_pending_mutations,
            db_ack_mutation,
            db_remove_mutation,
            db_get_sync_cursor,
            db_clear_sync_cursor,
            db_apply_sync_pages,
            db_wipe_all,
            biometrics_status,
            biometrics_authenticate,
            biometrics_store_vault_key,
            biometrics_has_vault_key,
            biometrics_load_vault_key,
            biometrics_clear_vault_key,
            se_dpop_has_key,
            se_dpop_get_or_create_public_jwk,
            se_dpop_sign,
            se_dpop_delete_key,
            save_export,
            save_file_bytes,
            write_safari_sync_state,
            sync_autofill_catalog,
            clear_autofill_catalog,
            open_support,
            clipboard_copy_concealed,
            clipboard_clear,
            session_store_save,
            session_store_load,
            session_store_delete,
            session_store_wipe,
            auth_open_turnstile_check,
            auth_close_turnstile_check,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PassLuma desktop application");
}
