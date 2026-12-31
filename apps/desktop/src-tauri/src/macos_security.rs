use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricsStatus {
    pub available: bool,
    pub biometry_type: String,
    pub watch_available: bool,
    pub secure_enclave_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwarePublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

static CLIPBOARD_GENERATION: AtomicU64 = AtomicU64::new(0);
static SYSTEM_LOCK_HANDLER: OnceLock<Mutex<Option<Box<dyn Fn(&str) + Send + Sync>>>> =
    OnceLock::new();
static DEEP_LINK_HANDLER: OnceLock<Mutex<Option<Box<dyn Fn(&str) + Send + Sync>>>> =
    OnceLock::new();

#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::{c_char, CStr, CString};

    extern "C" {
        pub fn passluma_free_string(ptr: *mut c_char);
        pub fn passluma_biometrics_status() -> *mut c_char;
        pub fn passluma_biometrics_authenticate(reason: *const c_char) -> i32;
        pub fn passluma_biometrics_store_key(account: *const c_char, secret: *const c_char) -> i32;
        pub fn passluma_biometrics_has_key(account: *const c_char) -> i32;
        pub fn passluma_biometrics_load_key(
            account: *const c_char,
            reason: *const c_char,
        ) -> *mut c_char;
        pub fn passluma_biometrics_clear_key(account: *const c_char) -> i32;
        pub fn passluma_se_dpop_has_key() -> i32;
        pub fn passluma_se_dpop_get_or_create_public_jwk() -> *mut c_char;
        pub fn passluma_se_dpop_sign(payload_b64url: *const c_char) -> *mut c_char;
        pub fn passluma_se_dpop_delete_key() -> i32;
        pub fn passluma_clipboard_copy_concealed(text: *const c_char, local_only: i32) -> i32;
        pub fn passluma_clipboard_clear(only_if_unchanged: i32) -> i32;
        pub fn passluma_keychain_set(account: *const c_char, value: *const c_char) -> i32;
        pub fn passluma_keychain_get(account: *const c_char) -> *mut c_char;
        pub fn passluma_keychain_delete(account: *const c_char) -> i32;
        pub fn passluma_keychain_wipe_all() -> i32;
        pub fn passluma_register_lock_observer(cb: extern "C" fn(*const c_char));
        pub fn passluma_register_url_observer(cb: extern "C" fn(*const c_char));
        pub fn passluma_write_safari_sync_state(signed_in: i32, email: *const c_char) -> i32;
        pub fn passluma_sync_autofill_catalog(catalog_json: *const c_char) -> i32;
        pub fn passluma_clear_autofill_catalog() -> i32;
        pub fn passluma_open_url(url: *const c_char) -> i32;
    }

    pub fn take_c_string(ptr: *mut c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        unsafe {
            let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            passluma_free_string(ptr);
            Some(s)
        }
    }

    pub fn to_cstring(s: &str) -> Result<CString, String> {
        CString::new(s).map_err(|_| "String contains interior NUL byte".to_string())
    }
}

#[cfg(target_os = "macos")]
extern "C" fn on_native_system_lock(reason_ptr: *const std::ffi::c_char) {
    let reason = if reason_ptr.is_null() {
        "system_lock".to_string()
    } else {
        unsafe { std::ffi::CStr::from_ptr(reason_ptr) }
            .to_string_lossy()
            .into_owned()
    };
    if let Some(cell) = SYSTEM_LOCK_HANDLER.get() {
        if let Ok(guard) = cell.lock() {
            if let Some(cb) = guard.as_ref() {
                cb(&reason);
            }
        }
    }
}

#[cfg(target_os = "macos")]
extern "C" fn on_native_deep_link(url_ptr: *const std::ffi::c_char) {
    if url_ptr.is_null() {
        return;
    }
    let url = unsafe { std::ffi::CStr::from_ptr(url_ptr) }
        .to_string_lossy()
        .into_owned();
    if let Some(cell) = DEEP_LINK_HANDLER.get() {
        if let Ok(guard) = cell.lock() {
            if let Some(cb) = guard.as_ref() {
                cb(&url);
            }
        }
    }
}

pub fn register_deep_link_listener<F>(handler: F)
where
    F: Fn(&str) + Send + Sync + 'static,
{
    let cell = DEEP_LINK_HANDLER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(Box::new(handler));
    }
    #[cfg(target_os = "macos")]
    unsafe {
        ffi::passluma_register_url_observer(on_native_deep_link);
    }
}

pub fn write_safari_sync_state(signed_in: bool, email: Option<&str>) -> bool {
    #[cfg(target_os = "macos")]
    {
        match email {
            Some(addr) => match ffi::to_cstring(addr) {
                Ok(c_email) => unsafe {
                    ffi::passluma_write_safari_sync_state(i32::from(signed_in), c_email.as_ptr())
                        == 1
                },
                Err(_) => false,
            },
            None => unsafe {
                ffi::passluma_write_safari_sync_state(i32::from(signed_in), std::ptr::null()) == 1
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (signed_in, email);
        false
    }
}

pub fn sync_autofill_catalog(catalog_json: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        match ffi::to_cstring(catalog_json) {
            Ok(c_json) => unsafe { ffi::passluma_sync_autofill_catalog(c_json.as_ptr()) == 1 },
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = catalog_json;
        false
    }
}

pub fn clear_autofill_catalog() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { ffi::passluma_clear_autofill_catalog() == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

pub fn open_external_url(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let c_url = ffi::to_cstring(url)?;
        if unsafe { ffi::passluma_open_url(c_url.as_ptr()) } == 1 {
            Ok(())
        } else {
            Err("Unable to open URL".to_string())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
        Err("Opening external URLs requires macOS".to_string())
    }
}

pub fn register_system_lock_listener<F>(handler: F)
where
    F: Fn(&str) + Send + Sync + 'static,
{
    let cell = SYSTEM_LOCK_HANDLER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(Box::new(handler));
    }
    #[cfg(target_os = "macos")]
    unsafe {
        ffi::passluma_register_lock_observer(on_native_system_lock);
    }
}

pub fn biometrics_status() -> BiometricsStatus {
    #[cfg(target_os = "macos")]
    {
        let raw = unsafe { ffi::take_c_string(ffi::passluma_biometrics_status()) };
        if let Some(json) = raw {
            if let Ok(parsed) = serde_json::from_str::<BiometricsStatus>(&json) {
                return parsed;
            }
        }
    }
    BiometricsStatus {
        available: false,
        biometry_type: "none".to_string(),
        watch_available: false,
        secure_enclave_available: false,
    }
}

pub fn biometrics_authenticate(reason: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_reason = ffi::to_cstring(reason)?;
        let ok = unsafe { ffi::passluma_biometrics_authenticate(c_reason.as_ptr()) };
        Ok(ok == 1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        Ok(false)
    }
}

pub fn biometrics_store_vault_key(account: &str, secret: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_account = ffi::to_cstring(account)?;
        let mut secret_copy = secret.to_string();
        let c_secret = ffi::to_cstring(&secret_copy)?;
        let ok =
            unsafe { ffi::passluma_biometrics_store_key(c_account.as_ptr(), c_secret.as_ptr()) };
        secret_copy.zeroize();
        Ok(ok == 1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (account, secret);
        Ok(false)
    }
}

pub fn biometrics_has_vault_key(account: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_account = ffi::to_cstring(account)?;
        let ok = unsafe { ffi::passluma_biometrics_has_key(c_account.as_ptr()) };
        Ok(ok == 1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        Ok(false)
    }
}

pub fn biometrics_load_vault_key(account: &str, reason: &str) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let c_account = ffi::to_cstring(account)?;
        let c_reason = ffi::to_cstring(reason)?;
        let raw = unsafe {
            ffi::take_c_string(ffi::passluma_biometrics_load_key(
                c_account.as_ptr(),
                c_reason.as_ptr(),
            ))
        };
        Ok(raw)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (account, reason);
        Ok(None)
    }
}

pub fn biometrics_clear_vault_key(account: Option<&str>) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let ok = match account {
            Some(acc) => {
                let c_acc = ffi::to_cstring(acc)?;
                unsafe { ffi::passluma_biometrics_clear_key(c_acc.as_ptr()) }
            }
            None => unsafe { ffi::passluma_biometrics_clear_key(std::ptr::null()) },
        };
        Ok(ok == 1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        Ok(true)
    }
}

pub fn se_dpop_has_key() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { ffi::passluma_se_dpop_has_key() == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub fn se_dpop_get_or_create_public_jwk() -> Option<HardwarePublicJwk> {
    #[cfg(target_os = "macos")]
    {
        let raw = unsafe { ffi::take_c_string(ffi::passluma_se_dpop_get_or_create_public_jwk()) }?;
        serde_json::from_str::<HardwarePublicJwk>(&raw).ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub fn se_dpop_sign(payload_b64url: &str) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let c_payload = ffi::to_cstring(payload_b64url)?;
        let sig = unsafe { ffi::take_c_string(ffi::passluma_se_dpop_sign(c_payload.as_ptr())) };
        sig.ok_or_else(|| "Secure Enclave DPoP signing unavailable".to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = payload_b64url;
        Err("Secure Enclave DPoP is only available on macOS".to_string())
    }
}

pub fn se_dpop_delete_key() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { ffi::passluma_se_dpop_delete_key() == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

pub fn clipboard_copy_concealed(
    text: &str,
    clear_after_seconds: u64,
    local_only: bool,
) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_text = ffi::to_cstring(text)?;
        let ok = unsafe {
            ffi::passluma_clipboard_copy_concealed(c_text.as_ptr(), i32::from(local_only)) == 1
        };
        if ok && clear_after_seconds > 0 {
            let clamped = clear_after_seconds.clamp(1, 600);
            let gen = CLIPBOARD_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(clamped));
                if CLIPBOARD_GENERATION.load(Ordering::SeqCst) == gen {
                    unsafe {
                        let _ = ffi::passluma_clipboard_clear(1);
                    }
                }
            });
        }
        Ok(ok)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (text, clear_after_seconds, local_only);
        Ok(false)
    }
}

pub fn clipboard_clear(only_if_unchanged: bool) -> bool {
    CLIPBOARD_GENERATION.fetch_add(1, Ordering::SeqCst);
    #[cfg(target_os = "macos")]
    {
        unsafe { ffi::passluma_clipboard_clear(if only_if_unchanged { 1 } else { 0 }) == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = only_if_unchanged;
        true
    }
}

pub fn keychain_set(account: &str, value: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_acc = ffi::to_cstring(account)?;
        let c_val = ffi::to_cstring(value)?;
        Ok(unsafe { ffi::passluma_keychain_set(c_acc.as_ptr(), c_val.as_ptr()) == 1 })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (account, value);
        Ok(false)
    }
}

pub fn keychain_get(account: &str) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let c_acc = ffi::to_cstring(account)?;
        Ok(unsafe { ffi::take_c_string(ffi::passluma_keychain_get(c_acc.as_ptr())) })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        Ok(None)
    }
}

pub fn keychain_delete(account: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let c_acc = ffi::to_cstring(account)?;
        Ok(unsafe { ffi::passluma_keychain_delete(c_acc.as_ptr()) == 1 })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        Ok(true)
    }
}

pub fn keychain_wipe_all() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { ffi::passluma_keychain_wipe_all() == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn biometrics_status_returns_valid_struct() {
        let status = biometrics_status();
        assert!(!status.biometry_type.is_empty());
    }

    #[test]
    fn clipboard_clear_increments_generation_and_succeeds() {
        let before = CLIPBOARD_GENERATION.load(Ordering::SeqCst);
        let _ = clipboard_clear(true);
        assert!(CLIPBOARD_GENERATION.load(Ordering::SeqCst) > before);
    }
}
