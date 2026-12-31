import AppKit
import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication
import Security

private enum MacSecurityConfig {
  static let seDPoPService = "com.passluma.desktop.dpop.se"
  static let seDPoPAccount = "v1"
  static let biometricKeyService = "com.passluma.desktop.biometric-vault-key"
  static let sharedBiometricKeyService = "com.passluma.app.biometric-vault-key"
  static let sharedKeychainAccessGroup = "82CR736PX9.com.passluma.app"
  static let sessionService = "com.passluma.desktop.session"
  static let appGroupId = "group.com.passluma.app"
  static let safariSyncStateFile = "passluma-sync-state.json"
  static let autofillCatalogFile = "autofill-catalog.enc"
  static let autofillCatalogKeyService = "com.passluma.app.autofill.catalog-key"
  static let autofillCatalogKeyAccount = "v1"
  static let concealedPasteboardType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
  static let transientPasteboardType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
}

private func allocCString(_ string: String) -> UnsafeMutablePointer<CChar> {
  return strdup(string)
}

private func base64UrlEncode(_ data: Data) -> String {
  return data.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
}

private func base64UrlDecode(_ value: String) -> Data? {
  var normalized = value
    .replacingOccurrences(of: "-", with: "+")
    .replacingOccurrences(of: "_", with: "/")
  let remainder = normalized.count % 4
  if remainder > 0 {
    normalized += String(repeating: "=", count: 4 - remainder)
  }
  return Data(base64Encoded: normalized)
}

// MARK: - Keychain Helpers (Data Protection Keychain only — never triggers legacy Login Keychain prompts)

private func keychainSave(
  service: String,
  account: String,
  value: Data,
  accessGroup: String? = nil
) -> Bool {
  var deleteQuery: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
    kSecUseDataProtectionKeychain as String: true,
  ]
  if let accessGroup = accessGroup {
    deleteQuery[kSecAttrAccessGroup as String] = accessGroup
  }
  SecItemDelete(deleteQuery as CFDictionary)

  var addQuery: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
    kSecValueData as String: value,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    kSecUseDataProtectionKeychain as String: true,
  ]
  if let accessGroup = accessGroup {
    addQuery[kSecAttrAccessGroup as String] = accessGroup
  }
  let status = SecItemAdd(addQuery as CFDictionary, nil)
  return status == errSecSuccess
}

private func keychainRead(
  service: String,
  account: String,
  accessGroup: String? = nil
) -> Data? {
  var query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
    kSecReturnData as String: true,
    kSecMatchLimit as String: kSecMatchLimitOne,
    kSecUseDataProtectionKeychain as String: true,
  ]
  if let accessGroup = accessGroup {
    query[kSecAttrAccessGroup as String] = accessGroup
  }
  var result: AnyObject?
  let status = SecItemCopyMatching(query as CFDictionary, &result)
  guard status == errSecSuccess, let data = result as? Data else {
    return nil
  }
  return data
}

private func keychainDelete(
  service: String,
  account: String?,
  accessGroup: String? = nil
) -> Bool {
  var query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecUseDataProtectionKeychain as String: true,
  ]
  if let account = account {
    query[kSecAttrAccount as String] = account
  }
  if let accessGroup = accessGroup {
    query[kSecAttrAccessGroup as String] = accessGroup
  }
  let status = SecItemDelete(query as CFDictionary)
  return status == errSecSuccess || status == errSecItemNotFound
}

// MARK: - Secure Enclave DPoP Helpers

private func loadSecureEnclaveDPoPKey() -> SecureEnclave.P256.Signing.PrivateKey? {
  guard SecureEnclave.isAvailable else { return nil }
  guard let tokenData = keychainRead(
    service: MacSecurityConfig.seDPoPService,
    account: MacSecurityConfig.seDPoPAccount
  ) else {
    return nil
  }
  return try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: tokenData)
}

// MARK: - Concealed Clipboard State

private final class ClipboardState: @unchecked Sendable {
  static let shared = ClipboardState()
  private let lock = NSLock()
  private var lastCopiedChangeCount: Int?

  func setCopiedChangeCount(_ count: Int?) {
    lock.lock()
    defer { lock.unlock() }
    lastCopiedChangeCount = count
  }

  func currentCopiedChangeCount() -> Int? {
    lock.lock()
    defer { lock.unlock() }
    return lastCopiedChangeCount
  }
}

private func runOnMainSync<T>(_ work: () -> T) -> T {
  if Thread.isMainThread || !NSAppRunning() {
    return work()
  }
  return DispatchQueue.main.sync(execute: work)
}

private func NSAppRunning() -> Bool {
  return NSApp?.isRunning == true
}

private func clearPasteboardNow(onlyIfUnchanged: Bool) -> Bool {
  return runOnMainSync {
    let pb = NSPasteboard.general
    if onlyIfUnchanged {
      guard let expected = ClipboardState.shared.currentCopiedChangeCount(),
            pb.changeCount == expected
      else {
        return false
      }
    }
    pb.clearContents()
    ClipboardState.shared.setCopiedChangeCount(nil)
    return true
  }
}

// MARK: - System Sleep / Lock Observer

private typealias LockCallback = @convention(c) (UnsafePointer<CChar>) -> Void

private final class SystemLockMonitor: @unchecked Sendable {
  static let shared = SystemLockMonitor()
  private let lock = NSLock()
  private var registered = false
  private var callback: LockCallback?
  private var tokens: [NSObjectProtocol] = []

  func register(_ cb: @escaping LockCallback) {
    lock.lock()
    callback = cb
    let alreadyRegistered = registered
    registered = true
    lock.unlock()

    guard !alreadyRegistered else { return }

    let emit: @Sendable (String) -> Void = { [weak self] reason in
      // Clear concealed clipboard immediately on sleep or screen lock
      _ = clearPasteboardNow(onlyIfUnchanged: false)
      self?.lock.lock()
      let activeCb = self?.callback
      self?.lock.unlock()
      guard let activeCb = activeCb else { return }
      reason.withCString { cStr in
        activeCb(cStr)
      }
    }

    let wsCenter = NSWorkspace.shared.notificationCenter
    let t1 = wsCenter.addObserver(
      forName: NSWorkspace.screensDidSleepNotification,
      object: nil,
      queue: nil
    ) { _ in
      emit("screens_did_sleep")
    }
    let t2 = wsCenter.addObserver(
      forName: NSWorkspace.willSleepNotification,
      object: nil,
      queue: nil
    ) { _ in
      emit("system_will_sleep")
    }
    let t3 = wsCenter.addObserver(
      forName: NSWorkspace.sessionDidResignActiveNotification,
      object: nil,
      queue: nil
    ) { _ in
      emit("session_resigned_active")
    }
    let distCenter = DistributedNotificationCenter.default()
    let t4 = distCenter.addObserver(
      forName: Notification.Name("com.apple.screenIsLocked"),
      object: nil,
      queue: nil
    ) { _ in
      emit("screen_locked")
    }

    lock.lock()
    tokens = [t1, t2, t3, t4]
    lock.unlock()
  }
}

// MARK: - C FFI Exports

@_cdecl("passluma_free_string")
public func passluma_free_string(_ ptr: UnsafeMutablePointer<CChar>?) {
  guard let ptr = ptr else { return }
  free(ptr)
}

@_cdecl("passluma_biometrics_status")
public func passluma_biometrics_status() -> UnsafeMutablePointer<CChar> {
  let context = LAContext()
  var bioErr: NSError?
  let bioAvailable = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr)

  let biometryType: String
  switch context.biometryType {
  case .touchID:
    biometryType = "touch_id"
  case .faceID:
    biometryType = "face_id"
  case .opticID:
    biometryType = "optic_id"
  default:
    biometryType = "none"
  }

  var watchAvailable = false
  if #available(macOS 15.0, *) {
    let watchCtx = LAContext()
    var watchErr: NSError?
    watchAvailable = watchCtx.canEvaluatePolicy(.deviceOwnerAuthenticationWithWatch, error: &watchErr)
  }

  let available = bioAvailable || watchAvailable
  let effectiveType = bioAvailable ? biometryType : (watchAvailable ? "watch" : "none")
  let secureEnclaveAvailable = SecureEnclave.isAvailable

  let payload: [String: Any] = [
    "available": available,
    "biometryType": effectiveType,
    "watchAvailable": watchAvailable,
    "secureEnclaveAvailable": secureEnclaveAvailable,
  ]
  if let jsonData = try? JSONSerialization.data(withJSONObject: payload),
     let jsonString = String(data: jsonData, encoding: .utf8)
  {
    return allocCString(jsonString)
  }
  return allocCString("{\"available\":false,\"biometryType\":\"none\",\"watchAvailable\":false,\"secureEnclaveAvailable\":false}")
}

@_cdecl("passluma_biometrics_authenticate")
public func passluma_biometrics_authenticate(_ reasonPtr: UnsafePointer<CChar>?) -> Int32 {
  let reason = reasonPtr.map { String(cString: $0) } ?? "Unlock your PassLuma vault"
  let context = LAContext()
  context.localizedCancelTitle = "Cancel"

  let policy: LAPolicy
  var err: NSError?
  if #available(macOS 15.0, *),
     context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrWatch, error: &err)
  {
    policy = .deviceOwnerAuthenticationWithBiometricsOrWatch
  } else if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
    policy = .deviceOwnerAuthenticationWithBiometrics
  } else {
    return 0
  }

  let semaphore = DispatchSemaphore(value: 0)
  var succeeded = false
  context.evaluatePolicy(policy, localizedReason: reason) { ok, _ in
    succeeded = ok
    semaphore.signal()
  }
  semaphore.wait()
  return succeeded ? 1 : 0
}

// Recovery is opt-in. Invalidate the Keychain item when the enrolled fingerprints change.
private func recoveryQuery(_ account: String) -> [String: Any] {
  return [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: MacSecurityConfig.biometricKeyService,
    kSecAttrAccount as String: account,
    kSecUseDataProtectionKeychain as String: true
  ]
}

private func saveRecoveryCredential(account: String, value: Data) -> Bool {
  guard let policy = SecAccessControlCreateWithFlags(nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil) else { return false }
  var query = recoveryQuery(account)
  SecItemDelete(query as CFDictionary)
  query[kSecAttrAccessControl as String] = policy
  query[kSecValueData as String] = value
  return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
}

private func hasRecoveryCredential(account: String) -> Bool {
  let context = LAContext()
  context.interactionNotAllowed = true
  var query = recoveryQuery(account)
  query[kSecUseAuthenticationContext as String] = context
  query[kSecReturnAttributes as String] = true
  let status = SecItemCopyMatching(query as CFDictionary, nil)
  return status == errSecSuccess || status == errSecInteractionNotAllowed
}

@_cdecl("passluma_biometrics_store_key")
public func passluma_biometrics_store_key(
  _ accountPtr: UnsafePointer<CChar>?,
  _ secretPtr: UnsafePointer<CChar>?
) -> Int32 {
  guard let accountPtr = accountPtr,
        let secretPtr = secretPtr
  else {
    return 0
  }
  let account = String(cString: accountPtr)
  let secret = String(cString: secretPtr)
  guard let data = secret.data(using: .utf8) else { return 0 }
  if account.hasPrefix("recovery:") { return saveRecoveryCredential(account: account, value: data) ? 1 : 0 }
  let savedLocal = keychainSave(
    service: MacSecurityConfig.biometricKeyService,
    account: account,
    value: data
  )
  // Best-effort mirror into the shared Keychain Access Group for PassLumaSafariExtension
  // when provisioned with `keychain-access-groups` (no-op on unprofiled dev builds).
  _ = keychainSave(
    service: MacSecurityConfig.sharedBiometricKeyService,
    account: account,
    value: data,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  )
  return savedLocal ? 1 : 0
}

@_cdecl("passluma_biometrics_has_key")
public func passluma_biometrics_has_key(_ accountPtr: UnsafePointer<CChar>?) -> Int32 {
  guard let accountPtr = accountPtr else { return 0 }
  let account = String(cString: accountPtr)
  if account.hasPrefix("recovery:") { return hasRecoveryCredential(account: account) ? 1 : 0 }
  if keychainRead(service: MacSecurityConfig.biometricKeyService, account: account) != nil {
    return 1
  }
  return keychainRead(
    service: MacSecurityConfig.sharedBiometricKeyService,
    account: account,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  ) != nil ? 1 : 0
}

@_cdecl("passluma_biometrics_load_key")
public func passluma_biometrics_load_key(
  _ accountPtr: UnsafePointer<CChar>?,
  _ reasonPtr: UnsafePointer<CChar>?
) -> UnsafeMutablePointer<CChar>? {
  guard let accountPtr = accountPtr else { return nil }
  let account = String(cString: accountPtr)
  if account.hasPrefix("recovery:") {
    var query = recoveryQuery(account)
    query[kSecReturnData as String] = true
    let context = LAContext()
    context.localizedReason = "Recover your PassLuma Master Password with Touch ID"
    query[kSecUseAuthenticationContext as String] = context
    var value: AnyObject?
    guard SecItemCopyMatching(query as CFDictionary, &value) == errSecSuccess,
          let data = value as? Data, let password = String(data: data, encoding: .utf8)
    else { return nil }
    return allocCString(password)
  }
  guard passluma_biometrics_authenticate(reasonPtr) == 1 else { return nil }
  let localData = keychainRead(service: MacSecurityConfig.biometricKeyService, account: account)
  let data: Data
  if let localData = localData {
    data = localData
    // Lazily mirror existing Touch ID keys into the shared Keychain Access Group without disturbing user data.
    if keychainRead(
      service: MacSecurityConfig.sharedBiometricKeyService,
      account: account,
      accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
    ) == nil {
      _ = keychainSave(
        service: MacSecurityConfig.sharedBiometricKeyService,
        account: account,
        value: localData,
        accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
      )
    }
  } else if let sharedData = keychainRead(
    service: MacSecurityConfig.sharedBiometricKeyService,
    account: account,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  ) {
    data = sharedData
  } else {
    return nil
  }
  guard let secret = String(data: data, encoding: .utf8) else {
    return nil
  }
  return allocCString(secret)
}

@_cdecl("passluma_biometrics_clear_key")
public func passluma_biometrics_clear_key(_ accountPtr: UnsafePointer<CChar>?) -> Int32 {
  let account = accountPtr.map { String(cString: $0) }
  let clearedLocal = keychainDelete(service: MacSecurityConfig.biometricKeyService, account: account)
  _ = keychainDelete(
    service: MacSecurityConfig.sharedBiometricKeyService,
    account: account,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  )
  return clearedLocal ? 1 : 0
}

@_cdecl("passluma_se_dpop_has_key")
public func passluma_se_dpop_has_key() -> Int32 {
  return loadSecureEnclaveDPoPKey() != nil ? 1 : 0
}

@_cdecl("passluma_se_dpop_get_or_create_public_jwk")
public func passluma_se_dpop_get_or_create_public_jwk() -> UnsafeMutablePointer<CChar>? {
  guard SecureEnclave.isAvailable else { return nil }

  let key: SecureEnclave.P256.Signing.PrivateKey
  if let existing = loadSecureEnclaveDPoPKey() {
    key = existing
  } else {
    guard let ac = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      .privateKeyUsage,
      nil
    ) else {
      return nil
    }
    do {
      let created = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
      guard keychainSave(
        service: MacSecurityConfig.seDPoPService,
        account: MacSecurityConfig.seDPoPAccount,
        value: created.dataRepresentation
      ) else {
        return nil
      }
      key = created
    } catch {
      return nil
    }
  }

  // Self-test signing before exposing Secure Enclave key to avoid mid-request signing failures
  guard (try? key.signature(for: Data("passluma-se-probe".utf8))) != nil else {
    return nil
  }

  let x963 = key.publicKey.x963Representation
  guard x963.count == 65, x963[0] == 0x04 else { return nil }
  let x = base64UrlEncode(x963.subdata(in: 1..<33))
  let y = base64UrlEncode(x963.subdata(in: 33..<65))
  let jwk: [String: String] = [
    "kty": "EC",
    "crv": "P-256",
    "x": x,
    "y": y,
  ]
  guard let data = try? JSONSerialization.data(withJSONObject: jwk),
        let str = String(data: data, encoding: .utf8)
  else {
    return nil
  }
  return allocCString(str)
}

@_cdecl("passluma_se_dpop_sign")
public func passluma_se_dpop_sign(_ payloadB64UrlPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
  guard let payloadB64UrlPtr = payloadB64UrlPtr else { return nil }
  let raw = String(cString: payloadB64UrlPtr)
  guard let payload = base64UrlDecode(raw),
        let key = loadSecureEnclaveDPoPKey(),
        let signature = try? key.signature(for: payload)
  else {
    return nil
  }
  return allocCString(base64UrlEncode(signature.rawRepresentation))
}

@_cdecl("passluma_se_dpop_delete_key")
public func passluma_se_dpop_delete_key() -> Int32 {
  return keychainDelete(
    service: MacSecurityConfig.seDPoPService,
    account: MacSecurityConfig.seDPoPAccount
  ) ? 1 : 0
}

@_cdecl("passluma_clipboard_copy_concealed")
public func passluma_clipboard_copy_concealed(_ textPtr: UnsafePointer<CChar>?, _ localOnly: Int32) -> Int32 {
  guard let textPtr = textPtr else { return 0 }
  let text = String(cString: textPtr)
  let ok = runOnMainSync { () -> Bool in
    let pb = NSPasteboard.general
    pb.prepareForNewContents(with: localOnly == 1 ? [.currentHostOnly] : [])
    let item = NSPasteboardItem()
    item.setString(text, forType: .string)
    // Mark as concealed & transient so macOS clipboard history tools ignore it.
    item.setData(Data(), forType: MacSecurityConfig.concealedPasteboardType)
    item.setData(Data(), forType: MacSecurityConfig.transientPasteboardType)
    let wrote = pb.writeObjects([item])
    if wrote {
      ClipboardState.shared.setCopiedChangeCount(pb.changeCount)
    }
    return wrote
  }
  return ok ? 1 : 0
}

@_cdecl("passluma_clipboard_clear")
public func passluma_clipboard_clear(_ onlyIfUnchanged: Int32) -> Int32 {
  return clearPasteboardNow(onlyIfUnchanged: onlyIfUnchanged != 0) ? 1 : 0
}

@_cdecl("passluma_keychain_set")
public func passluma_keychain_set(
  _ accountPtr: UnsafePointer<CChar>?,
  _ valuePtr: UnsafePointer<CChar>?
) -> Int32 {
  guard let accountPtr = accountPtr,
        let valuePtr = valuePtr
  else {
    return 0
  }
  let account = String(cString: accountPtr)
  let value = String(cString: valuePtr)
  guard let data = value.data(using: .utf8) else { return 0 }
  return keychainSave(service: MacSecurityConfig.sessionService, account: account, value: data) ? 1 : 0
}

@_cdecl("passluma_keychain_get")
public func passluma_keychain_get(_ accountPtr: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
  guard let accountPtr = accountPtr else { return nil }
  let account = String(cString: accountPtr)
  guard let data = keychainRead(service: MacSecurityConfig.sessionService, account: account),
        let str = String(data: data, encoding: .utf8)
  else {
    return nil
  }
  return allocCString(str)
}

@_cdecl("passluma_keychain_delete")
public func passluma_keychain_delete(_ accountPtr: UnsafePointer<CChar>?) -> Int32 {
  guard let accountPtr = accountPtr else { return 0 }
  let account = String(cString: accountPtr)
  return keychainDelete(service: MacSecurityConfig.sessionService, account: account) ? 1 : 0
}

@_cdecl("passluma_keychain_wipe_all")
public func passluma_keychain_wipe_all() -> Int32 {
  let a = keychainDelete(service: MacSecurityConfig.sessionService, account: nil)
  let b = keychainDelete(service: MacSecurityConfig.biometricKeyService, account: nil)
  _ = keychainDelete(
    service: MacSecurityConfig.sharedBiometricKeyService,
    account: nil,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  )
  return (a && b) ? 1 : 0
}

@_cdecl("passluma_register_lock_observer")
public func passluma_register_lock_observer(_ cb: @escaping @convention(c) (UnsafePointer<CChar>) -> Void) {
  SystemLockMonitor.shared.register(cb)
}

@_cdecl("passluma_save_export")
public func passluma_save_export(_ bytes: UnsafePointer<UInt8>?, _ length: Int, _ zip: Int32) -> Int32 {
  guard let bytes = bytes else { return -1 }
  return runOnMainSync { () -> Int32 in
    let panel = NSSavePanel()
    panel.nameFieldStringValue = zip == 1 ? "PassLuma.zip" : "PassLuma-backup.json"
    guard panel.runModal() == .OK, let url = panel.url else { return 0 }
    do {
      try Data(bytes: bytes, count: length).write(to: url, options: .atomic)
      return 1
    } catch {
      return -1
    }
  }
}

@_cdecl("passluma_save_file_bytes")
public func passluma_save_file_bytes(
  _ bytes: UnsafePointer<UInt8>?,
  _ length: Int,
  _ fileNamePtr: UnsafePointer<CChar>?
) -> Int32 {
  guard let bytes = bytes else { return -1 }
  let rawName = fileNamePtr.map { String(cString: $0) } ?? "attachment.bin"
  let safeName = (rawName as NSString).lastPathComponent
  let finalName = safeName.isEmpty || safeName == "." || safeName == ".." ? "attachment.bin" : safeName
  return runOnMainSync { () -> Int32 in
    let panel = NSSavePanel()
    panel.nameFieldStringValue = finalName
    guard panel.runModal() == .OK, let url = panel.url else { return 0 }
    do {
      try Data(bytes: bytes, count: length).write(to: url, options: .atomic)
      return 1
    } catch {
      return -1
    }
  }
}

// MARK: - Safari Web Extension & macOS AutoFill Shared App Group Bridge

private func getOrCreateAutofillCatalogKey() -> Data? {
  if let existingShared = keychainRead(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  ), existingShared.count == 32 {
    return existingShared
  }
  if let existingLegacy = keychainRead(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount
  ), existingLegacy.count == 32 {
    // Preserve existing key and mirror into shared Keychain Access Group when entitled.
    _ = keychainSave(
      service: MacSecurityConfig.autofillCatalogKeyService,
      account: MacSecurityConfig.autofillCatalogKeyAccount,
      value: existingLegacy,
      accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
    )
    return existingLegacy
  }
  var keyBytes = [UInt8](repeating: 0, count: 32)
  let status = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
  guard status == errSecSuccess else { return nil }
  let data = Data(keyBytes)
  if keychainSave(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount,
    value: data,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  ) {
    return data
  }
  // Fallback for unprofiled local dev builds without shared keychain-access-groups.
  guard keychainSave(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount,
    value: data
  ) else {
    return nil
  }
  return data
}

@_cdecl("passluma_write_safari_sync_state")
public func passluma_write_safari_sync_state(
  _ signedIn: Int32,
  _ emailPtr: UnsafePointer<CChar>?
) -> Int32 {
  guard let container = FileManager.default.containerURL(
    forSecurityApplicationGroupIdentifier: MacSecurityConfig.appGroupId
  ) else {
    return 0
  }
  let stateUrl = container.appendingPathComponent(MacSecurityConfig.safariSyncStateFile)
  if signedIn == 0 {
    try? FileManager.default.removeItem(at: stateUrl)
    return 1
  }
  var payload: [String: Any] = ["signedIn": true]
  if let emailPtr = emailPtr {
    let email = String(cString: emailPtr).trimmingCharacters(in: .whitespacesAndNewlines)
    if !email.isEmpty {
      payload["email"] = email
    }
  }
  guard let data = try? JSONSerialization.data(withJSONObject: payload) else {
    return 0
  }
  do {
    try data.write(to: stateUrl, options: .atomic)
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: stateUrl.path)
    return 1
  } catch {
    return 0
  }
}

private struct MacAutofillCatalogLogin: Decodable {
  let itemId: String
  let title: String
  let username: String
  let email: String?
  let totp: String?
  let domains: [String]?
}

private struct MacAutofillCatalogPasskey: Decodable {
  let itemId: String
  let rpId: String
  let userName: String
  let userHandle: String
  let credentialId: String
}

private struct MacAutofillCatalogPayload: Decodable {
  let logins: [MacAutofillCatalogLogin]?
  let passkeys: [MacAutofillCatalogPasskey]?
}

private func registerMacAutofillIdentities(from plaintext: Data) {
  guard let decoded = try? JSONDecoder().decode(MacAutofillCatalogPayload.self, from: plaintext) else {
    return
  }

  var passwordIdentities: [ASPasswordCredentialIdentity] = []
  var totpEntries: [(domain: String, user: String, itemId: String)] = []

  for login in decoded.logins ?? [] {
    let user = login.username.isEmpty ? (login.email ?? "") : login.username
    let domains = (login.domains ?? []).filter { !$0.isEmpty }
    let hasTotp = !(login.totp ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    for domain in domains {
      let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
      passwordIdentities.append(
        ASPasswordCredentialIdentity(
          serviceIdentifier: service,
          user: user,
          recordIdentifier: login.itemId
        )
      )
      if hasTotp {
        totpEntries.append((domain: domain, user: user, itemId: login.itemId))
      }
    }
  }

  if #available(macOS 14.0, *) {
    var combined: [ASCredentialIdentity] = passwordIdentities
    for pk in decoded.passkeys ?? [] {
      guard !pk.rpId.isEmpty,
            let credIdData = base64UrlDecode(pk.credentialId),
            let userHandleData = base64UrlDecode(pk.userHandle)
      else { continue }
      let service = ASCredentialServiceIdentifier(identifier: pk.rpId, type: .domain)
      combined.append(
        ASPasskeyCredentialIdentity(
          relyingPartyIdentifier: service.identifier,
          userName: pk.userName,
          credentialID: credIdData,
          userHandle: userHandleData,
          recordIdentifier: pk.itemId
        )
      )
    }
    if #available(macOS 15.0, *) {
      for entry in totpEntries {
        let service = ASCredentialServiceIdentifier(identifier: entry.domain, type: .domain)
        combined.append(
          ASOneTimeCodeCredentialIdentity(
            serviceIdentifier: service,
            label: entry.user.isEmpty ? entry.domain : entry.user,
            recordIdentifier: entry.itemId
          )
        )
      }
    }
    ASCredentialIdentityStore.shared.replaceCredentialIdentities(combined) { _, _ in }
  } else {
    ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: passwordIdentities) { _, _ in }
  }
}

@_cdecl("passluma_sync_autofill_catalog")
public func passluma_sync_autofill_catalog(_ catalogJsonPtr: UnsafePointer<CChar>?) -> Int32 {
  guard let catalogJsonPtr = catalogJsonPtr,
        let container = FileManager.default.containerURL(
          forSecurityApplicationGroupIdentifier: MacSecurityConfig.appGroupId
        ),
        let keyData = getOrCreateAutofillCatalogKey()
  else {
    return 0
  }
  let jsonStr = String(cString: catalogJsonPtr)
  guard let plaintext = jsonStr.data(using: .utf8),
        let sealed = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: keyData)),
        let combined = sealed.combined
  else {
    return 0
  }
  let fileUrl = container.appendingPathComponent(MacSecurityConfig.autofillCatalogFile)
  do {
    try combined.write(to: fileUrl, options: .atomic)
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileUrl.path)
    registerMacAutofillIdentities(from: plaintext)
    return 1
  } catch {
    return 0
  }
}

@_cdecl("passluma_clear_autofill_catalog")
public func passluma_clear_autofill_catalog() -> Int32 {
  if let container = FileManager.default.containerURL(
    forSecurityApplicationGroupIdentifier: MacSecurityConfig.appGroupId
  ) {
    let fileUrl = container.appendingPathComponent(MacSecurityConfig.autofillCatalogFile)
    try? FileManager.default.removeItem(at: fileUrl)
  }
  ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in }
  _ = keychainDelete(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount,
    accessGroup: MacSecurityConfig.sharedKeychainAccessGroup
  )
  _ = keychainDelete(
    service: MacSecurityConfig.autofillCatalogKeyService,
    account: MacSecurityConfig.autofillCatalogKeyAccount
  )
  return 1
}

// MARK: - macOS Custom URL Scheme (passluma://) Deep Link Listener

private typealias UrlCallback = @convention(c) (UnsafePointer<CChar>) -> Void

private final class DeepLinkMonitor: NSObject, @unchecked Sendable {
  static let shared = DeepLinkMonitor()
  private let lock = NSLock()
  private var registered = false
  private var callback: UrlCallback?

  func register(_ cb: @escaping UrlCallback) {
    lock.lock()
    callback = cb
    let alreadyRegistered = registered
    registered = true
    lock.unlock()

    guard !alreadyRegistered else { return }

    let attach = {
      NSAppleEventManager.shared().setEventHandler(
        self,
        andSelector: #selector(self.handleGetURLEvent(_:withReplyEvent:)),
        forEventClass: AEEventClass(kInternetEventClass),
        andEventID: AEEventID(kAEGetURL)
      )
    }
    if Thread.isMainThread {
      attach()
    } else {
      DispatchQueue.main.async(execute: attach)
    }
  }

  @objc private func handleGetURLEvent(
    _ event: NSAppleEventDescriptor,
    withReplyEvent _: NSAppleEventDescriptor
  ) {
    guard let urlString = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject))?.stringValue,
          !urlString.isEmpty
    else {
      return
    }
    lock.lock()
    let activeCb = callback
    lock.unlock()
    guard let activeCb = activeCb else { return }
    urlString.withCString { cStr in
      activeCb(cStr)
    }
  }
}

@_cdecl("passluma_register_url_observer")
public func passluma_register_url_observer(_ cb: @escaping @convention(c) (UnsafePointer<CChar>) -> Void) {
  DeepLinkMonitor.shared.register(cb)
}

@_cdecl("passluma_open_url")
public func passluma_open_url(_ urlPtr: UnsafePointer<CChar>?) -> Int32 {
  guard let urlPtr = urlPtr else { return 0 }
  let urlStr = String(cString: urlPtr)
  guard let url = URL(string: urlStr),
        let scheme = url.scheme?.lowercased(),
        scheme == "https"
  else {
    return 0
  }
  return runOnMainSync { () -> Int32 in
    NSWorkspace.shared.open(url) ? 1 : 0
  }
}
