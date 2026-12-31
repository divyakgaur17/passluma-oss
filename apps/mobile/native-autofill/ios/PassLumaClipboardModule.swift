import AuthenticationServices
import CryptoKit
import DeviceCheck
import Foundation
import React
import Security
import SQLite3
import UIKit
import UniformTypeIdentifiers
import UserNotifications

@objc(PassLumaClipboard)
final class PassLumaClipboard: NSObject {
  private static let appGroupId = "group.com.passluma.app"
  private static let passwordService = "com.passluma.app.autofill"
  private static let totpService = "com.passluma.app.autofill.totp"
  private static let fieldService = "com.passluma.app.autofill.field"
  private static let passkeyService = "com.passluma.app.autofill.passkey"
  private static let catalogKeyService = "com.passluma.app.autofill.catalog-key"
  private static let catalogKeyAccount = "v1"
  private static let dpopSecureEnclaveService = "com.passluma.app.dpop.se"
  private static let dpopSecureEnclaveAccount = "v1"
  private static let pendingSaveService = "com.passluma.app.pending-save"
  private static let pendingPasskeyService = "com.passluma.app.pending-passkey"
  private static let pendingSavesFilename = "autofill-pending-saves.json"
  private static let pendingPasskeysFilename = "autofill-pending-passkeys.json"
  private static let catalogEncFilename = "autofill-catalog.enc"
  private static let catalogFilename = "autofill-catalog.json"
  private static let indexFilename = "autofill-index.json"
  private static let recentUsedFilename = "autofill-recent.json"

  override init() {
    super.init()
    DispatchQueue.global(qos: .utility).async {
      Self.hardenLocalStorageFiles()
    }
  }

  /// SEC-19: Marks App Group metadata files and local SQLite vault database files
  /// as excluded from iCloud/iTunes backups (`isExcludedFromBackup = true`) and
  /// protected with `FileProtectionType.complete`.
  private static func applyBackupExclusionAndFileProtection(to url: URL) {
    let fm = FileManager.default
    guard fm.fileExists(atPath: url.path) else { return }
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mutableUrl = url
    try? mutableUrl.setResourceValues(values)
    try? fm.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: url.path
    )
  }

  private static func hardenLocalStorageFiles() {
    let fm = FileManager.default
    if let container = fm.containerURL(forSecurityApplicationGroupIdentifier: appGroupId) {
      for name in [
        catalogEncFilename,
        indexFilename,
        catalogFilename,
        pendingSavesFilename,
        pendingPasskeysFilename,
        recentUsedFilename,
      ] {
        applyBackupExclusionAndFileProtection(to: container.appendingPathComponent(name))
      }
    }
    if let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
      let sqliteDir = docs.appendingPathComponent("SQLite", isDirectory: true)
      applyBackupExclusionAndFileProtection(to: sqliteDir)
      if let children = try? fm.contentsOfDirectory(
        at: sqliteDir,
        includingPropertiesForKeys: nil,
        options: []
      ) {
        for child in children {
          applyBackupExclusionAndFileProtection(to: child)
        }
      }
      for name in [catalogEncFilename, indexFilename, catalogFilename] {
        applyBackupExclusionAndFileProtection(to: docs.appendingPathComponent(name))
      }
    }
  }

  private static var keychainAccessGroup: String? {
    if let team = Bundle.main.object(forInfoDictionaryKey: "PassLumaTeamId") as? String,
       !team.isEmpty,
       !team.contains("$(") {
      return "\(team).\(appGroupId)"
    }
    return nil
  }

  private struct PasskeySyncItem: Decodable {
    let rpId: String
    let userName: String
    let credentialId: String
    let userHandle: String
    let privateKeyPkcs8: String
  }

  private struct AutofillSyncPayloadItem: Decodable {
    let itemId: String
    let title: String?
    let username: String
    let usernames: [String]?
    let password: String
    let totpSecret: String?
    let hosts: [String]
    let secretFields: [String: String]?
    let passkey: PasskeySyncItem?
  }

  private struct PendingPasskeyMeta: Decodable {
    let itemId: String
    let title: String
    let rpId: String
    let rpName: String
    let userName: String
    let userDisplayName: String
    let credentialId: String
    let userHandle: String
    let publicKeySpki: String
    let createdAt: Double
  }

  private struct PendingPasskeyOut: Encodable {
    let itemId: String
    let title: String
    let rpId: String
    let rpName: String
    let userName: String
    let userDisplayName: String
    let credentialId: String
    let userHandle: String
    let privateKeyPkcs8: String
    let publicKeySpki: String
    let createdAt: Double
  }

  private struct PendingSaveMeta: Decodable {
    let itemId: String
    let title: String
    let url: String
    let username: String
    let createdAt: Double
  }

  private struct PendingSaveOut: Encodable {
    let itemId: String
    let title: String
    let url: String
    let username: String
    let password: String
    let createdAt: Double
  }

  @objc
  static func requiresMainQueueSetup() -> Bool {
    return false
  }

  @objc(setString:localOnly:clearAfterMs:resolver:rejecter:)
  func setString(
    _ value: NSString,
    localOnly: Bool,
    clearAfterMs: NSNumber,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let text = value as String
    let ms = clearAfterMs.doubleValue
    DispatchQueue.main.async {
      var options: [UIPasteboard.OptionsKey: Any] = [
        .localOnly: localOnly
      ]
      if ms > 0 {
        options[.expirationDate] = Date().addingTimeInterval(ms / 1000.0)
      }
      UIPasteboard.general.setItems(
        [[UTType.utf8PlainText.identifier: text]],
        options: options
      )
      resolve(true)
    }
  }

  private static func saveKeychainValue(
    service: String,
    account: String,
    value: String,
    accessGroup: String?,
    requireUserPresence: Bool = true
  ) {
    guard let data = value.data(using: .utf8) else { return }
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecValueData as String: data,
    ]
    if requireUserPresence,
       let accessControl = SecAccessControlCreateWithFlags(
         kCFAllocatorDefault,
         kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
         .userPresence,
         nil
       ) {
      query[kSecAttrAccessControl as String] = accessControl
    } else {
      query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
    if let accessGroup {
      query[kSecAttrAccessGroup as String] = accessGroup
    }
    SecItemAdd(query as CFDictionary, nil)
  }

  private static func clearKeychainService(service: String, accessGroup: String?) {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
    ]
    if let accessGroup {
      query[kSecAttrAccessGroup as String] = accessGroup
    }
    SecItemDelete(query as CFDictionary)
  }

  private static func readKeychainValue(
    service: String,
    account: String,
    accessGroup: String?
  ) -> String? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    if let accessGroup {
      query[kSecAttrAccessGroup as String] = accessGroup
    }
    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess,
          let data = result as? Data,
          let value = String(data: data, encoding: .utf8)
    else { return nil }
    return value
  }

  private static func getOrCreateCatalogKey(accessGroup: String?) -> SymmetricKey? {
    if let encoded = readKeychainValue(
      service: catalogKeyService,
      account: catalogKeyAccount,
      accessGroup: accessGroup
    ),
      let raw = Data(base64Encoded: encoded),
      raw.count == 32
    {
      return SymmetricKey(data: raw)
    }

    let key = SymmetricKey(size: .bits256)
    let raw = key.withUnsafeBytes { Data($0) }
    clearKeychainService(service: catalogKeyService, accessGroup: accessGroup)
    saveKeychainValue(
      service: catalogKeyService,
      account: catalogKeyAccount,
      value: raw.base64EncodedString(),
      accessGroup: accessGroup,
      requireUserPresence: false
    )
    return key
  }

  /// Encrypts the iOS AutoFill catalog JSON with AES-256-GCM (key stored in shared App Group
  /// Keychain) and removes any legacy plaintext catalog/index files (F-05).
  @objc(saveEncryptedAutofillCatalog:resolver:rejecter:)
  func saveEncryptedAutofillCatalog(
    _ catalogJson: NSString,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let raw = catalogJson as String
    DispatchQueue.global(qos: .utility).async {
      let fm = FileManager.default
      guard let plaintext = raw.data(using: .utf8),
            let key = Self.getOrCreateCatalogKey(accessGroup: Self.keychainAccessGroup),
            let sealed = try? AES.GCM.seal(plaintext, using: key),
            let combined = sealed.combined
      else {
        resolve(false)
        return
      }

      let container = fm.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId)
        ?? fm.urls(for: .documentDirectory, in: .userDomainMask).first
      guard let container else {
        resolve(false)
        return
      }

      let encUrl = container.appendingPathComponent(Self.catalogEncFilename)
      do {
        try combined.write(to: encUrl, options: [.atomic, .completeFileProtection])
        Self.applyBackupExclusionAndFileProtection(to: encUrl)
      } catch {
        resolve(false)
        return
      }

      // Remove legacy plaintext catalog/index files once encrypted catalog is persisted.
      for dir in [
        fm.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId),
        fm.urls(for: .documentDirectory, in: .userDomainMask).first,
      ].compactMap({ $0 }) {
        try? fm.removeItem(at: dir.appendingPathComponent(Self.catalogFilename))
        try? fm.removeItem(at: dir.appendingPathComponent(Self.indexFilename))
      }

      resolve(true)
    }
  }

  /// Syncs unlocked logins, TOTP secrets, and sensitive payment/ID fields into the shared
  /// App Group Keychain and iOS QuickType `ASCredentialIdentityStore`.
  @objc(syncAutofillCredentials:resolver:rejecter:)
  func syncAutofillCredentials(
    _ entriesJson: NSString,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let raw = entriesJson as String
    DispatchQueue.global(qos: .utility).async {
      Self.hardenLocalStorageFiles()
      guard let data = raw.data(using: .utf8),
            let items = try? JSONDecoder().decode([AutofillSyncPayloadItem].self, from: data)
      else {
        resolve(false)
        return
      }

      let accessGroup = Self.keychainAccessGroup
      Self.clearKeychainService(service: Self.passwordService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.totpService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.fieldService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.passkeyService, accessGroup: accessGroup)

      var passwordIdentities: [ASPasswordCredentialIdentity] = []
      var totpEntries: [(host: String, label: String, itemId: String)] = []
      var passkeyEntries: [(rpId: String, userName: String, credId: Data, userHandle: Data, itemId: String)] = []

      for item in items {
        guard !item.itemId.isEmpty else { continue }

        if !item.password.isEmpty {
          Self.saveKeychainValue(
            service: Self.passwordService,
            account: item.itemId,
            value: item.password,
            accessGroup: accessGroup,
            requireUserPresence: false
          )
          var users: [String] = []
          for candidate in (item.usernames ?? []) + [item.username] {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !users.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
              users.append(trimmed)
            }
          }
          if users.isEmpty {
            users = ["Login"]
          }
          var seenPairs = Set<String>()
          for host in item.hosts {
            let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !normalizedHost.isEmpty else { continue }
            let svc = ASCredentialServiceIdentifier(identifier: normalizedHost, type: .domain)
            for user in users {
              let pairKey = "\(normalizedHost)|\(user.lowercased())"
              if seenPairs.insert(pairKey).inserted {
                passwordIdentities.append(
                  ASPasswordCredentialIdentity(
                    serviceIdentifier: svc,
                    user: user,
                    recordIdentifier: item.itemId
                  )
                )
              }
            }
          }
        }

        if let totp = item.totpSecret, !totp.isEmpty {
          Self.saveKeychainValue(
            service: Self.totpService,
            account: item.itemId,
            value: totp,
            accessGroup: accessGroup,
            requireUserPresence: false
          )
          let label = item.username.isEmpty ? (item.title ?? "2FA Code") : item.username
          for host in item.hosts {
            totpEntries.append((host: host, label: label, itemId: item.itemId))
          }
        }

        if let fields = item.secretFields {
          for (fieldKey, fieldVal) in fields where !fieldVal.isEmpty {
            Self.saveKeychainValue(
              service: Self.fieldService,
              account: "\(item.itemId):\(fieldKey)",
              value: fieldVal,
              accessGroup: accessGroup,
              requireUserPresence: false
            )
          }
        }

        if let pk = item.passkey,
           !pk.privateKeyPkcs8.isEmpty,
           !pk.rpId.isEmpty,
           let credIdData = Self.decodeBase64Url(pk.credentialId),
           !credIdData.isEmpty {
          Self.saveKeychainValue(
            service: Self.passkeyService,
            account: item.itemId,
            value: pk.privateKeyPkcs8,
            accessGroup: accessGroup
          )
          let handleData = Self.decodeBase64Url(pk.userHandle) ?? Data()
          passkeyEntries.append(
            (
              rpId: pk.rpId.lowercased(),
              userName: pk.userName.isEmpty ? pk.rpId : pk.userName,
              credId: credIdData,
              userHandle: handleData,
              itemId: item.itemId
            )
          )
        }
      }

      ASCredentialIdentityStore.shared.getState { state in
        guard state.isEnabled else {
          resolve(true)
          return
        }
        if #available(iOS 17.0, *) {
          var combined: [any ASCredentialIdentity] = passwordIdentities
          for pk in passkeyEntries {
            combined.append(
              ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: pk.rpId,
                userName: pk.userName,
                credentialID: pk.credId,
                userHandle: pk.userHandle,
                recordIdentifier: pk.itemId
              )
            )
          }
          if #available(iOS 18.0, *) {
            for entry in totpEntries {
              let svc = ASCredentialServiceIdentifier(identifier: entry.host, type: .domain)
              combined.append(
                ASOneTimeCodeCredentialIdentity(
                  serviceIdentifier: svc,
                  label: entry.label,
                  recordIdentifier: entry.itemId
                )
              )
            }
          }
          ASCredentialIdentityStore.shared.replaceCredentialIdentities(combined) { success, _ in
            resolve(success)
          }
        } else {
          ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: passwordIdentities) { success, _ in
            resolve(success)
          }
        }
      }
    }
  }

  /// Drains recent autofill usage timestamps recorded by the iOS AutoFill extension
  /// (`autofill-recent.json`) so the main app updates and persists `lastUsedAt`.
  @objc(drainAutofillRecentUses:rejecter:)
  func drainAutofillRecentUses(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .utility).async {
      guard let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: Self.appGroupId
      ) else {
        resolve("{}")
        return
      }
      let fileUrl = container.appendingPathComponent(Self.recentUsedFilename)
      guard let data = try? Data(contentsOf: fileUrl),
            let decoded = try? JSONDecoder().decode([String: Double].self, from: data),
            !decoded.isEmpty
      else {
        resolve("{}")
        return
      }
      try? FileManager.default.removeItem(at: fileUrl)
      if let outData = try? JSONEncoder().encode(decoded),
         let outStr = String(data: outData, encoding: .utf8) {
        resolve(outStr)
      } else {
        resolve("{}")
      }
    }
  }

  /// Drains passwords saved via iOS 26.2 Safari AutoFill (`SupportsSavePasswordCredentials`).
  @objc(drainPendingAutofillSaves:rejecter:)
  func drainPendingAutofillSaves(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .utility).async {
      guard let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: Self.appGroupId
      ) else {
        resolve("[]")
        return
      }
      let fileUrl = container.appendingPathComponent(Self.pendingSavesFilename)
      guard let data = try? Data(contentsOf: fileUrl),
            let metas = try? JSONDecoder().decode([PendingSaveMeta].self, from: data),
            !metas.isEmpty
      else {
        resolve("[]")
        return
      }

      let accessGroup = Self.keychainAccessGroup
      var hydrated: [PendingSaveOut] = []
      for meta in metas {
        if let password = Self.readKeychainValue(
          service: Self.pendingSaveService,
          account: meta.itemId,
          accessGroup: accessGroup
        ), !password.isEmpty {
          hydrated.append(
            PendingSaveOut(
              itemId: meta.itemId,
              title: meta.title,
              url: meta.url,
              username: meta.username,
              password: password,
              createdAt: meta.createdAt
            )
          )
        }
      }

      try? FileManager.default.removeItem(at: fileUrl)
      Self.clearKeychainService(service: Self.pendingSaveService, accessGroup: accessGroup)

      if let outData = try? JSONEncoder().encode(hydrated),
         let outStr = String(data: outData, encoding: .utf8) {
        resolve(outStr)
      } else {
        resolve("[]")
      }
    }
  }

  private static func decodeBase64Url(_ input: String) -> Data? {
    var b64 = input
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let rem = b64.count % 4
    if rem > 0 {
      b64.append(String(repeating: "=", count: 4 - rem))
    }
    return Data(base64Encoded: b64)
  }

  /// Drains passkeys created via iOS AutoFill (`ProvidesPasskeys`) so the main app
  /// encrypts and syncs them into the cloud vault.
  @objc(drainPendingPasskeySaves:rejecter:)
  func drainPendingPasskeySaves(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .utility).async {
      guard let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: Self.appGroupId
      ) else {
        resolve("[]")
        return
      }
      let fileUrl = container.appendingPathComponent(Self.pendingPasskeysFilename)
      guard let data = try? Data(contentsOf: fileUrl),
            let metas = try? JSONDecoder().decode([PendingPasskeyMeta].self, from: data),
            !metas.isEmpty
      else {
        resolve("[]")
        return
      }

      let accessGroup = Self.keychainAccessGroup
      var hydrated: [PendingPasskeyOut] = []
      for meta in metas {
        if let priv = Self.readKeychainValue(
          service: Self.pendingPasskeyService,
          account: meta.itemId,
          accessGroup: accessGroup
        ), !priv.isEmpty {
          hydrated.append(
            PendingPasskeyOut(
              itemId: meta.itemId,
              title: meta.title,
              rpId: meta.rpId,
              rpName: meta.rpName,
              userName: meta.userName,
              userDisplayName: meta.userDisplayName,
              credentialId: meta.credentialId,
              userHandle: meta.userHandle,
              privateKeyPkcs8: priv,
              publicKeySpki: meta.publicKeySpki,
              createdAt: meta.createdAt
            )
          )
        }
      }

      try? FileManager.default.removeItem(at: fileUrl)
      Self.clearKeychainService(service: Self.pendingPasskeyService, accessGroup: accessGroup)

      if let outData = try? JSONEncoder().encode(hydrated),
         let outStr = String(data: outData, encoding: .utf8) {
        resolve(outStr)
      } else {
        resolve("[]")
      }
    }
  }

  /// Returns and clears any in-memory iOS 26 FIDO Credential Exchange batch received
  /// from Apple Passwords or another CXF-compatible password manager.
  @objc(consumePendingCredentialExchange:rejecter:)
  func consumePendingCredentialExchange(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    resolve(PassLumaCredentialExchange.shared.consumePendingJson())
  }

  /// Discards any unconsumed in-memory Credential Exchange payload (INV-02 / INV-04).
  @objc(clearPendingCredentialExchange:rejecter:)
  func clearPendingCredentialExchange(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    PassLumaCredentialExchange.shared.clear()
    resolve(true)
  }

  /// Wipes all shared AutoFill Keychain entries and iOS QuickType identities (INV-04).
  @objc(clearAutofillCredentials:rejecter:)
  func clearAutofillCredentials(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    PassLumaCredentialExchange.shared.clear()
    DispatchQueue.global(qos: .utility).async {
      let accessGroup = Self.keychainAccessGroup
      Self.clearKeychainService(service: Self.passwordService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.totpService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.fieldService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.passkeyService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.catalogKeyService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.pendingSaveService, accessGroup: accessGroup)
      Self.clearKeychainService(service: Self.pendingPasskeyService, accessGroup: accessGroup)
      let fm = FileManager.default
      for dir in [
        fm.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId),
        fm.urls(for: .documentDirectory, in: .userDomainMask).first,
      ].compactMap({ $0 }) {
        for name in [
          Self.catalogEncFilename,
          Self.catalogFilename,
          Self.indexFilename,
          Self.pendingSavesFilename,
          Self.pendingPasskeysFilename,
        ] {
          try? fm.removeItem(at: dir.appendingPathComponent(name))
        }
      }
      ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in
        resolve(true)
      }
    }
  }

  /// PERF-10: Hardware-accelerated native AES-256-GCM bulk SQLite vault decryption on iOS
  /// using CryptoKit on a background queue (matching `@passluma/crypto` recordAad byte-for-byte).
  @objc(decryptAllVaultEntries:issuer:subject:vaultId:resolver:rejecter:)
  func decryptAllVaultEntries(
    _ vaultKeyBase64Url: NSString,
    issuer: NSString,
    subject: NSString,
    vaultId: NSString,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let keyB64 = vaultKeyBase64Url as String
    let issuerStr = issuer as String
    let subjectStr = subject as String
    let vaultIdStr = vaultId as String

    DispatchQueue.global(qos: .userInitiated).async {
      guard var rawKey = Self.decodeBase64Url(keyB64), rawKey.count == 32 else {
        reject("INVALID_KEY", "Invalid vault key", nil)
        return
      }
      defer {
        rawKey.resetBytes(in: 0..<rawKey.count)
      }
      let symmetricKey = SymmetricKey(data: rawKey)

      guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
        resolve("[]")
        return
      }
      let candidates = [
        docs.appendingPathComponent("SQLite").appendingPathComponent("passluma-vault.db"),
        docs.appendingPathComponent("passluma-vault.db"),
      ]
      guard let dbUrl = candidates.first(where: { FileManager.default.fileExists(atPath: $0.path) }) else {
        resolve("[]")
        return
      }

      var db: OpaquePointer?
      if sqlite3_open_v2(dbUrl.path, &db, SQLITE_OPEN_READONLY, nil) != SQLITE_OK {
        if db != nil { sqlite3_close(db) }
        resolve("[]")
        return
      }
      defer { sqlite3_close(db) }

      let sql = """
        SELECT item_id, key_version, revision, client_revision, envelope_json
        FROM vault_items
        WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL
        """
      var stmt: OpaquePointer?
      guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
        resolve("[]")
        return
      }
      defer { sqlite3_finalize(stmt) }

      let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
      sqlite3_bind_text(stmt, 1, vaultIdStr, -1, transient)

      struct EnvelopePayload: Decodable {
        let version: Int
        let nonce: String
        let ciphertext: String
      }

      var output = "["
      var isFirst = true
      let decoder = JSONDecoder()

      while sqlite3_step(stmt) == SQLITE_ROW {
        guard let itemIdC = sqlite3_column_text(stmt, 0),
              let envC = sqlite3_column_text(stmt, 4) else {
          continue
        }
        let itemId = String(cString: itemIdC)
        let keyVersion = Int(sqlite3_column_int(stmt, 1))
        let revision = Int(sqlite3_column_int(stmt, 2))
        let clientRevision = Int(sqlite3_column_int(stmt, 3))
        let envelopeJson = String(cString: envC)

        guard let envData = envelopeJson.data(using: .utf8),
              let env = try? decoder.decode(EnvelopePayload.self, from: envData),
              env.version == 1,
              let nonceData = Self.decodeBase64Url(env.nonce),
              nonceData.count == 12,
              let cipherWithTag = Self.decodeBase64Url(env.ciphertext),
              cipherWithTag.count >= 16,
              let gcmNonce = try? AES.GCM.Nonce(data: nonceData)
        else {
          continue
        }

        let ctLen = cipherWithTag.count - 16
        let ct = cipherWithTag.prefix(ctLen)
        let tag = cipherWithTag.suffix(16)
        guard let sealedBox = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag) else {
          continue
        }
        let aad = Self.buildRecordAad(
          issuer: issuerStr,
          subject: subjectStr,
          vaultId: vaultIdStr,
          itemId: itemId,
          keyVersion: keyVersion,
          clientRevision: clientRevision
        )
        guard var plainData = try? AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad) else {
          continue
        }
        let plainJson = String(data: plainData, encoding: .utf8)
        plainData.resetBytes(in: 0..<plainData.count)
        guard let plainJson else { continue }
        if plainJson.contains("\"type\":\"VAULT_SETTINGS\"") {
          continue
        }
        if !isFirst { output.append(",") }
        isFirst = false
        output.append("{\"id\":")
        output.append(Self.jsonEscape(itemId))
        output.append(",\"revision\":\(revision),\"item\":")
        output.append(plainJson)
        output.append("}")
      }

      output.append("]")
      resolve(output)
    }
  }

  private static func jsonEscape(_ value: String) -> String {
    var out = "\""
    for scalar in value.unicodeScalars {
      switch scalar.value {
      case 0x22: out.append("\\\"")
      case 0x5c: out.append("\\\\")
      case 0x08: out.append("\\b")
      case 0x0c: out.append("\\f")
      case 0x0a: out.append("\\n")
      case 0x0d: out.append("\\r")
      case 0x09: out.append("\\t")
      case 0x00..<0x20:
        out.append(String(format: "\\u%04x", scalar.value))
      default:
        out.append(Character(scalar))
      }
    }
    out.append("\"")
    return out
  }

  private static func buildRecordAad(
    issuer: String,
    subject: String,
    vaultId: String,
    itemId: String,
    keyVersion: Int,
    clientRevision: Int
  ) -> Data {
    let json = "[\"passluma-vault-record\",1,\(jsonEscape(issuer)),\(jsonEscape(subject)),\(jsonEscape(vaultId)),\(jsonEscape(itemId)),\(keyVersion),\(clientRevision)]"
    return Data(json.utf8)
  }

  private static let appAttestKeyIdDefaultsKey = "passluma.appAttest.keyId.v1"
  private static let appAttestRegisteredDefaultsKey = "passluma.appAttest.registered.v1"

  @objc(isAppAttestSupported:rejecter:)
  func isAppAttestSupported(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    if #available(iOS 14.0, *) {
      resolve(DCAppAttestService.shared.isSupported)
    } else {
      resolve(false)
    }
  }

  @objc(attestEmailAuth:email:forceReattest:resolver:rejecter:)
  func attestEmailAuth(
    _ challenge: NSString,
    email: NSString,
    forceReattest: Bool,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    guard #available(iOS 14.0, *), DCAppAttestService.shared.isSupported else {
      reject("app_attest_unsupported", "Apple App Attest is not supported on this device.", nil)
      return
    }
    let challengeStr = challenge as String
    let emailStr = email as String
    let service = DCAppAttestService.shared
    let defaults = UserDefaults.standard

    if forceReattest {
      defaults.removeObject(forKey: Self.appAttestKeyIdDefaultsKey)
      defaults.removeObject(forKey: Self.appAttestRegisteredDefaultsKey)
    }

    let attestFreshKey = {
      service.generateKey { keyId, genError in
        if let genError {
          reject("app_attest_generate_failed", genError.localizedDescription, genError)
          return
        }
        guard let keyId else {
          reject("app_attest_generate_failed", "Failed to generate App Attest key.", nil)
          return
        }
        let clientDataHash = Data(SHA256.hash(data: Data(challengeStr.utf8)))
        service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, attestError in
          if let attestError {
            reject("app_attest_failed", attestError.localizedDescription, attestError)
            return
          }
          guard let attestation else {
            reject("app_attest_failed", "Missing attestation object.", nil)
            return
          }
          defaults.set(keyId, forKey: Self.appAttestKeyIdDefaultsKey)
          defaults.set(true, forKey: Self.appAttestRegisteredDefaultsKey)
          resolve([
            "keyId": keyId,
            "challenge": challengeStr,
            "attestation": attestation.base64EncodedString(),
          ])
        }
      }
    }

    guard
      let existingKeyId = defaults.string(forKey: Self.appAttestKeyIdDefaultsKey),
      !existingKeyId.isEmpty,
      defaults.bool(forKey: Self.appAttestRegisteredDefaultsKey)
    else {
      attestFreshKey()
      return
    }

    // Canonical JSON matching server: JSON.stringify({ challenge, email })
    let escapedChallenge = Self.escapeJsonString(challengeStr)
    let escapedEmail = Self.escapeJsonString(emailStr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    let clientData = "{\"challenge\":\"\(escapedChallenge)\",\"email\":\"\(escapedEmail)\"}"
    let clientDataHash = Data(SHA256.hash(data: Data(clientData.utf8)))

    service.generateAssertion(existingKeyId, clientDataHash: clientDataHash) { assertion, assertError in
      if assertError != nil || assertion == nil {
        // Key was invalidated (e.g., OS restore); generate and attest a fresh key.
        defaults.removeObject(forKey: Self.appAttestKeyIdDefaultsKey)
        defaults.removeObject(forKey: Self.appAttestRegisteredDefaultsKey)
        attestFreshKey()
        return
      }
      resolve([
        "keyId": existingKeyId,
        "challenge": challengeStr,
        "assertion": assertion!.base64EncodedString(),
      ])
    }
  }

  @objc(isAutofillEnabled:rejecter:)
  func isAutofillEnabled(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    ASCredentialIdentityStore.shared.getState { state in
      resolve(state.isEnabled)
    }
  }

  @objc(openAutofillSettings:rejecter:)
  func openAutofillSettings(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let fallbackToAppSettings = {
      DispatchQueue.main.async {
        guard let url = URL(string: UIApplication.openSettingsURLString) else {
          resolve(false)
          return
        }
        UIApplication.shared.open(url, options: [:]) { opened in
          resolve(opened)
        }
      }
    }

    if #available(iOS 17.0, *) {
      DispatchQueue.main.async {
        Task {
          do {
            try await ASSettingsHelper.openCredentialProviderAppSettings()
            resolve(true)
          } catch {
            fallbackToAppSettings()
          }
        }
      }
    } else {
      fallbackToAppSettings()
    }
  }

  @objc(isNotificationsEnabled:rejecter:)
  func isNotificationsEnabled(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    UNUserNotificationCenter.current().getNotificationSettings { settings in
      let enabled =
        settings.authorizationStatus == .authorized ||
        settings.authorizationStatus == .provisional ||
        settings.authorizationStatus == .ephemeral
      resolve(enabled)
    }
  }

  @objc(requestNotificationsPermission:rejecter:)
  func requestNotificationsPermission(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let center = UNUserNotificationCenter.current()
    center.getNotificationSettings { settings in
      switch settings.authorizationStatus {
      case .authorized, .provisional, .ephemeral:
        resolve(true)
      case .notDetermined:
        center.requestAuthorization(options: [.alert, .badge, .sound]) { granted, _ in
          resolve(granted)
        }
      case .denied:
        DispatchQueue.main.async {
          guard let url = URL(string: UIApplication.openSettingsURLString) else {
            resolve(false)
            return
          }
          UIApplication.shared.open(url, options: [:]) { _ in
            resolve(false)
          }
        }
      @unknown default:
        resolve(false)
      }
    }
  }

  private static func escapeJsonString(_ raw: String) -> String {
    var out = ""
    out.reserveCapacity(raw.count)
    for scalar in raw.unicodeScalars {
      switch scalar {
      case "\"": out += "\\\""
      case "\\": out += "\\\\"
      case "\n": out += "\\n"
      case "\r": out += "\\r"
      case "\t": out += "\\t"
      default: out.unicodeScalars.append(scalar)
      }
    }
    return out
  }

  private static func encodeBase64Url(_ data: Data) -> String {
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func loadSecureEnclaveDPoPKey() -> SecureEnclave.P256.Signing.PrivateKey? {
    guard SecureEnclave.isAvailable else { return nil }
    guard let encoded = readKeychainValue(
      service: dpopSecureEnclaveService,
      account: dpopSecureEnclaveAccount,
      accessGroup: nil
    ),
      let tokenData = Data(base64Encoded: encoded)
    else {
      return nil
    }
    return try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: tokenData)
  }

  /// Checks whether a non-exportable Secure Enclave P-256 DPoP key is stored on this device (F-03).
  @objc(hasHardwareDPoPKey:rejecter:)
  func hasHardwareDPoPKey(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      resolve(Self.loadSecureEnclaveDPoPKey() != nil)
    }
  }

  /// Returns the public JWK of the Secure Enclave EC P-256 DPoP key, creating one inside
  /// the Secure Enclave if needed. Resolves `null` on simulators/unsupported hardware.
  @objc(getOrCreateHardwareDPoPPublicJwk:rejecter:)
  func getOrCreateHardwareDPoPPublicJwk(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      guard SecureEnclave.isAvailable else {
        resolve(NSNull())
        return
      }
      let key: SecureEnclave.P256.Signing.PrivateKey
      if let existing = Self.loadSecureEnclaveDPoPKey() {
        key = existing
      } else {
        guard let ac = SecAccessControlCreateWithFlags(
          kCFAllocatorDefault,
          kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          .privateKeyUsage,
          nil
        ) else {
          resolve(NSNull())
          return
        }
        do {
          let created = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
          Self.clearKeychainService(service: Self.dpopSecureEnclaveService, accessGroup: nil)
          Self.saveKeychainValue(
            service: Self.dpopSecureEnclaveService,
            account: Self.dpopSecureEnclaveAccount,
            value: created.dataRepresentation.base64EncodedString(),
            accessGroup: nil,
            requireUserPresence: false
          )
          key = created
        } catch {
          resolve(NSNull())
          return
        }
      }

      let x963 = key.publicKey.x963Representation
      guard x963.count == 65, x963[0] == 0x04 else {
        resolve(NSNull())
        return
      }
      let x = Self.encodeBase64Url(x963.subdata(in: 1..<33))
      let y = Self.encodeBase64Url(x963.subdata(in: 33..<65))
      resolve([
        "kty": "EC",
        "crv": "P-256",
        "x": x,
        "y": y,
      ])
    }
  }

  /// Signs a base64url-encoded DPoP payload inside the Secure Enclave and returns the
  /// base64url-encoded 64-byte IEEE P1363 `(r || s)` ECDSA signature (RFC 9449 ES256).
  @objc(signWithHardwareDPoP:resolver:rejecter:)
  func signWithHardwareDPoP(
    _ payloadBase64Url: NSString,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let raw = payloadBase64Url as String
    DispatchQueue.global(qos: .userInitiated).async {
      guard let payload = Self.decodeBase64Url(raw),
            let key = Self.loadSecureEnclaveDPoPKey()
      else {
        reject("SE_DPOP_UNAVAILABLE", "Secure Enclave DPoP key is unavailable", nil)
        return
      }
      do {
        let sig = try key.signature(for: payload)
        resolve(Self.encodeBase64Url(sig.rawRepresentation))
      } catch {
        reject("SE_DPOP_SIGN_FAILED", "Secure Enclave signing failed", error)
      }
    }
  }

  /// Removes the Secure Enclave DPoP key token from Keychain on revocation/account switch.
  @objc(deleteHardwareDPoPKey:rejecter:)
  func deleteHardwareDPoPKey(
    _ resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .utility).async {
      Self.clearKeychainService(service: Self.dpopSecureEnclaveService, accessGroup: nil)
      resolve(true)
    }
  }
}

// MARK: - iOS 26 Native FIDO Credential Exchange (CXP/CXF) In-Memory Receiver

final class PassLumaCredentialExchange {
  static let shared = PassLumaCredentialExchange()

  private let lock = NSLock()
  private var pendingPayloads: [ExchangeBatchPayload] = []

  private init() {}

  private struct ExchangeBatchPayload: Encodable {
    let exporterDisplayName: String
    let items: [ExchangeItemDTO]
  }

  private struct ExchangeItemDTO: Encodable {
    let kind: String
    let title: String
    let favorite: Bool
    var url: String? = nil
    var additionalUrls: [String]? = nil
    var username: String? = nil
    var email: String? = nil
    var password: String? = nil
    var totp: String? = nil
    var notes: String? = nil
    // Payment Card (INV-07: never CVV or PIN)
    var cardholderName: String? = nil
    var cardNumber: String? = nil
    var expirationMonth: Int? = nil
    var expirationYear: Int? = nil
    // Address
    var streetLine1: String? = nil
    var city: String? = nil
    var state: String? = nil
    var postalCode: String? = nil
    var country: String? = nil
    var phone: String? = nil
    // Government ID
    var documentType: String? = nil
    var holderName: String? = nil
    var documentNumber: String? = nil
    var issuingAuthority: String? = nil
    var issueDate: String? = nil
    var expirationDate: String? = nil
    // Personal Identity
    var firstName: String? = nil
    var lastName: String? = nil
    // Wi-Fi
    var ssid: String? = nil
    var wifiSecurity: String? = nil
    // API Key / SSH Key
    var apiKey: String? = nil
    var sshPrivateKey: String? = nil
    var sshKeyType: String? = nil
    // Passkey
    var rpId: String? = nil
    var credentialId: String? = nil
    var userHandle: String? = nil
    var userDisplayName: String? = nil
    var privateKeyPkcs8: String? = nil
    var publicKeySpki: String? = nil
  }

  @discardableResult
  func handle(userActivity: NSUserActivity) -> Bool {
    guard #available(iOS 26.0, *) else { return false }
    guard userActivity.activityType == ASCredentialExchangeActivity else { return false }

    let token: UUID?
    if let uuid = userActivity.userInfo?[ASCredentialImportToken] as? UUID {
      token = uuid
    } else if let str = userActivity.userInfo?[ASCredentialImportToken] as? String {
      token = UUID(uuidString: str)
    } else {
      token = nil
    }
    guard let token else { return false }

    Task {
      await self.receiveCredentials(token: token)
    }
    return true
  }

  func consumePendingJson() -> String {
    lock.lock()
    let batches = pendingPayloads
    pendingPayloads.removeAll()
    lock.unlock()

    guard !batches.isEmpty,
          let data = try? JSONEncoder().encode(batches),
          let str = String(data: data, encoding: .utf8)
    else { return "[]" }
    return str
  }

  func clear() {
    lock.lock()
    pendingPayloads.removeAll()
    lock.unlock()
  }

  @available(iOS 26.0, *)
  private func receiveCredentials(token: UUID) async {
    do {
      let exported = try await ASCredentialImportManager().importCredentials(token: token)
      var mapped: [ExchangeItemDTO] = []
      for account in exported.accounts {
        for item in account.items {
          mapped.append(contentsOf: mapItem(item))
        }
      }
      guard !mapped.isEmpty else { return }
      let batch = ExchangeBatchPayload(
        exporterDisplayName: exported.exporterDisplayName.isEmpty
          ? "Another app"
          : exported.exporterDisplayName,
        items: mapped
      )
      lock.lock()
      pendingPayloads.append(batch)
      lock.unlock()
    } catch {
      // Non-fatal: user cancelled or OS token expired
    }
  }

  @available(iOS 26.0, *)
  private func mapItem(_ item: ASImportableItem) -> [ExchangeItemDTO] {
    let urls = (item.scope?.urls ?? []).map { $0.absoluteString }.filter { !$0.isEmpty }
    let primaryUrl = urls.first
    let extraUrls = urls.count > 1 ? Array(urls.dropFirst()) : nil

    var loginUser: String?
    var loginEmail: String?
    var loginPassword: String?
    var totpUri: String?
    var noteParts: [String] = []
    var standaloneItems: [ExchangeItemDTO] = []

    for cred in item.credentials {
      switch cred {
      case .basicAuthentication(let basic):
        if let u = basic.userName?.value.trimmingCharacters(in: .whitespacesAndNewlines), !u.isEmpty {
          loginUser = u
          if basic.userName?.fieldType == .email || u.contains("@") {
            loginEmail = u
          }
        }
        if let p = basic.password?.value, !p.isEmpty {
          loginPassword = p
        }
      case .totp(let totp):
        totpUri = buildOtpAuthUri(totp, fallbackTitle: item.title)
      case .note(let note):
        let text = note.content.value.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.isEmpty { noteParts.append(text) }
      case .creditCard(let card):
        // INV-07: Explicitly discard card.verificationNumber (CVV) and card.pin
        let num = card.number?.value.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let (expM, expY) = parseYearMonth(card.expiryDate?.value)
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "PAYMENT_CARD",
            title: item.title.isEmpty ? "Payment card" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: card.fullName?.value,
            cardNumber: num,
            expirationMonth: expM,
            expirationYear: expY,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: nil,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .address(let addr):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "ADDRESS",
            title: item.title.isEmpty ? "Address" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: addr.streetAddress?.value,
            city: addr.city?.value,
            state: addr.territory?.value,
            postalCode: addr.postalCode?.value,
            country: addr.country?.value,
            phone: addr.telephone?.value,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: nil,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .passport(let pp):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "GOVERNMENT_ID",
            title: item.title.isEmpty ? "Passport" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: pp.issuingCountry?.value, phone: nil,
            documentType: "passport",
            holderName: pp.fullName?.value,
            documentNumber: pp.passportNumber?.value ?? pp.nationalIdentificationNumber?.value,
            issuingAuthority: pp.issuingAuthority?.value,
            issueDate: pp.issueDate?.value,
            expirationDate: pp.expiryDate?.value,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .driversLicense(let dl):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "GOVERNMENT_ID",
            title: item.title.isEmpty ? "Driver's license" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: dl.country?.value, phone: nil,
            documentType: "driving_licence",
            holderName: dl.fullName?.value,
            documentNumber: dl.licenseNumber?.value,
            issuingAuthority: dl.issuingAuthority?.value,
            issueDate: dl.issueDate?.value,
            expirationDate: dl.expiryDate?.value,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .identityDocument(let doc):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "GOVERNMENT_ID",
            title: item.title.isEmpty ? "ID document" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: doc.issuingCountry?.value, phone: nil,
            documentType: "national_id",
            holderName: doc.fullName?.value,
            documentNumber: doc.documentNumber?.value ?? doc.identificationNumber?.value,
            issuingAuthority: doc.issuingAuthority?.value,
            issueDate: doc.issueDate?.value,
            expirationDate: doc.expiryDate?.value,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .personName(let person):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "PERSONAL_IDENTITY",
            title: item.title.isEmpty ? "Personal info" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: nil,
            firstName: person.given?.value,
            lastName: person.surname?.value,
            ssid: nil, wifiSecurity: nil,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .wifi(let wifi):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "WIFI_CREDENTIAL",
            title: item.title.isEmpty ? (wifi.ssid?.value ?? "Wi-Fi") : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: wifi.passphrase?.value,
            totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: nil,
            firstName: nil, lastName: nil,
            ssid: wifi.ssid?.value,
            wifiSecurity: wifi.networkSecurityType?.value,
            apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .apiKey(let api):
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "API_KEY",
            title: item.title.isEmpty ? "API Key" : item.title,
            favorite: item.favorite,
            url: api.url?.value, additionalUrls: nil, username: api.userName?.value,
            email: nil, password: nil, totp: nil, notes: nil,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: api.expiryDate?.value,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: api.key?.value,
            sshPrivateKey: nil, sshKeyType: nil
          )
        )
      case .sshKey(let ssh):
        let privStr = String(data: ssh.privateKey, encoding: .utf8) ?? ssh.privateKey.base64EncodedString()
        standaloneItems.append(
          ExchangeItemDTO(
            kind: "SSH_KEY",
            title: item.title.isEmpty ? "SSH Key" : item.title,
            favorite: item.favorite,
            url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
            totp: nil, notes: ssh.keyComment,
            cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
            streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
            documentType: nil, holderName: nil, documentNumber: nil,
            issuingAuthority: nil, issueDate: nil, expirationDate: nil,
            firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
            apiKey: nil,
            sshPrivateKey: privStr,
            sshKeyType: ssh.keyType
          )
        )
      case .passkey(let pk):
        if let signingKey = try? P256.Signing.PrivateKey(derRepresentation: pk.key) {
          standaloneItems.append(
            ExchangeItemDTO(
              kind: "PASSKEY",
              title: item.title.isEmpty ? pk.relyingPartyIdentifier : item.title,
              favorite: item.favorite,
              username: pk.userName,
              rpId: pk.relyingPartyIdentifier,
              credentialId: Self.encodeBase64Url(pk.credentialID),
              userHandle: Self.encodeBase64Url(pk.userHandle),
              userDisplayName: pk.userDisplayName,
              privateKeyPkcs8: Self.encodeBase64Url(signingKey.derRepresentation),
              publicKeySpki: Self.encodeBase64Url(signingKey.publicKey.derRepresentation)
            )
          )
        }
      case .generatedPassword, .customFields, .itemReference:
        break
      @unknown default:
        break
      }
    }

    let combinedNotes = noteParts.isEmpty ? nil : noteParts.joined(separator: "\n\n")
    var out: [ExchangeItemDTO] = []

    if loginUser != nil || loginPassword != nil || totpUri != nil {
      out.append(
        ExchangeItemDTO(
          kind: "LOGIN",
          title: item.title.isEmpty ? (primaryUrl ?? loginUser ?? "Imported login") : item.title,
          favorite: item.favorite,
          url: primaryUrl,
          additionalUrls: extraUrls,
          username: loginUser,
          email: loginEmail,
          password: loginPassword,
          totp: totpUri,
          notes: combinedNotes,
          cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
          streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
          documentType: nil, holderName: nil, documentNumber: nil,
          issuingAuthority: nil, issueDate: nil, expirationDate: nil,
          firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
          apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
        )
      )
    } else if standaloneItems.isEmpty, let combinedNotes {
      out.append(
        ExchangeItemDTO(
          kind: "SECURE_NOTE",
          title: item.title.isEmpty ? "Imported note" : item.title,
          favorite: item.favorite,
          url: nil, additionalUrls: nil, username: nil, email: nil, password: nil,
          totp: nil, notes: combinedNotes,
          cardholderName: nil, cardNumber: nil, expirationMonth: nil, expirationYear: nil,
          streetLine1: nil, city: nil, state: nil, postalCode: nil, country: nil, phone: nil,
          documentType: nil, holderName: nil, documentNumber: nil,
          issuingAuthority: nil, issueDate: nil, expirationDate: nil,
          firstName: nil, lastName: nil, ssid: nil, wifiSecurity: nil,
          apiKey: nil, sshPrivateKey: nil, sshKeyType: nil
        )
      )
    }

    out.append(contentsOf: standaloneItems)
    return out
  }

  @available(iOS 26.0, *)
  private func buildOtpAuthUri(_ totp: ASImportableCredential.TOTP, fallbackTitle: String) -> String? {
    let base32 = encodeBase32(totp.secret)
    guard !base32.isEmpty else { return nil }
    let alg = totp.algorithm.rawValue.uppercased()
    let issuer = (totp.issuer?.isEmpty == false ? totp.issuer! : fallbackTitle)
      .addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? "PassLuma"
    let label = (totp.userName?.isEmpty == false ? totp.userName! : fallbackTitle)
      .addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "Account"
    return "otpauth://totp/\(label)?secret=\(base32)&issuer=\(issuer)&algorithm=\(alg)&digits=\(totp.digits)&period=\(totp.period)"
  }

  private func encodeBase32(_ data: Data) -> String {
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    var out = ""
    var buffer: UInt32 = 0
    var bitsLeft = 0
    for byte in data {
      buffer = (buffer << 8) | UInt32(byte)
      bitsLeft += 8
      while bitsLeft >= 5 {
        bitsLeft -= 5
        let idx = Int((buffer >> bitsLeft) & 0x1f)
        out.append(alphabet[idx])
      }
    }
    if bitsLeft > 0 {
      let idx = Int((buffer << (5 - bitsLeft)) & 0x1f)
      out.append(alphabet[idx])
    }
    return out
  }

  private static func encodeBase64Url(_ data: Data) -> String {
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private func parseYearMonth(_ raw: String?) -> (Int?, Int?) {
    guard let raw else { return (nil, nil) }
    let digits = raw.split { !$0.isNumber }.map(String.init)
    if digits.count >= 2, let a = Int(digits[0]), let b = Int(digits[1]) {
      if a > 12 { return (b, a) } // YYYY-MM
      return (a, b < 100 ? 2000 + b : b) // MM/YY or MM/YYYY
    }
    return (nil, nil)
  }

  /// Writes non-sensitive session state to the shared App Group so the iOS Safari
  /// Web Extension (`SafariWebExtensionHandler`) knows whether the host app is signed in.
  @objc(writeSafariSyncState:email:resolver:rejecter:)
  func writeSafariSyncState(
    _ signedIn: Bool,
    email: String?,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter _: @escaping RCTPromiseRejectBlock
  ) {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: "group.com.passluma.app"
    ) else {
      resolve(false)
      return
    }
    let stateUrl = container.appendingPathComponent("passluma-sync-state.json")
    if !signedIn {
      try? FileManager.default.removeItem(at: stateUrl)
      resolve(true)
      return
    }
    var payload: [String: Any] = ["signedIn": true]
    if let email = email?.trimmingCharacters(in: .whitespacesAndNewlines), !email.isEmpty {
      payload["email"] = email
    }
    guard let data = try? JSONSerialization.data(withJSONObject: payload) else {
      resolve(false)
      return
    }
    do {
      try data.write(to: stateUrl, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
      resolve(true)
    } catch {
      resolve(false)
    }
  }
}
