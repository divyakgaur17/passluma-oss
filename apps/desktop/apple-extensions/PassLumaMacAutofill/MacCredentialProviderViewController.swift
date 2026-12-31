#if os(macOS)
import AppKit
import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// macOS AutoFill Credential Provider extension sharing PassLuma's AES-256-GCM
/// encrypted catalog (`autofill-catalog.enc`) and App Group Keychain layout
/// (`group.com.passluma.app`) with iOS `CredentialProviderViewController.swift`.
@available(macOS 13.0, *)
final class MacCredentialProviderViewController: ASCredentialProviderViewController {
  private static let appGroupId = "group.com.passluma.app"
  private static let encryptedCatalogFile = "autofill-catalog.enc"
  private static let catalogKeyService = "com.passluma.app.autofill.catalog-key"
  private static let catalogKeyAccount = "v1"
  private static let sharedKeychainAccessGroup = "82CR736PX9.com.passluma.app"

  private struct CatalogLogin: Decodable {
    let itemId: String
    let title: String
    let username: String
    let email: String?
    let password: String
    let totp: String?
    let domains: [String]?
  }

  private struct CatalogPasskey: Decodable {
    let itemId: String
    let title: String
    let rpId: String
    let rpName: String?
    let userName: String
    let userDisplayName: String?
    let userHandle: String
    let credentialId: String
    let privateKeyPkcs8: String
    let signCount: UInt32?
  }

  private struct CatalogPayload: Decodable {
    let logins: [CatalogLogin]?
    let passkeys: [CatalogPasskey]?
  }

  private var matchingLogins: [CatalogLogin] = []
  private var allLogins: [CatalogLogin] = []
  private var searchField: NSSearchField?
  private var tableView: NSTableView?

  override func loadView() {
    let root = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 360))
    root.wantsLayer = true

    let stack = NSStackView()
    stack.orientation = .vertical
    stack.spacing = 10
    stack.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)
    stack.translatesAutoresizingMaskIntoConstraints = false

    let header = NSTextField(labelWithString: "PassLuma AutoFill")
    header.font = NSFont.systemFont(ofSize: 16, weight: .semibold)

    let search = NSSearchField()
    search.placeholderString = "Search PassLuma logins"
    search.target = self
    search.action = #selector(onSearchChanged(_:))
    self.searchField = search

    let scroll = NSScrollView()
    scroll.hasVerticalScroller = true
    scroll.borderType = .bezelBorder

    let table = NSTableView()
    let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("login"))
    col.title = "Logins"
    col.width = 370
    table.addTableColumn(col)
    table.headerView = nil
    table.delegate = self
    table.dataSource = self
    table.doubleAction = #selector(onFillSelected)
    table.target = self
    scroll.documentView = table
    self.tableView = table

    let footer = NSStackView()
    footer.orientation = .horizontal
    footer.alignment = .centerY

    let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
    let fillBtn = NSButton(title: "AutoFill", target: self, action: #selector(onFillSelected))
    fillBtn.bezelStyle = .rounded
    fillBtn.keyEquivalent = "\r"
    footer.addArrangedSubview(NSView())
    footer.addArrangedSubview(cancelBtn)
    footer.addArrangedSubview(fillBtn)

    stack.addArrangedSubview(header)
    stack.addArrangedSubview(search)
    stack.addArrangedSubview(scroll)
    stack.addArrangedSubview(footer)

    root.addSubview(stack)
    NSLayoutConstraint.activate([
      stack.leadingAnchor.constraint(equalTo: root.leadingAnchor),
      stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
      stack.topAnchor.constraint(equalTo: root.topAnchor),
      stack.bottomAnchor.constraint(equalTo: root.bottomAnchor),
      scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 210),
    ])

    self.view = root
  }

  override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
    guard let recordId = credentialIdentity.recordIdentifier,
          let login = loadEncryptedCatalog().logins?.first(where: { $0.itemId == recordId })
    else {
      extensionContext.cancelRequest(withError: NSError(
        domain: ASExtensionErrorDomain,
        code: ASExtensionError.userInteractionRequired.rawValue
      ))
      return
    }
    let user = login.username.isEmpty ? (login.email ?? "") : login.username
    let credential = ASPasswordCredential(user: user, password: login.password)
    extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
  }

  @available(macOS 14.0, *)
  override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
    if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest,
       let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity
    {
      provideCredentialWithoutUserInteraction(for: identity)
      return
    }

    if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest,
       let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
       let recordId = identity.recordIdentifier,
       let passkey = loadEncryptedCatalog().passkeys?.first(where: { $0.itemId == recordId }),
       let assertion = buildPasskeyAssertion(passkey: passkey, clientDataHash: passkeyRequest.clientDataHash)
    {
      extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
      return
    }

    if #available(macOS 15.0, *),
       let totpRequest = credentialRequest as? ASOneTimeCodeCredentialRequest,
       let identity = totpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
       let recordId = identity.recordIdentifier,
       let login = loadEncryptedCatalog().logins?.first(where: { $0.itemId == recordId }),
       let rawTotp = login.totp,
       let code = generateTotpCode(from: rawTotp)
    {
      extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
      return
    }

    extensionContext.cancelRequest(withError: NSError(
      domain: ASExtensionErrorDomain,
      code: ASExtensionError.userInteractionRequired.rawValue
    ))
  }

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    let hosts = serviceIdentifiers.compactMap { URL(string: $0.identifier)?.host?.lowercased() ?? $0.identifier.lowercased() }
    let loaded = loadEncryptedCatalog().logins ?? []
    self.allLogins = loaded
    let filtered = loaded.filter { login in
      guard !hosts.isEmpty else { return true }
      let domains = (login.domains ?? []).map { $0.lowercased() }
      return hosts.contains { host in
        domains.contains { domain in host == domain || host.hasSuffix("." + domain) }
      }
    }
    self.matchingLogins = filtered.isEmpty ? loaded : filtered
    self.tableView?.reloadData()
  }

  @objc private func onSearchChanged(_ sender: NSSearchField) {
    let query = sender.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if query.isEmpty {
      matchingLogins = allLogins
    } else {
      matchingLogins = allLogins.filter { login in
        login.title.lowercased().contains(query)
          || login.username.lowercased().contains(query)
          || (login.email?.lowercased().contains(query) ?? false)
      }
    }
    tableView?.reloadData()
  }

  @objc private func onCancel() {
    extensionContext.cancelRequest(withError: NSError(
      domain: ASExtensionErrorDomain,
      code: ASExtensionError.userCanceled.rawValue
    ))
  }

  @objc private func onFillSelected() {
    guard let row = tableView?.selectedRow, row >= 0, row < matchingLogins.count else {
      return
    }
    let chosen = matchingLogins[row]
    let context = LAContext()
    var err: NSError?
    if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
      context.evaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics,
        localizedReason: "AutoFill \(chosen.title) with PassLuma"
      ) { [weak self] ok, _ in
        DispatchQueue.main.async {
          guard ok, let self = self else { return }
          let user = chosen.username.isEmpty ? (chosen.email ?? "") : chosen.username
          let credential = ASPasswordCredential(user: user, password: chosen.password)
          self.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        }
      }
    } else {
      let user = chosen.username.isEmpty ? (chosen.email ?? "") : chosen.username
      let credential = ASPasswordCredential(user: user, password: chosen.password)
      extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }
  }

  private func loadEncryptedCatalog() -> CatalogPayload {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: Self.appGroupId
    ) else {
      return CatalogPayload(logins: [], passkeys: [])
    }
    let fileUrl = container.appendingPathComponent(Self.encryptedCatalogFile)
    guard let raw = try? Data(contentsOf: fileUrl),
          let keyData = readCatalogKey(),
          keyData.count == 32,
          let sealedBox = try? AES.GCM.SealedBox(combined: raw),
          let plaintext = try? AES.GCM.open(sealedBox, using: SymmetricKey(data: keyData)),
          let decoded = try? JSONDecoder().decode(CatalogPayload.self, from: plaintext)
    else {
      return CatalogPayload(logins: [], passkeys: [])
    }
    return decoded
  }

  private func base64UrlDecode(_ value: String) -> Data? {
    var normalized = value
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let rem = normalized.count % 4
    if rem != 0 {
      normalized += String(repeating: "=", count: 4 - rem)
    }
    return Data(base64Encoded: normalized)
  }

  @available(macOS 14.0, *)
  private func buildPasskeyAssertion(
    passkey: CatalogPasskey,
    clientDataHash: Data
  ) -> ASPasskeyAssertionCredential? {
    guard let pkcs8Data = base64UrlDecode(passkey.privateKeyPkcs8),
          let credIdData = base64UrlDecode(passkey.credentialId),
          let userHandleData = base64UrlDecode(passkey.userHandle),
          let privateKey = try? P256.Signing.PrivateKey(derRepresentation: pkcs8Data)
    else {
      return nil
    }
    let rpIdHash = Data(SHA256.hash(data: Data(passkey.rpId.utf8)))
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
    let flags: UInt8 = 0x1D
    var signCountBE = (passkey.signCount ?? 0).bigEndian
    var authData = Data()
    authData.append(rpIdHash)
    authData.append(flags)
    withUnsafeBytes(of: &signCountBE) { authData.append(contentsOf: $0) }

    var signedPayload = Data()
    signedPayload.append(authData)
    signedPayload.append(clientDataHash)
    guard let signature = try? privateKey.signature(for: signedPayload).derRepresentation else {
      return nil
    }
    return ASPasskeyAssertionCredential(
      userHandle: userHandleData,
      relyingParty: passkey.rpId,
      signature: signature,
      clientDataHash: clientDataHash,
      authenticatorData: authData,
      credentialID: credIdData
    )
  }

  private func generateTotpCode(from rawInput: String) -> String? {
    let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
    var secretStr = trimmed
    var digits = 6
    var period = 30
    var algorithm = "SHA1"

    if trimmed.lowercased().hasPrefix("otpauth://"),
       let comps = URLComponents(string: trimmed)
    {
      for item in comps.queryItems ?? [] {
        switch item.name.lowercased() {
        case "secret":
          if let val = item.value { secretStr = val }
        case "digits":
          if let val = item.value, let n = Int(val), n == 6 || n == 8 { digits = n }
        case "period":
          if let val = item.value, let n = Int(val), n > 0 { period = n }
        case "algorithm":
          if let val = item.value { algorithm = val.uppercased() }
        default:
          break
        }
      }
    }

    guard let keyData = decodeBase32(secretStr), !keyData.isEmpty else { return nil }
    let counter = UInt64(Date().timeIntervalSince1970) / UInt64(period)
    var counterBE = counter.bigEndian
    let counterData = Data(bytes: &counterBE, count: MemoryLayout<UInt64>.size)
    let symKey = SymmetricKey(data: keyData)

    let mac: Data
    switch algorithm {
    case "SHA256":
      mac = Data(HMAC<SHA256>.authenticationCode(for: counterData, using: symKey))
    case "SHA512":
      mac = Data(HMAC<SHA512>.authenticationCode(for: counterData, using: symKey))
    default:
      mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: symKey))
    }

    guard let lastByte = mac.last else { return nil }
    let offset = Int(lastByte & 0x0f)
    guard offset + 4 <= mac.count else { return nil }
    let binary =
      (UInt32(mac[offset] & 0x7f) << 24)
      | (UInt32(mac[offset + 1]) << 16)
      | (UInt32(mac[offset + 2]) << 8)
      | UInt32(mac[offset + 3])
    var modulus: UInt32 = 1
    for _ in 0..<digits { modulus *= 10 }
    let code = binary % modulus
    return String(format: "%0\(digits)u", code)
  }

  private func decodeBase32(_ input: String) -> Data? {
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    var lookup: [Character: UInt8] = [:]
    for (idx, ch) in alphabet.enumerated() { lookup[ch] = UInt8(idx) }

    var buffer: UInt32 = 0
    var bitsLeft = 0
    var output = Data()
    for ch in input.uppercased() {
      if ch == "=" || ch == " " || ch == "-" { continue }
      guard let val = lookup[ch] else { return nil }
      buffer = (buffer << 5) | UInt32(val)
      bitsLeft += 5
      if bitsLeft >= 8 {
        bitsLeft -= 8
        output.append(UInt8((buffer >> bitsLeft) & 0xff))
      }
    }
    return output
  }

  private func readCatalogKey() -> Data? {
    let sharedQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.catalogKeyService,
      kSecAttrAccount as String: Self.catalogKeyAccount,
      kSecAttrAccessGroup as String: Self.sharedKeychainAccessGroup,
      kSecUseDataProtectionKeychain as String: true,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: AnyObject?
    let sharedStatus = SecItemCopyMatching(sharedQuery as CFDictionary, &item)
    if sharedStatus == errSecSuccess, let data = item as? Data {
      return data
    }
    let fallbackQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.catalogKeyService,
      kSecAttrAccount as String: Self.catalogKeyAccount,
      kSecUseDataProtectionKeychain as String: true,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    item = nil
    let fallbackStatus = SecItemCopyMatching(fallbackQuery as CFDictionary, &item)
    guard fallbackStatus == errSecSuccess else { return nil }
    return item as? Data
  }
}

@available(macOS 13.0, *)
extension MacCredentialProviderViewController: NSTableViewDataSource, NSTableViewDelegate {
  func numberOfRows(in tableView: NSTableView) -> Int {
    matchingLogins.count
  }

  func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
    let login = matchingLogins[row]
    let id = NSUserInterfaceItemIdentifier("PassLumaLoginCell")
    let cell = (tableView.makeView(withIdentifier: id, owner: self) as? NSTableCellView) ?? {
      let created = NSTableCellView()
      created.identifier = id
      let label = NSTextField(labelWithString: "")
      label.lineBreakMode = .byTruncatingTail
      label.translatesAutoresizingMaskIntoConstraints = false
      created.addSubview(label)
      created.textField = label
      NSLayoutConstraint.activate([
        label.leadingAnchor.constraint(equalTo: created.leadingAnchor, constant: 8),
        label.trailingAnchor.constraint(equalTo: created.trailingAnchor, constant: -8),
        label.centerYAnchor.constraint(equalTo: created.centerYAnchor),
      ])
      return created
    }()
    let subtitle = login.email ?? login.username
    cell.textField?.stringValue = subtitle.isEmpty ? login.title : "\(login.title) — \(subtitle)"
    return cell
  }
}
#endif
