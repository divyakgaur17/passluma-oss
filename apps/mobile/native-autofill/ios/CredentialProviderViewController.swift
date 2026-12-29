import AuthenticationServices
import CryptoKit
import LocalAuthentication
import Security
import UIKit

// MARK: - Shared Data Models & Helpers

private enum PassLumaAutofillConfig {
  static let appGroupId = "group.com.passluma.app"
  static let catalogEncFilename = "autofill-catalog.enc"
  static let catalogFilename = "autofill-catalog.json"
  static let indexFilename = "autofill-index.json"
  static let prefsFilename = "autofill-prefs.json"
  static let pendingSavesFilename = "autofill-pending-saves.json"
  static let pendingPasskeysFilename = "autofill-pending-passkeys.json"
  static let recentUsedFilename = "autofill-recent.json"
  static let passwordService = "com.passluma.app.autofill"
  static let totpService = "com.passluma.app.autofill.totp"
  static let fieldService = "com.passluma.app.autofill.field"
  static let passkeyService = "com.passluma.app.autofill.passkey"
  static let catalogKeyService = "com.passluma.app.autofill.catalog-key"
  static let catalogKeyAccount = "v1"
  static let pendingSaveService = "com.passluma.app.pending-save"
  static let pendingPasskeyService = "com.passluma.app.pending-passkey"

  static var keychainAccessGroup: String? {
    if let team = Bundle.main.object(forInfoDictionaryKey: "PassLumaTeamId") as? String,
       !team.isEmpty,
       !team.contains("$(") {
      return "\(team).\(appGroupId)"
    }
    return nil
  }
}

private enum PassLumaTheme {
  static let canvas = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x12 / 255.0, green: 0x16 / 255.0, blue: 0x19 / 255.0, alpha: 1)
      : UIColor(red: 0xF2 / 255.0, green: 0xF4 / 255.0, blue: 0xF7 / 255.0, alpha: 1)
  }

  static let surface = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x1C / 255.0, green: 0x21 / 255.0, blue: 0x24 / 255.0, alpha: 1)
      : UIColor.white
  }

  static let surfaceSubtle = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x25 / 255.0, green: 0x2B / 255.0, blue: 0x2F / 255.0, alpha: 1)
      : UIColor(red: 0xE9 / 255.0, green: 0xEE / 255.0, blue: 0xF2 / 255.0, alpha: 1)
  }

  static let hairline = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(white: 1.0, alpha: 0.09)
      : UIColor(red: 0x0F / 255.0, green: 0x17 / 255.0, blue: 0x2A / 255.0, alpha: 0.09)
  }

  static let accent = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x2B / 255.0, green: 0xB3 / 255.0, blue: 0xC0 / 255.0, alpha: 1)
      : UIColor(red: 0x0E / 255.0, green: 0x6B / 255.0, blue: 0x7B / 255.0, alpha: 1)
  }

  static let warningBg = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x3D / 255.0, green: 0x29 / 255.0, blue: 0x17 / 255.0, alpha: 1)
      : UIColor(red: 0xFF / 255.0, green: 0xF4 / 255.0, blue: 0xE5 / 255.0, alpha: 1)
  }

  static let warningFg = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0xF5 / 255.0, green: 0xA6 / 255.0, blue: 0x23 / 255.0, alpha: 1)
      : UIColor(red: 0xB2 / 255.0, green: 0x5E / 255.0, blue: 0x09 / 255.0, alpha: 1)
  }

  static let iconSurface = UIColor { trait in
    trait.userInterfaceStyle == .dark
      ? UIColor(red: 0x28 / 255.0, green: 0x30 / 255.0, blue: 0x35 / 255.0, alpha: 1)
      : UIColor(red: 0xE5 / 255.0, green: 0xEC / 255.0, blue: 0xF0 / 255.0, alpha: 1)
  }
}

private struct CatalogField: Codable {
  let label: String
  let value: String
  let secretKey: String?
}

private struct CatalogEntry: Codable {
  let itemId: String
  let category: String
  let title: String
  let subtitle: String
  let email: String
  let username: String
  let website: String
  let hosts: [String]
  let iconUrl: String?
  let isIpHost: Bool
  let hasTotp: Bool
  let subdomainOnly: Bool
  let favorite: Bool
  let lastUsedAt: Double
  let fields: [CatalogField]
  var rpId: String? = nil
  var credentialId: String? = nil
  var userHandle: String? = nil
}

private struct PendingPasskeyMeta: Codable {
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

private struct LegacyIndexEntry: Decodable {
  let itemId: String
  let title: String
  let username: String
  let hosts: [String]
  let hasTotp: Bool
  let subdomainOnly: Bool
}

private struct PendingSaveMeta: Codable {
  let itemId: String
  let title: String
  let url: String
  let username: String
  let createdAt: Double
}

private enum AutofillMode {
  case passwordList
  case oneTimeCode
  case textInsert
}

private enum PassLumaKeychain {
  static func read(service: String, account: String, authContext: LAContext? = nil) -> String? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    if let group = PassLumaAutofillConfig.keychainAccessGroup {
      query[kSecAttrAccessGroup as String] = group
    }
    if let authContext {
      query[kSecUseAuthenticationContext as String] = authContext
    }
    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess,
          let data = result as? Data,
          let value = String(data: data, encoding: .utf8)
    else { return nil }
    return value
  }

  static func write(
    service: String,
    account: String,
    value: String,
    requireUserPresence: Bool = true
  ) {
    guard let data = value.data(using: .utf8) else { return }
    var deleteQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    if let group = PassLumaAutofillConfig.keychainAccessGroup {
      deleteQuery[kSecAttrAccessGroup as String] = group
    }
    SecItemDelete(deleteQuery as CFDictionary)

    var addQuery = deleteQuery
    addQuery[kSecValueData as String] = data
    if requireUserPresence,
       let accessControl = SecAccessControlCreateWithFlags(
         kCFAllocatorDefault,
         kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
         .userPresence,
         nil
       ) {
      addQuery[kSecAttrAccessControl as String] = accessControl
    } else {
      addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
    SecItemAdd(addQuery as CFDictionary, nil)
  }
}

// MARK: - RFC 6238 TOTP Generator (CryptoKit, zero dependencies)

private enum PassLumaTotp {
  static func generateCode(from raw: String, date: Date = Date()) -> String? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return nil }

    var secretString = trimmed
    var digits = 6
    var period = 30.0
    var algorithm = "SHA1"

    if trimmed.lowercased().hasPrefix("otpauth://"),
       let comps = URLComponents(string: trimmed) {
      for item in comps.queryItems ?? [] {
        let name = item.name.lowercased()
        guard let val = item.value else { continue }
        if name == "secret" {
          secretString = val
        } else if name == "digits", let d = Int(val), (6...8).contains(d) {
          digits = d
        } else if name == "period", let p = Double(val), p > 0 {
          period = p
        } else if name == "algorithm" {
          algorithm = val.uppercased()
        }
      }
    }

    guard let keyData = decodeBase32(secretString), !keyData.isEmpty else { return nil }
    let counter = UInt64(floor(date.timeIntervalSince1970 / period))
    var bigEndianCounter = counter.bigEndian
    let counterData = Data(bytes: &bigEndianCounter, count: MemoryLayout<UInt64>.size)

    let mac: Data
    let key = SymmetricKey(data: keyData)
    switch algorithm {
    case "SHA256":
      mac = Data(HMAC<SHA256>.authenticationCode(for: counterData, using: key))
    case "SHA512":
      mac = Data(HMAC<SHA512>.authenticationCode(for: counterData, using: key))
    default:
      mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key))
    }

    guard let lastByte = mac.last else { return nil }
    let offset = Int(lastByte & 0x0f)
    guard offset + 4 <= mac.count else { return nil }
    let truncated =
      (UInt32(mac[offset] & 0x7f) << 24)
      | (UInt32(mac[offset + 1]) << 16)
      | (UInt32(mac[offset + 2]) << 8)
      | UInt32(mac[offset + 3])
    var modulus: UInt32 = 1
    for _ in 0..<digits { modulus *= 10 }
    return String(format: "%0*u", digits, truncated % modulus)
  }

  private static func decodeBase32(_ input: String) -> Data? {
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    var map = [Character: UInt8]()
    for (idx, ch) in alphabet.enumerated() { map[ch] = UInt8(idx) }

    let cleaned = input.uppercased().filter { $0 != "=" && $0 != " " && $0 != "-" }
    var buffer: UInt32 = 0
    var bitsLeft = 0
    var out = Data()
    for ch in cleaned {
      guard let val = map[ch] else { return nil }
      buffer = (buffer << 5) | UInt32(val)
      bitsLeft += 5
      if bitsLeft >= 8 {
        bitsLeft -= 8
        out.append(UInt8((buffer >> bitsLeft) & 0xff))
      }
    }
    return out
  }
}

// MARK: - Native WebAuthn P-256 ECDSA Passkey Crypto (CryptoKit + Canonical CBOR)

private enum PassLumaWebAuthn {
  /// Matches `PASSLUMA_PASSKEY_AAGUID` ("a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e")
  private static let aaguid = Data([
    0xa8, 0xf5, 0xc7, 0xe2, 0x4b, 0x91, 0x4d, 0x3a,
    0x9c, 0x6e, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e,
  ])

  static func encodeBase64Url(_ data: Data) -> String {
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func decodeBase64Url(_ input: String) -> Data? {
    var b64 = input
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let rem = b64.count % 4
    if rem > 0 { b64.append(String(repeating: "=", count: 4 - rem)) }
    return Data(base64Encoded: b64)
  }

  private static func cborHead(major: UInt8, value: Int) -> Data {
    let m = (major & 0x07) << 5
    if value < 24 {
      return Data([m | UInt8(value)])
    } else if value <= 0xff {
      return Data([m | 24, UInt8(value)])
    } else if value <= 0xffff {
      return Data([m | 25, UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }
    var be = UInt32(value).bigEndian
    var out = Data([m | 26])
    out.append(Data(bytes: &be, count: 4))
    return out
  }

  private static func cborBytes(_ data: Data) -> Data {
    var out = cborHead(major: 2, value: data.count)
    out.append(data)
    return out
  }

  private static func cborText(_ str: String) -> Data {
    let utf8 = Data(str.utf8)
    var out = cborHead(major: 3, value: utf8.count)
    out.append(utf8)
    return out
  }

  private static func encodeCoseEc2PublicKey(_ publicKey: P256.Signing.PublicKey) -> Data? {
    let x963 = publicKey.x963Representation
    guard x963.count == 65, x963[0] == 0x04 else { return nil }
    let x = Data(x963[1..<33])
    let y = Data(x963[33..<65])
    // CTAP2 canonical key order: 1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21), -3 (0x22)
    var out = Data([
      0xa5,       // map(5)
      0x01, 0x02, // 1: 2 (kty: EC2)
      0x03, 0x26, // 3: -7 (alg: ES256)
      0x20, 0x01, // -1: 1 (crv: P-256)
      0x21,       // -2: x
    ])
    out.append(cborBytes(x))
    out.append(0x22) // -3: y
    out.append(cborBytes(y))
    return out
  }

  @available(iOS 17.0, *)
  static func signAssertion(
    rpId: String,
    clientDataHash: Data,
    privateKeyPkcs8Base64Url: String,
    credentialId: Data,
    userHandle: Data
  ) -> ASPasskeyAssertionCredential? {
    guard let pkcs8 = decodeBase64Url(privateKeyPkcs8Base64Url),
          let key = try? P256.Signing.PrivateKey(derRepresentation: pkcs8)
    else { return nil }

    let rpHash = Data(SHA256.hash(data: Data(rpId.utf8)))
    // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
    var authData = Data()
    authData.append(rpHash)
    authData.append(0x1D)
    authData.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // signCount = 0

    var payload = Data()
    payload.append(authData)
    payload.append(clientDataHash)

    guard let signature = try? key.signature(for: payload).derRepresentation else {
      return nil
    }

    return ASPasskeyAssertionCredential(
      userHandle: userHandle,
      relyingParty: rpId,
      signature: signature,
      clientDataHash: clientDataHash,
      authenticatorData: authData,
      credentialID: credentialId
    )
  }

  struct CreatedPasskey {
    let credential: Any
    let credentialIdData: Data
    let credentialIdBase64Url: String
    let privateKeyPkcs8Base64Url: String
    let publicKeySpkiBase64Url: String
  }

  @available(iOS 17.0, *)
  static func createRegistration(
    rpId: String,
    clientDataHash: Data
  ) -> CreatedPasskey? {
    var credBytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, credBytes.count, &credBytes) == errSecSuccess else {
      return nil
    }
    let credentialId = Data(credBytes)
    let key = P256.Signing.PrivateKey()
    guard let cosePub = encodeCoseEc2PublicKey(key.publicKey) else { return nil }

    let rpHash = Data(SHA256.hash(data: Data(rpId.utf8)))
    // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
    var authData = Data()
    authData.append(rpHash)
    authData.append(0x5D)
    authData.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // signCount = 0
    authData.append(aaguid)
    authData.append(contentsOf: [UInt8((credentialId.count >> 8) & 0xff), UInt8(credentialId.count & 0xff)])
    authData.append(credentialId)
    authData.append(cosePub)

    // RFC 8949 canonical key order (by length then lex): "fmt" (3), "attStmt" (7), "authData" (8)
    var attestationObject = Data([0xa3])
    attestationObject.append(cborText("fmt"))
    attestationObject.append(cborText("none"))
    attestationObject.append(cborText("attStmt"))
    attestationObject.append(0xa0) // {}
    attestationObject.append(cborText("authData"))
    attestationObject.append(cborBytes(authData))

    let regCred = ASPasskeyRegistrationCredential(
      relyingParty: rpId,
      clientDataHash: clientDataHash,
      credentialID: credentialId,
      attestationObject: attestationObject
    )

    return CreatedPasskey(
      credential: regCred,
      credentialIdData: credentialId,
      credentialIdBase64Url: encodeBase64Url(credentialId),
      privateKeyPkcs8Base64Url: encodeBase64Url(key.derRepresentation),
      publicKeySpkiBase64Url: encodeBase64Url(key.publicKey.derRepresentation)
    )
  }
}

// MARK: - Strong Password Generator (SecRandomCopyBytes)

private enum PassLumaPasswordGenerator {
  private static let lower = Array("abcdefghijkmnopqrstuvwxyz")
  private static let upper = Array("ABCDEFGHJKLMNPQRSTUVWXYZ")
  private static let digits = Array("23456789")
  private static let symbols = Array("!@#$%^&*-_+=")
  private static let words = [
    "amber", "atlas", "birch", "cedar", "cloud", "coral", "delta", "ember",
    "falcon", "fjord", "glade", "harbor", "ivory", "jasper", "kayak", "lumen",
    "maple", "nebula", "olive", "orbit", "pebble", "prism", "quartz", "ridge",
    "saffron", "solace", "summit", "timber", "velvet", "willow", "zephyr", "zenith",
  ]

  static func randomInt(upperBound: Int) -> Int {
    guard upperBound > 1 else { return 0 }
    var value: UInt32 = 0
    _ = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt32>.size, &value)
    return Int(value % UInt32(upperBound))
  }

  static func generateStrong(length: Int = 20) -> String {
    let all = lower + upper + digits + symbols
    var chars = [
      lower[randomInt(upperBound: lower.count)],
      upper[randomInt(upperBound: upper.count)],
      digits[randomInt(upperBound: digits.count)],
      symbols[randomInt(upperBound: symbols.count)],
    ]
    while chars.count < length {
      chars.append(all[randomInt(upperBound: all.count)])
    }
    for i in stride(from: chars.count - 1, through: 1, by: -1) {
      let j = randomInt(upperBound: i + 1)
      chars.swapAt(i, j)
    }
    return String(chars)
  }

  static func generateAlphanumeric(length: Int = 18) -> String {
    let all = lower + upper + digits
    var chars = [
      lower[randomInt(upperBound: lower.count)],
      upper[randomInt(upperBound: upper.count)],
      digits[randomInt(upperBound: digits.count)],
    ]
    while chars.count < length {
      chars.append(all[randomInt(upperBound: all.count)])
    }
    for i in stride(from: chars.count - 1, through: 1, by: -1) {
      let j = randomInt(upperBound: i + 1)
      chars.swapAt(i, j)
    }
    return String(chars)
  }

  static func generatePassphrase() -> String {
    let picks = (0..<4).map { _ in words[randomInt(upperBound: words.count)] }
    return "\(picks.joined(separator: "-"))-\(10 + randomInt(upperBound: 89))"
  }
}

// MARK: - Rich Icon Cache

private struct AutofillPrefs: Codable {
  let showRichIcons: Bool
}

private enum PassLumaIconPrivacy {
  private static let blockedSuffixes = [
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".home.arpa",
    ".localdomain",
    ".onion",
    ".ts.net",
  ]

  static func isRichIconsEnabled() -> Bool {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
    ) else {
      return true
    }
    let prefsUrl = container.appendingPathComponent(PassLumaAutofillConfig.prefsFilename)
    guard let data = try? Data(contentsOf: prefsUrl),
          let prefs = try? JSONDecoder().decode(AutofillPrefs.self, from: data)
    else {
      return true
    }
    return prefs.showRichIcons
  }

  static func isPublicIconHost(_ rawHost: String) -> Bool {
    let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !host.isEmpty, host.contains("."), !host.contains(":") else { return false }
    if host == "localhost" { return false }
    if blockedSuffixes.contains(where: { host.hasSuffix($0) }) { return false }
    // Reject IPv4 literals (digits and dots only)
    if host.allSatisfy({ $0.isNumber || $0 == "." }) { return false }
    return true
  }

  static func buildIconUrl(forHost host: String) -> String? {
    guard isRichIconsEnabled(), isPublicIconHost(host) else { return nil }
    let normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return "https://icons.passluma.com/v1/icon?domain=\(normalized)"
  }
}

private final class PassLumaIconLoader {
  static let shared = PassLumaIconLoader()
  private let cache = NSCache<NSString, UIImage>()
  private let session: URLSession

  private init() {
    cache.countLimit = 120
    let cfg = URLSessionConfiguration.default
    cfg.timeoutIntervalForRequest = 4
    cfg.requestCachePolicy = .returnCacheDataElseLoad
    session = URLSession(configuration: cfg)
  }

  func load(urlString: String, completion: @escaping (UIImage?) -> Void) {
    // SEC-39: Never perform outbound icon proxy requests when rich icons are disabled.
    guard PassLumaIconPrivacy.isRichIconsEnabled() else {
      completion(nil)
      return
    }
    if let hit = cache.object(forKey: urlString as NSString) {
      completion(hit)
      return
    }
    guard let url = URL(string: urlString), url.scheme?.lowercased() == "https" else {
      completion(nil)
      return
    }
    session.dataTask(with: url) { [weak self] data, response, _ in
      guard let http = response as? HTTPURLResponse,
            (200...299).contains(http.statusCode),
            let data,
            let image = UIImage(data: data)
      else {
        DispatchQueue.main.async { completion(nil) }
        return
      }
      self?.cache.setObject(image, forKey: urlString as NSString)
      DispatchQueue.main.async { completion(image) }
    }.resume()
  }
}

// MARK: - Vault Row Cell

private final class PassLumaVaultCell: UITableViewCell {
  static let reuseId = "PassLumaVaultCell"

  private let iconContainer = UIView()
  private let iconImageView = UIImageView()
  private let iconSymbolView = UIImageView()
  private let initialsLabel = UILabel()
  private let titleLabel = UILabel()
  private let subtitleLabel = UILabel()
  private let chevronView = UIImageView()
  private var currentIconUrl: String?

  override init(style: UITableViewCell.CellStyle, reuseIdentifier: String?) {
    super.init(style: style, reuseIdentifier: reuseIdentifier)
    backgroundColor = PassLumaTheme.surface
    let selectedBg = UIView()
    selectedBg.backgroundColor = PassLumaTheme.surfaceSubtle
    selectedBackgroundView = selectedBg

    iconContainer.translatesAutoresizingMaskIntoConstraints = false
    iconContainer.layer.cornerRadius = 13.3
    iconContainer.layer.cornerCurve = .continuous
    iconContainer.layer.borderWidth = 1
    iconContainer.layer.borderColor = PassLumaTheme.hairline.cgColor
    iconContainer.clipsToBounds = true
    iconContainer.backgroundColor = PassLumaTheme.iconSurface

    iconImageView.translatesAutoresizingMaskIntoConstraints = false
    iconImageView.contentMode = .scaleAspectFit
    iconImageView.clipsToBounds = true

    iconSymbolView.translatesAutoresizingMaskIntoConstraints = false
    iconSymbolView.contentMode = .scaleAspectFit
    iconSymbolView.tintColor = .secondaryLabel

    initialsLabel.translatesAutoresizingMaskIntoConstraints = false
    initialsLabel.font = .systemFont(ofSize: 13, weight: .bold)
    initialsLabel.textAlignment = .center
    initialsLabel.textColor = PassLumaTheme.accent

    iconContainer.addSubview(iconImageView)
    iconContainer.addSubview(iconSymbolView)
    iconContainer.addSubview(initialsLabel)

    titleLabel.translatesAutoresizingMaskIntoConstraints = false
    titleLabel.font = .systemFont(ofSize: 16, weight: .semibold)
    titleLabel.textColor = .label
    titleLabel.lineBreakMode = .byTruncatingTail

    subtitleLabel.translatesAutoresizingMaskIntoConstraints = false
    subtitleLabel.font = .systemFont(ofSize: 14, weight: .regular)
    subtitleLabel.textColor = .secondaryLabel
    subtitleLabel.lineBreakMode = .byTruncatingTail

    let textStack = UIStackView(arrangedSubviews: [titleLabel, subtitleLabel])
    textStack.translatesAutoresizingMaskIntoConstraints = false
    textStack.axis = .vertical
    textStack.spacing = 2

    chevronView.translatesAutoresizingMaskIntoConstraints = false
    chevronView.image = UIImage(systemName: "chevron.right")
    chevronView.preferredSymbolConfiguration = UIImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
    chevronView.tintColor = .tertiaryLabel

    contentView.addSubview(iconContainer)
    contentView.addSubview(textStack)
    contentView.addSubview(chevronView)

    NSLayoutConstraint.activate([
      iconContainer.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14),
      iconContainer.centerYAnchor.constraint(equalTo: contentView.centerYAnchor),
      iconContainer.widthAnchor.constraint(equalToConstant: 38),
      iconContainer.heightAnchor.constraint(equalToConstant: 38),

      iconImageView.topAnchor.constraint(equalTo: iconContainer.topAnchor, constant: 5),
      iconImageView.bottomAnchor.constraint(equalTo: iconContainer.bottomAnchor, constant: -5),
      iconImageView.leadingAnchor.constraint(equalTo: iconContainer.leadingAnchor, constant: 5),
      iconImageView.trailingAnchor.constraint(equalTo: iconContainer.trailingAnchor, constant: -5),

      iconSymbolView.centerXAnchor.constraint(equalTo: iconContainer.centerXAnchor),
      iconSymbolView.centerYAnchor.constraint(equalTo: iconContainer.centerYAnchor),
      iconSymbolView.widthAnchor.constraint(equalToConstant: 20),
      iconSymbolView.heightAnchor.constraint(equalToConstant: 20),

      initialsLabel.centerXAnchor.constraint(equalTo: iconContainer.centerXAnchor),
      initialsLabel.centerYAnchor.constraint(equalTo: iconContainer.centerYAnchor),

      textStack.leadingAnchor.constraint(equalTo: iconContainer.trailingAnchor, constant: 12),
      textStack.trailingAnchor.constraint(equalTo: chevronView.leadingAnchor, constant: -10),
      textStack.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 11),
      textStack.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -11),

      chevronView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),
      chevronView.centerYAnchor.constraint(equalTo: contentView.centerYAnchor),
      chevronView.widthAnchor.constraint(equalToConstant: 12),
    ])
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func prepareForReuse() {
    super.prepareForReuse()
    currentIconUrl = nil
    iconImageView.image = nil
    iconImageView.isHidden = true
    iconSymbolView.image = nil
    iconSymbolView.isHidden = true
    initialsLabel.isHidden = true
  }

  func configure(with entry: CatalogEntry) {
    titleLabel.text = entry.title
    subtitleLabel.text = entry.subtitle.isEmpty ? entry.username : entry.subtitle
    subtitleLabel.isHidden = (subtitleLabel.text ?? "").isEmpty

    iconImageView.isHidden = true
    iconSymbolView.isHidden = true
    initialsLabel.isHidden = true
    iconContainer.backgroundColor = PassLumaTheme.iconSurface

    if entry.category == "passkeys" {
      iconSymbolView.image = UIImage(systemName: "person.badge.key.fill")
      iconSymbolView.tintColor = PassLumaTheme.accent
      iconSymbolView.isHidden = false
      if let iconUrl = entry.iconUrl, !iconUrl.isEmpty {
        currentIconUrl = iconUrl
        PassLumaIconLoader.shared.load(urlString: iconUrl) { [weak self] image in
          guard let self, self.currentIconUrl == iconUrl, let image else { return }
          self.iconImageView.image = image
          self.iconImageView.isHidden = false
          self.iconSymbolView.isHidden = true
        }
      }
      return
    }
    if entry.category == "payments" {
      iconSymbolView.image = UIImage(systemName: "creditcard")
      iconSymbolView.tintColor = PassLumaTheme.accent
      iconSymbolView.isHidden = false
      return
    }
    if entry.category == "personal" {
      iconSymbolView.image = UIImage(systemName: "person.text.rectangle")
      iconSymbolView.tintColor = PassLumaTheme.accent
      iconSymbolView.isHidden = false
      return
    }
    if entry.category == "ids" {
      iconSymbolView.image = UIImage(systemName: "doc.text")
      iconSymbolView.tintColor = PassLumaTheme.accent
      iconSymbolView.isHidden = false
      return
    }
    if entry.isIpHost {
      iconSymbolView.image = UIImage(systemName: "globe")
      iconSymbolView.tintColor = .secondaryLabel
      iconSymbolView.isHidden = false
      return
    }

    let initials = makeInitials(entry.title)
    initialsLabel.text = initials
    initialsLabel.isHidden = false

    if let iconUrl = entry.iconUrl, !iconUrl.isEmpty {
      currentIconUrl = iconUrl
      PassLumaIconLoader.shared.load(urlString: iconUrl) { [weak self] image in
        guard let self, self.currentIconUrl == iconUrl, let image else { return }
        self.iconImageView.image = image
        self.iconImageView.isHidden = false
        self.initialsLabel.isHidden = true
      }
    }
  }

  private func makeInitials(_ title: String) -> String {
    let cleaned = title.replacingOccurrences(of: "www.", with: "")
    let letters = cleaned.split { !$0.isLetter && !$0.isNumber }
    if letters.count >= 2, let a = letters[0].first, let b = letters[1].first {
      return "\(a)\(b)".uppercased()
    }
    let first = String(cleaned.prefix(2)).uppercased()
    return first.isEmpty ? "P" : first
  }
}

// MARK: - Field Detail Screen

private final class PassLumaFieldDetailViewController: UIViewController {
  private let entry: CatalogEntry
  private let mode: AutofillMode
  private let showDomainWarning: Bool
  private let onSelectText: (String) -> Void
  private let onSelectPasswordLogin: (CatalogEntry) -> Void
  private let onAuthenticate: (@escaping (LAContext?) -> Void) -> Void

  private var revealedSecrets: [String: String] = [:]
  private let stackView = UIStackView()

  init(
    entry: CatalogEntry,
    mode: AutofillMode,
    showDomainWarning: Bool,
    onSelectText: @escaping (String) -> Void,
    onSelectPasswordLogin: @escaping (CatalogEntry) -> Void,
    onAuthenticate: @escaping (@escaping (LAContext?) -> Void) -> Void
  ) {
    self.entry = entry
    self.mode = mode
    self.showDomainWarning = showDomainWarning
    self.onSelectText = onSelectText
    self.onSelectPasswordLogin = onSelectPasswordLogin
    self.onAuthenticate = onAuthenticate
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    title = entry.title
    view.backgroundColor = PassLumaTheme.canvas

    let scroll = UIScrollView()
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.alwaysBounceVertical = true
    view.addSubview(scroll)

    stackView.translatesAutoresizingMaskIntoConstraints = false
    stackView.axis = .vertical
    stackView.spacing = 14
    scroll.addSubview(stackView)

    NSLayoutConstraint.activate([
      scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
      scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),

      stackView.topAnchor.constraint(equalTo: scroll.topAnchor, constant: 12),
      stackView.leadingAnchor.constraint(equalTo: scroll.frameLayoutGuide.leadingAnchor, constant: 16),
      stackView.trailingAnchor.constraint(equalTo: scroll.frameLayoutGuide.trailingAnchor, constant: -16),
      stackView.bottomAnchor.constraint(equalTo: scroll.bottomAnchor, constant: -24),
    ])

    rebuildContent()
  }

  private func rebuildContent() {
    stackView.arrangedSubviews.forEach { $0.removeFromSuperview() }

    if showDomainWarning {
      stackView.addArrangedSubview(makeWarningBanner())
    }

    let sectionHeader = UILabel()
    sectionHeader.text = "Autofill available"
    sectionHeader.font = .systemFont(ofSize: 14, weight: .medium)
    sectionHeader.textColor = .secondaryLabel
    stackView.addArrangedSubview(sectionHeader)

    if mode == .passwordList && entry.category == "logins" {
      let fillBtn = UIButton(type: .system)
      var cfg = UIButton.Configuration.filled()
      cfg.title = "Autofill login"
      cfg.baseBackgroundColor = PassLumaTheme.accent
      cfg.baseForegroundColor = .white
      cfg.cornerStyle = .large
      cfg.contentInsets = NSDirectionalEdgeInsets(top: 13, leading: 16, bottom: 13, trailing: 16)
      fillBtn.configuration = cfg
      fillBtn.addAction(UIAction { [weak self] _ in
        guard let self else { return }
        self.onSelectPasswordLogin(self.entry)
      }, for: .touchUpInside)
      stackView.addArrangedSubview(fillBtn)
    }

    let card = UIView()
    card.backgroundColor = PassLumaTheme.surface
    card.layer.cornerRadius = 16
    card.layer.cornerCurve = .continuous
    card.layer.borderWidth = 1
    card.layer.borderColor = PassLumaTheme.hairline.cgColor
    card.clipsToBounds = true

    let cardStack = UIStackView()
    cardStack.translatesAutoresizingMaskIntoConstraints = false
    cardStack.axis = .vertical
    card.addSubview(cardStack)
    NSLayoutConstraint.activate([
      cardStack.topAnchor.constraint(equalTo: card.topAnchor),
      cardStack.leadingAnchor.constraint(equalTo: card.leadingAnchor),
      cardStack.trailingAnchor.constraint(equalTo: card.trailingAnchor),
      cardStack.bottomAnchor.constraint(equalTo: card.bottomAnchor),
    ])

    cardStack.addArrangedSubview(makeCardNoticeStrip())

    let fields = effectiveFields()
    for (idx, field) in fields.enumerated() {
      if idx > 0 {
        let sep = UIView()
        sep.backgroundColor = PassLumaTheme.hairline
        sep.heightAnchor.constraint(equalToConstant: 1 / UIScreen.main.scale).isActive = true
        let sepWrap = UIView()
        sepWrap.addSubview(sep)
        sep.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
          sep.leadingAnchor.constraint(equalTo: sepWrap.leadingAnchor, constant: 16),
          sep.trailingAnchor.constraint(equalTo: sepWrap.trailingAnchor, constant: -16),
          sep.topAnchor.constraint(equalTo: sepWrap.topAnchor),
          sep.bottomAnchor.constraint(equalTo: sepWrap.bottomAnchor),
        ])
        cardStack.addArrangedSubview(sepWrap)
      }
      cardStack.addArrangedSubview(makeFieldRow(field))
    }

    stackView.addArrangedSubview(card)
  }

  private func effectiveFields() -> [CatalogField] {
    if !entry.fields.isEmpty { return entry.fields }
    var fallback: [CatalogField] = []
    if !entry.email.isEmpty {
      fallback.append(CatalogField(label: "Email", value: entry.email, secretKey: nil))
    } else if !entry.username.isEmpty {
      fallback.append(
        CatalogField(
          label: entry.username.contains("@") ? "Email" : "Username",
          value: entry.username,
          secretKey: nil
        )
      )
    }
    fallback.append(CatalogField(label: "Password", value: "", secretKey: "password"))
    if entry.hasTotp {
      fallback.append(CatalogField(label: "2FA Code", value: "", secretKey: "totp"))
    }
    if !entry.website.isEmpty {
      fallback.append(CatalogField(label: "Website", value: entry.website, secretKey: nil))
    }
    return fallback
  }

  private func makeWarningBanner() -> UIView {
    let wrap = UIView()
    wrap.backgroundColor = PassLumaTheme.warningBg
    wrap.layer.cornerRadius = 16
    wrap.layer.cornerCurve = .continuous

    let icon = UIImageView(image: UIImage(systemName: "info.circle"))
    icon.tintColor = PassLumaTheme.warningFg
    icon.translatesAutoresizingMaskIntoConstraints = false
    icon.contentMode = .scaleAspectFit

    let label = UILabel()
    label.text = "Make sure you trust this site, as this form might be coming from a different domain."
    label.textColor = PassLumaTheme.warningFg
    label.font = .systemFont(ofSize: 14, weight: .medium)
    label.numberOfLines = 0
    label.translatesAutoresizingMaskIntoConstraints = false

    wrap.addSubview(icon)
    wrap.addSubview(label)
    NSLayoutConstraint.activate([
      icon.leadingAnchor.constraint(equalTo: wrap.leadingAnchor, constant: 14),
      icon.topAnchor.constraint(equalTo: wrap.topAnchor, constant: 14),
      icon.widthAnchor.constraint(equalToConstant: 18),
      icon.heightAnchor.constraint(equalToConstant: 18),

      label.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 10),
      label.trailingAnchor.constraint(equalTo: wrap.trailingAnchor, constant: -14),
      label.topAnchor.constraint(equalTo: wrap.topAnchor, constant: 12),
      label.bottomAnchor.constraint(equalTo: wrap.bottomAnchor, constant: -12),
    ])
    return wrap
  }

  private func makeCardNoticeStrip() -> UIView {
    let wrap = UIView()
    wrap.backgroundColor = PassLumaTheme.surfaceSubtle

    let icon = UIImageView(image: UIImage(systemName: "info.circle"))
    icon.tintColor = .secondaryLabel
    icon.translatesAutoresizingMaskIntoConstraints = false

    let label = UILabel()
    label.text = "Tap on the field you want to autofill."
    label.textColor = .label
    label.font = .systemFont(ofSize: 14, weight: .regular)
    label.translatesAutoresizingMaskIntoConstraints = false

    wrap.addSubview(icon)
    wrap.addSubview(label)
    NSLayoutConstraint.activate([
      icon.leadingAnchor.constraint(equalTo: wrap.leadingAnchor, constant: 14),
      icon.centerYAnchor.constraint(equalTo: wrap.centerYAnchor),
      icon.widthAnchor.constraint(equalToConstant: 17),
      icon.heightAnchor.constraint(equalToConstant: 17),

      label.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 10),
      label.trailingAnchor.constraint(equalTo: wrap.trailingAnchor, constant: -14),
      label.topAnchor.constraint(equalTo: wrap.topAnchor, constant: 13),
      label.bottomAnchor.constraint(equalTo: wrap.bottomAnchor, constant: -13),
    ])
    return wrap
  }

  private func makeFieldRow(_ field: CatalogField) -> UIView {
    let row = UIControl()
    row.translatesAutoresizingMaskIntoConstraints = false

    let keyLabel = UILabel()
    keyLabel.text = field.label
    keyLabel.font = .systemFont(ofSize: 13, weight: .regular)
    keyLabel.textColor = .secondaryLabel
    keyLabel.translatesAutoresizingMaskIntoConstraints = false

    let valLabel = UILabel()
    valLabel.font = .systemFont(ofSize: 17, weight: .regular)
    valLabel.textColor = .label
    valLabel.numberOfLines = 1
    valLabel.lineBreakMode = .byTruncatingTail
    valLabel.translatesAutoresizingMaskIntoConstraints = false

    let isSecret = field.secretKey != nil
    if let sKey = field.secretKey {
      if let revealed = revealedSecrets[sKey] {
        valLabel.text = revealed
        if sKey == "totp" {
          valLabel.font = .monospacedDigitSystemFont(ofSize: 18, weight: .semibold)
        }
      } else if sKey == "totp" {
        valLabel.text = "••••••"
      } else {
        valLabel.text = field.value.isEmpty ? "••••••••••" : field.value
      }
    } else {
      valLabel.text = field.value
    }

    row.addSubview(keyLabel)
    row.addSubview(valLabel)

    var trailingAnchor = row.trailingAnchor
    var trailingConstant: CGFloat = -16

    if isSecret, let sKey = field.secretKey {
      let eyeBtn = UIButton(type: .system)
      eyeBtn.translatesAutoresizingMaskIntoConstraints = false
      let isRevealed = revealedSecrets[sKey] != nil
      eyeBtn.setImage(
        UIImage(systemName: isRevealed ? "eye.slash" : "eye"),
        for: .normal
      )
      eyeBtn.tintColor = PassLumaTheme.accent
      eyeBtn.addAction(UIAction { [weak self] _ in
        self?.toggleReveal(secretKey: sKey)
      }, for: .touchUpInside)
      row.addSubview(eyeBtn)
      NSLayoutConstraint.activate([
        eyeBtn.trailingAnchor.constraint(equalTo: row.trailingAnchor, constant: -14),
        eyeBtn.centerYAnchor.constraint(equalTo: row.centerYAnchor),
        eyeBtn.widthAnchor.constraint(equalToConstant: 32),
        eyeBtn.heightAnchor.constraint(equalToConstant: 32),
      ])
      trailingAnchor = eyeBtn.leadingAnchor
      trailingConstant = -8
    }

    NSLayoutConstraint.activate([
      keyLabel.topAnchor.constraint(equalTo: row.topAnchor, constant: 13),
      keyLabel.leadingAnchor.constraint(equalTo: row.leadingAnchor, constant: 16),
      keyLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: trailingConstant),

      valLabel.topAnchor.constraint(equalTo: keyLabel.bottomAnchor, constant: 4),
      valLabel.leadingAnchor.constraint(equalTo: row.leadingAnchor, constant: 16),
      valLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: trailingConstant),
      valLabel.bottomAnchor.constraint(equalTo: row.bottomAnchor, constant: -14),
    ])

    row.addAction(UIAction { [weak self] _ in
      self?.handleTapField(field)
    }, for: .touchUpInside)

    return row
  }

  private func resolveSecret(secretKey: String, authContext: LAContext?) -> String? {
    if secretKey == "password" {
      return PassLumaKeychain.read(
        service: PassLumaAutofillConfig.passwordService,
        account: entry.itemId,
        authContext: authContext
      )
    }
    if secretKey == "totp" {
      guard let raw = PassLumaKeychain.read(
        service: PassLumaAutofillConfig.totpService,
        account: entry.itemId,
        authContext: authContext
      ) else { return nil }
      return PassLumaTotp.generateCode(from: raw)
    }
    if secretKey.hasPrefix("field:") {
      let key = String(secretKey.dropFirst("field:".count))
      return PassLumaKeychain.read(
        service: PassLumaAutofillConfig.fieldService,
        account: "\(entry.itemId):\(key)",
        authContext: authContext
      )
    }
    return nil
  }

  private func toggleReveal(secretKey: String) {
    if revealedSecrets[secretKey] != nil {
      revealedSecrets.removeValue(forKey: secretKey)
      rebuildContent()
      return
    }
    onAuthenticate { [weak self] ctx in
      guard let self, let ctx else { return }
      if let val = self.resolveSecret(secretKey: secretKey, authContext: ctx) {
        self.revealedSecrets[secretKey] = val
        self.rebuildContent()
      }
    }
  }

  private func handleTapField(_ field: CatalogField) {
    if mode == .passwordList && entry.category == "logins" {
      onSelectPasswordLogin(entry)
      return
    }
    if let sKey = field.secretKey {
      onAuthenticate { [weak self] ctx in
        guard let self, let ctx,
              let secret = self.resolveSecret(secretKey: sKey, authContext: ctx)
        else { return }
        self.onSelectText(secret)
      }
    } else if !field.value.isEmpty {
      onSelectText(field.value)
    }
  }
}

// MARK: - Vault List Screen

private final class PassLumaVaultListViewController: UIViewController,
  UITableViewDataSource,
  UITableViewDelegate,
  UITextFieldDelegate
{
  private struct VaultSection {
    let title: String
    let indexTitle: String
    let items: [CatalogEntry]
  }

  private let categories: [(key: String, label: String)] = [
    ("all", "All Items"),
    ("logins", "Logins"),
    ("passkeys", "Passkeys"),
    ("payments", "Payments"),
    ("personal", "Personal Info"),
    ("ids", "IDs"),
  ]

  private var mode: AutofillMode = .passwordList
  private var requestedHosts: [String] = []
  private var allEntries: [CatalogEntry] = []
  private var recentTimestamps: [String: Double] = [:]
  private var selectedCategory = "all"
  private var searchText = ""
  private var sections: [VaultSection] = []

  var onCancel: (() -> Void)?
  var onSelectPasswordLogin: ((CatalogEntry) -> Void)?
  var onSelectPasskey: ((CatalogEntry) -> Void)?
  var onSelectOneTimeCode: ((CatalogEntry) -> Void)?
  var onSelectText: ((String, String) -> Void)?
  var onAuthenticate: ((@escaping (LAContext?) -> Void) -> Void)?

  private let searchContainer = UIView()
  private let searchField = UITextField()
  private let pillScroll = UIScrollView()
  private let pillStack = UIStackView()
  private var pillButtons: [String: UIButton] = [:]
  private let tableView = UITableView(frame: .zero, style: .insetGrouped)
  private let emptyLabel = UILabel()

  override func viewDidLoad() {
    super.viewDidLoad()
    title = "PassLuma Vault"
    view.backgroundColor = PassLumaTheme.canvas

    navigationItem.leftBarButtonItem = UIBarButtonItem(
      image: UIImage(systemName: "xmark"),
      style: .plain,
      target: self,
      action: #selector(handleCancelTap)
    )
    navigationItem.leftBarButtonItem?.tintColor = .label

    configureSearchBar()
    configureCategoryPills()
    configureTableView()
    rebuildSections()
  }

  func configure(
    mode: AutofillMode,
    requestedHosts: [String],
    entries: [CatalogEntry],
    recentTimestamps: [String: Double]
  ) {
    self.mode = mode
    self.requestedHosts = requestedHosts
    self.allEntries = entries
    self.recentTimestamps = recentTimestamps
    self.selectedCategory = (mode == .textInsert) ? "all" : "logins"
    if isViewLoaded {
      updatePillStyles()
      rebuildSections()
    }
  }

  private func configureSearchBar() {
    searchContainer.translatesAutoresizingMaskIntoConstraints = false
    searchContainer.backgroundColor = PassLumaTheme.surface
    searchContainer.layer.cornerRadius = 21
    searchContainer.layer.cornerCurve = .continuous
    searchContainer.layer.borderWidth = 1
    searchContainer.layer.borderColor = PassLumaTheme.hairline.cgColor

    let mag = UIImageView(image: UIImage(systemName: "magnifyingglass"))
    mag.tintColor = .secondaryLabel
    mag.translatesAutoresizingMaskIntoConstraints = false
    mag.contentMode = .scaleAspectFit

    searchField.translatesAutoresizingMaskIntoConstraints = false
    searchField.placeholder = "Search in your vault"
    searchField.font = .systemFont(ofSize: 16)
    searchField.textColor = .label
    searchField.clearButtonMode = .whileEditing
    searchField.autocorrectionType = .no
    searchField.autocapitalizationType = .none
    searchField.returnKeyType = .search
    searchField.delegate = self
    searchField.addTarget(self, action: #selector(handleSearchChanged), for: .editingChanged)

    searchContainer.addSubview(mag)
    searchContainer.addSubview(searchField)
    view.addSubview(searchContainer)

    NSLayoutConstraint.activate([
      searchContainer.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 6),
      searchContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 16),
      searchContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -16),
      searchContainer.heightAnchor.constraint(equalToConstant: 42),

      mag.leadingAnchor.constraint(equalTo: searchContainer.leadingAnchor, constant: 14),
      mag.centerYAnchor.constraint(equalTo: searchContainer.centerYAnchor),
      mag.widthAnchor.constraint(equalToConstant: 18),
      mag.heightAnchor.constraint(equalToConstant: 18),

      searchField.leadingAnchor.constraint(equalTo: mag.trailingAnchor, constant: 10),
      searchField.trailingAnchor.constraint(equalTo: searchContainer.trailingAnchor, constant: -12),
      searchField.centerYAnchor.constraint(equalTo: searchContainer.centerYAnchor),
    ])
  }

  private func configureCategoryPills() {
    pillScroll.translatesAutoresizingMaskIntoConstraints = false
    pillScroll.showsHorizontalScrollIndicator = false
    pillScroll.alwaysBounceHorizontal = true

    let pillTrack = UIView()
    pillTrack.translatesAutoresizingMaskIntoConstraints = false
    pillTrack.backgroundColor = PassLumaTheme.surface
    pillTrack.layer.cornerRadius = 18
    pillTrack.layer.cornerCurve = .continuous
    pillTrack.layer.borderWidth = 1
    pillTrack.layer.borderColor = PassLumaTheme.hairline.cgColor

    pillStack.translatesAutoresizingMaskIntoConstraints = false
    pillStack.axis = .horizontal
    pillStack.spacing = 4
    pillTrack.addSubview(pillStack)
    pillScroll.addSubview(pillTrack)
    view.addSubview(pillScroll)

    for cat in categories {
      let btn = UIButton(type: .system)
      btn.setTitle(cat.label, for: .normal)
      btn.titleLabel?.font = .systemFont(ofSize: 14, weight: .medium)
      btn.contentEdgeInsets = UIEdgeInsets(top: 6, left: 13, bottom: 6, right: 13)
      btn.layer.cornerRadius = 15
      btn.layer.cornerCurve = .continuous
      btn.addAction(UIAction { [weak self] _ in
        self?.selectedCategory = cat.key
        self?.updatePillStyles()
        self?.rebuildSections()
      }, for: .touchUpInside)
      pillButtons[cat.key] = btn
      pillStack.addArrangedSubview(btn)
    }

    NSLayoutConstraint.activate([
      pillScroll.topAnchor.constraint(equalTo: searchContainer.bottomAnchor, constant: 12),
      pillScroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      pillScroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      pillScroll.heightAnchor.constraint(equalToConstant: 38),

      pillTrack.topAnchor.constraint(equalTo: pillScroll.contentLayoutGuide.topAnchor),
      pillTrack.bottomAnchor.constraint(equalTo: pillScroll.contentLayoutGuide.bottomAnchor),
      pillTrack.leadingAnchor.constraint(equalTo: pillScroll.contentLayoutGuide.leadingAnchor, constant: 16),
      pillTrack.trailingAnchor.constraint(equalTo: pillScroll.contentLayoutGuide.trailingAnchor, constant: -16),
      pillTrack.heightAnchor.constraint(equalToConstant: 36),

      pillStack.topAnchor.constraint(equalTo: pillTrack.topAnchor, constant: 3),
      pillStack.bottomAnchor.constraint(equalTo: pillTrack.bottomAnchor, constant: -3),
      pillStack.leadingAnchor.constraint(equalTo: pillTrack.leadingAnchor, constant: 4),
      pillStack.trailingAnchor.constraint(equalTo: pillTrack.trailingAnchor, constant: -4),
    ])

    updatePillStyles()
  }

  private func updatePillStyles() {
    pillScroll.isHidden = (mode == .oneTimeCode)
    for (key, btn) in pillButtons {
      let active = (key == selectedCategory)
      btn.backgroundColor = active ? PassLumaTheme.surfaceSubtle : .clear
      btn.setTitleColor(active ? .label : .secondaryLabel, for: .normal)
    }
  }

  private func configureTableView() {
    tableView.translatesAutoresizingMaskIntoConstraints = false
    tableView.backgroundColor = PassLumaTheme.canvas
    tableView.separatorColor = PassLumaTheme.hairline
    tableView.separatorInset = UIEdgeInsets(top: 0, left: 64, bottom: 0, right: 14)
    tableView.sectionIndexColor = PassLumaTheme.accent
    tableView.sectionIndexBackgroundColor = .clear
    tableView.keyboardDismissMode = .onDrag
    tableView.dataSource = self
    tableView.delegate = self
    tableView.register(PassLumaVaultCell.self, forCellReuseIdentifier: PassLumaVaultCell.reuseId)

    emptyLabel.translatesAutoresizingMaskIntoConstraints = false
    emptyLabel.text = "Open PassLuma and unlock your vault to sync logins for AutoFill."
    emptyLabel.textColor = .secondaryLabel
    emptyLabel.font = .systemFont(ofSize: 15)
    emptyLabel.numberOfLines = 0
    emptyLabel.textAlignment = .center
    emptyLabel.isHidden = true

    view.addSubview(tableView)
    view.addSubview(emptyLabel)

    NSLayoutConstraint.activate([
      tableView.topAnchor.constraint(equalTo: pillScroll.bottomAnchor, constant: 6),
      tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

      emptyLabel.centerYAnchor.constraint(equalTo: tableView.centerYAnchor),
      emptyLabel.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
      emptyLabel.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),
    ])
  }

  @objc private func handleCancelTap() {
    onCancel?()
  }

  @objc private func handleSearchChanged() {
    searchText = searchField.text ?? ""
    rebuildSections()
  }

  func textFieldShouldReturn(_ textField: UITextField) -> Bool {
    textField.resignFirstResponder()
    return true
  }

  private static let multiTenantSuffixes: Set<String> = [
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "co.jp", "ne.jp", "or.jp", "co.nz",
    "com.br", "com.cn", "com.mx", "com.sg", "com.hk", "com.tw", "com.tr",
    "co.za", "co.kr", "com.ar", "com.co", "com.my", "com.ph", "com.vn",
    "eu.org", "github.io", "gitlab.io", "appspot.com", "herokuapp.com",
    "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "azurewebsites.net", "amazonaws.com", "cloudfront.net",
    "s3.amazonaws.com", "fly.dev", "onrender.com", "railway.app",
    "supabase.co", "ngrok.io", "ngrok-free.app", "blogspot.com",
    "wordpress.com", "tumblr.com", "shopify.com", "myshopify.com",
    "atlassian.net",
  ]

  static func registrableDomain(_ rawHost: String) -> String? {
    let host = rawHost.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
    let parts = host.split(separator: ".").map(String.init)
    guard parts.count >= 2 else { return nil }
    if parts.count >= 3 {
      let lastThree = "\(parts[parts.count - 3]).\(parts[parts.count - 2]).\(parts[parts.count - 1])"
      if multiTenantSuffixes.contains(lastThree) {
        guard parts.count >= 4 else { return nil }
        return "\(parts[parts.count - 4]).\(lastThree)"
      }
    }
    let lastTwo = "\(parts[parts.count - 2]).\(parts[parts.count - 1])"
    if multiTenantSuffixes.contains(lastTwo) {
      guard parts.count >= 3 else { return nil }
      return "\(parts[parts.count - 3]).\(lastTwo)"
    }
    return lastTwo
  }

  private static func candidateHosts(for entry: CatalogEntry) -> [String] {
    var result: [String] = []
    func addHost(_ raw: String) {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      guard !trimmed.isEmpty else { return }
      let candidate: String
      if let url = URL(string: trimmed.contains("://") ? trimmed : "https://\(trimmed)"),
         let h = url.host?.lowercased(), !h.isEmpty {
        candidate = h
      } else if !trimmed.contains(" ") && trimmed.contains(".") {
        candidate = trimmed
      } else {
        return
      }
      if !result.contains(candidate) { result.append(candidate) }
      if candidate.hasPrefix("www.") {
        let stripped = String(candidate.dropFirst(4))
        if !stripped.isEmpty && !result.contains(stripped) { result.append(stripped) }
      }
    }
    for h in entry.hosts { addHost(h) }
    if !entry.website.isEmpty { addHost(entry.website) }
    if !entry.title.contains(" ") && entry.title.contains(".") { addHost(entry.title) }
    return result
  }

  private func isDomainMatch(_ entry: CatalogEntry) -> Bool {
    guard !requestedHosts.isEmpty else { return false }
    let storedHosts = Self.candidateHosts(for: entry)
    guard !storedHosts.isEmpty else { return false }

    return requestedHosts.contains { reqRaw in
      let reqHost = reqRaw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
      let reqRoot = Self.registrableDomain(reqHost)
      return storedHosts.contains { storedRaw in
        let storedHost = storedRaw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        if reqHost == storedHost { return true }
        if entry.subdomainOnly { return false }
        // SEC-18: Validate registrable domain on both hosts and disallow reverse
        // `storedHost.hasSuffix(".\(reqHost)")` matches across public/shared suffixes.
        guard let reqRoot, let storedRoot = Self.registrableDomain(storedHost) else {
          return false
        }
        return reqRoot == storedRoot
      }
    }
  }

  private func effectiveLastUsed(_ entry: CatalogEntry) -> Double {
    return max(entry.lastUsedAt, recentTimestamps[entry.itemId] ?? 0)
  }

  private func rebuildSections() {
    let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

    var pool = allEntries
    if mode == .oneTimeCode {
      pool = pool.filter { $0.category == "logins" && $0.hasTotp }
    } else if selectedCategory != "all" {
      pool = pool.filter { $0.category == selectedCategory }
    }

    if !q.isEmpty {
      pool = pool.filter { entry in
        entry.title.lowercased().contains(q)
          || entry.subtitle.lowercased().contains(q)
          || entry.username.lowercased().contains(q)
          || entry.email.lowercased().contains(q)
          || entry.hosts.contains { $0.lowercased().contains(q) }
      }
    }

    var built: [VaultSection] = []

    // Top "Suggested" section: domain-matched logins & passkeys first,
    // then recently autofilled / favorite logins (don't let Personal Info crowd out logins).
    if q.isEmpty && (selectedCategory == "all" || selectedCategory == "logins" || selectedCategory == "passkeys") {
      let authPool = pool.filter { $0.category == "logins" || $0.category == "passkeys" }
      let domainMatches = authPool
        .filter { isDomainMatch($0) }
        .sorted { lhs, rhs in
          let lt = effectiveLastUsed(lhs)
          let rt = effectiveLastUsed(rhs)
          if lt != rt { return lt > rt }
          return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
      let matchedIds = Set(domainMatches.map { $0.itemId })
      let recentAutoFilled = authPool
        .filter { !matchedIds.contains($0.itemId) && (recentTimestamps[$0.itemId] ?? 0) > 0 }
        .sorted { (recentTimestamps[$0.itemId] ?? 0) > (recentTimestamps[$1.itemId] ?? 0) }
      let recentIds = Set(recentAutoFilled.map { $0.itemId })
      let favOrUsed = authPool
        .filter {
          !matchedIds.contains($0.itemId)
            && !recentIds.contains($0.itemId)
            && ($0.favorite || $0.lastUsedAt > 0)
        }
        .sorted { lhs, rhs in
          if lhs.lastUsedAt != rhs.lastUsedAt { return lhs.lastUsedAt > rhs.lastUsedAt }
          return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
      let suggested = Array((domainMatches + recentAutoFilled + favOrUsed).prefix(6))
      if !suggested.isEmpty {
        built.append(VaultSection(title: "Suggested", indexTitle: "★", items: suggested))
      }
    }

    // Group remaining items alphabetically into `#`, `A`..`Z`
    let sorted = pool.sorted {
      $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
    }
    var buckets: [String: [CatalogEntry]] = [:]
    for entry in sorted {
      let first = entry.title.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().first
      let key: String
      if let first, first >= "A", first <= "Z" {
        key = String(first)
      } else {
        key = "#"
      }
      buckets[key, default: []].append(entry)
    }

    let orderedKeys = buckets.keys.sorted { lhs, rhs in
      if lhs == "#" { return true }
      if rhs == "#" { return false }
      return lhs < rhs
    }
    for key in orderedKeys {
      if let items = buckets[key], !items.isEmpty {
        built.append(VaultSection(title: key, indexTitle: key, items: items))
      }
    }

    sections = built
    emptyLabel.isHidden = !allEntries.isEmpty
    tableView.reloadData()
  }

  // MARK: - UITableViewDataSource & Delegate

  func numberOfSections(in tableView: UITableView) -> Int {
    return sections.count
  }

  func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
    return sections[section].items.count
  }

  func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
    return sections[section].title
  }

  func sectionIndexTitles(for tableView: UITableView) -> [String]? {
    guard sections.count > 1 else { return nil }
    return sections.map { $0.indexTitle }
  }

  func tableView(_ tableView: UITableView, sectionForSectionIndexTitle title: String, at index: Int) -> Int {
    return index
  }

  func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
    let cell = tableView.dequeueReusableCell(
      withIdentifier: PassLumaVaultCell.reuseId,
      for: indexPath
    ) as! PassLumaVaultCell
    cell.configure(with: sections[indexPath.section].items[indexPath.row])
    return cell
  }

  func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
    tableView.deselectRow(at: indexPath, animated: true)
    let entry = sections[indexPath.section].items[indexPath.row]

    if mode == .oneTimeCode {
      onSelectOneTimeCode?(entry)
      return
    }

    if mode == .passwordList && entry.category == "passkeys" {
      onSelectPasskey?(entry)
      return
    }

    // In standard login mode, domain-matched logins fill immediately; mismatched or text-insert
    // items push the field detail screen (with domain warning when applicable).
    if mode == .passwordList && entry.category == "logins" && isDomainMatch(entry) {
      onSelectPasswordLogin?(entry)
      return
    }

    let mismatch = !requestedHosts.isEmpty && !isDomainMatch(entry)
    let detail = PassLumaFieldDetailViewController(
      entry: entry,
      mode: mode,
      showDomainWarning: mismatch,
      onSelectText: { [weak self] text in
        self?.onSelectText?(entry.itemId, text)
      },
      onSelectPasswordLogin: { [weak self] login in self?.onSelectPasswordLogin?(login) },
      onAuthenticate: { [weak self] cb in self?.onAuthenticate?(cb) }
    )
    navigationController?.pushViewController(detail, animated: true)
  }
}

// MARK: - Save Passkey Sheet

private final class PassLumaPasskeyRegistrationViewController: UIViewController {
  private let rpId: String
  private let userName: String
  private let onConfirm: (@escaping (String?) -> Void) -> Void
  private let onCancel: () -> Void

  private let saveButton = UIButton(type: .system)
  private let errorLabel = UILabel()
  private var isSubmitting = false

  init(
    rpId: String,
    userName: String,
    onConfirm: @escaping (@escaping (String?) -> Void) -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.rpId = rpId
    self.userName = userName
    self.onConfirm = onConfirm
    self.onCancel = onCancel
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    title = "Save passkey"
    view.backgroundColor = PassLumaTheme.canvas

    navigationItem.leftBarButtonItem = UIBarButtonItem(
      image: UIImage(systemName: "xmark"),
      style: .plain,
      target: self,
      action: #selector(handleCancelTap)
    )
    navigationItem.leftBarButtonItem?.tintColor = .label

    let stack = UIStackView()
    stack.translatesAutoresizingMaskIntoConstraints = false
    stack.axis = .vertical
    stack.spacing = 16
    view.addSubview(stack)

    // Header badge + title
    let headerStack = UIStackView()
    headerStack.axis = .vertical
    headerStack.alignment = .center
    headerStack.spacing = 12

    let iconBox = UIView()
    iconBox.translatesAutoresizingMaskIntoConstraints = false
    iconBox.layer.cornerRadius = 18
    iconBox.layer.cornerCurve = .continuous
    iconBox.layer.borderWidth = 1
    iconBox.layer.borderColor = PassLumaTheme.hairline.cgColor
    iconBox.backgroundColor = PassLumaTheme.iconSurface
    iconBox.clipsToBounds = true
    NSLayoutConstraint.activate([
      iconBox.widthAnchor.constraint(equalToConstant: 64),
      iconBox.heightAnchor.constraint(equalToConstant: 64),
    ])

    let symbolView = UIImageView(
      image: UIImage(
        systemName: "person.badge.key.fill",
        withConfiguration: UIImage.SymbolConfiguration(pointSize: 28, weight: .medium)
      )
    )
    symbolView.translatesAutoresizingMaskIntoConstraints = false
    symbolView.tintColor = PassLumaTheme.accent
    symbolView.contentMode = .scaleAspectFit
    iconBox.addSubview(symbolView)

    let faviconView = UIImageView()
    faviconView.translatesAutoresizingMaskIntoConstraints = false
    faviconView.contentMode = .scaleAspectFit
    faviconView.isHidden = true
    iconBox.addSubview(faviconView)

    NSLayoutConstraint.activate([
      symbolView.centerXAnchor.constraint(equalTo: iconBox.centerXAnchor),
      symbolView.centerYAnchor.constraint(equalTo: iconBox.centerYAnchor),
      faviconView.topAnchor.constraint(equalTo: iconBox.topAnchor),
      faviconView.bottomAnchor.constraint(equalTo: iconBox.bottomAnchor),
      faviconView.leadingAnchor.constraint(equalTo: iconBox.leadingAnchor),
      faviconView.trailingAnchor.constraint(equalTo: iconBox.trailingAnchor),
    ])

    if let iconUrl = PassLumaIconPrivacy.buildIconUrl(forHost: rpId) {
      PassLumaIconLoader.shared.load(urlString: iconUrl) { image in
        guard let image else { return }
        faviconView.image = image
        faviconView.isHidden = false
        symbolView.isHidden = true
      }
    }

    let heading = UILabel()
    heading.text = "Create passkey in PassLuma"
    heading.font = .systemFont(ofSize: 20, weight: .semibold)
    heading.textColor = .label
    heading.textAlignment = .center

    let sub = UILabel()
    sub.text = "Saved to your PassLuma vault and synced across your devices."
    sub.font = .systemFont(ofSize: 14)
    sub.textColor = .secondaryLabel
    sub.textAlignment = .center
    sub.numberOfLines = 0

    headerStack.addArrangedSubview(iconBox)
    headerStack.addArrangedSubview(heading)
    headerStack.addArrangedSubview(sub)
    stack.addArrangedSubview(headerStack)

    // Grouped details card
    let card = UIView()
    card.backgroundColor = PassLumaTheme.surface
    card.layer.cornerRadius = 16
    card.layer.cornerCurve = .continuous
    card.layer.borderWidth = 1
    card.layer.borderColor = PassLumaTheme.hairline.cgColor

    let cardStack = UIStackView()
    cardStack.translatesAutoresizingMaskIntoConstraints = false
    cardStack.axis = .vertical
    card.addSubview(cardStack)
    NSLayoutConstraint.activate([
      cardStack.topAnchor.constraint(equalTo: card.topAnchor),
      cardStack.bottomAnchor.constraint(equalTo: card.bottomAnchor),
      cardStack.leadingAnchor.constraint(equalTo: card.leadingAnchor),
      cardStack.trailingAnchor.constraint(equalTo: card.trailingAnchor),
    ])

    cardStack.addArrangedSubview(makeRow(label: "Website", value: rpId, showDivider: true))
    cardStack.addArrangedSubview(makeRow(label: "Username", value: userName, showDivider: true))
    cardStack.addArrangedSubview(makeRow(label: "Vault", value: "PassLuma Vault", showDivider: false))
    stack.addArrangedSubview(card)

    errorLabel.font = .systemFont(ofSize: 13, weight: .medium)
    errorLabel.textColor = .systemRed
    errorLabel.textAlignment = .center
    errorLabel.numberOfLines = 0
    errorLabel.isHidden = true
    stack.addArrangedSubview(errorLabel)

    // Primary teal CTA
    saveButton.translatesAutoresizingMaskIntoConstraints = false
    applyButtonConfig(loading: false)
    saveButton.addTarget(self, action: #selector(handleSaveTap), for: .touchUpInside)
    view.addSubview(saveButton)

    NSLayoutConstraint.activate([
      stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 20),
      stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20),
      stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20),

      saveButton.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20),
      saveButton.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20),
      saveButton.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -16),
      saveButton.heightAnchor.constraint(equalToConstant: 52),
    ])
  }

  private func makeRow(label: String, value: String, showDivider: Bool) -> UIView {
    let container = UIView()
    let titleLbl = UILabel()
    titleLbl.translatesAutoresizingMaskIntoConstraints = false
    titleLbl.text = label
    titleLbl.font = .systemFont(ofSize: 12, weight: .medium)
    titleLbl.textColor = .secondaryLabel

    let valueLbl = UILabel()
    valueLbl.translatesAutoresizingMaskIntoConstraints = false
    valueLbl.text = value
    valueLbl.font = .systemFont(ofSize: 16, weight: .regular)
    valueLbl.textColor = .label
    valueLbl.numberOfLines = 2

    container.addSubview(titleLbl)
    container.addSubview(valueLbl)

    NSLayoutConstraint.activate([
      titleLbl.topAnchor.constraint(equalTo: container.topAnchor, constant: 12),
      titleLbl.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
      titleLbl.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),

      valueLbl.topAnchor.constraint(equalTo: titleLbl.bottomAnchor, constant: 4),
      valueLbl.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
      valueLbl.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
      valueLbl.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -12),
    ])

    if showDivider {
      let sep = UIView()
      sep.translatesAutoresizingMaskIntoConstraints = false
      sep.backgroundColor = PassLumaTheme.hairline
      container.addSubview(sep)
      NSLayoutConstraint.activate([
        sep.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
        sep.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
        sep.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        sep.heightAnchor.constraint(equalToConstant: 1 / UIScreen.main.scale),
      ])
    }
    return container
  }

  private func applyButtonConfig(loading: Bool) {
    var cfg = UIButton.Configuration.filled()
    cfg.title = loading ? "Saving passkey..." : "Save Passkey"
    cfg.showsActivityIndicator = loading
    cfg.imagePadding = 8
    cfg.baseBackgroundColor = PassLumaTheme.accent
    cfg.baseForegroundColor = .white
    cfg.cornerStyle = .capsule
    saveButton.configuration = cfg
    saveButton.isEnabled = !loading
  }

  @objc private func handleSaveTap() {
    guard !isSubmitting else { return }
    isSubmitting = true
    errorLabel.isHidden = true
    applyButtonConfig(loading: true)
    onConfirm { [weak self] errorMessage in
      DispatchQueue.main.async {
        guard let self else { return }
        self.isSubmitting = false
        self.applyButtonConfig(loading: false)
        if let errorMessage, !errorMessage.isEmpty {
          self.errorLabel.text = errorMessage
          self.errorLabel.isHidden = false
        }
      }
    }
  }

  @objc private func handleCancelTap() {
    onCancel()
  }
}

// MARK: - Branded PassLuma Splash Screen (Shown during Passkey / Biometric Verification)

private final class PassLumaAuthSplashViewController: UIViewController {
  private static let passLumaLogoPngBase64 = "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"
  var onCancel: (() -> Void)?

  private let statusLabel = UILabel()
  private let spinner = UIActivityIndicatorView(style: .medium)

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = PassLumaTheme.canvas

    navigationItem.leftBarButtonItem = UIBarButtonItem(
      image: UIImage(systemName: "xmark"),
      style: .plain,
      target: self,
      action: #selector(handleCancelTap)
    )
    navigationItem.leftBarButtonItem?.tintColor = .label

    let stack = UIStackView()
    stack.translatesAutoresizingMaskIntoConstraints = false
    stack.axis = .vertical
    stack.alignment = .center
    stack.spacing = 14
    view.addSubview(stack)

    // Real PassLuma app logo emblem
    let outerRing = UIView()
    outerRing.translatesAutoresizingMaskIntoConstraints = false
    outerRing.backgroundColor = UIColor(red: 0x13 / 255.0, green: 0x17 / 255.0, blue: 0x1B / 255.0, alpha: 1)
    outerRing.layer.cornerRadius = 22
    outerRing.layer.cornerCurve = .continuous
    outerRing.layer.borderWidth = 1
    outerRing.layer.borderColor = PassLumaTheme.hairline.cgColor
    outerRing.clipsToBounds = true
    NSLayoutConstraint.activate([
      outerRing.widthAnchor.constraint(equalToConstant: 84),
      outerRing.heightAnchor.constraint(equalToConstant: 84),
    ])

    let logoImage = Data(base64Encoded: Self.passLumaLogoPngBase64).flatMap(UIImage.init(data:))
    let markView = UIImageView(image: logoImage)
    markView.translatesAutoresizingMaskIntoConstraints = false
    markView.contentMode = .scaleAspectFill
    outerRing.addSubview(markView)
    NSLayoutConstraint.activate([
      markView.topAnchor.constraint(equalTo: outerRing.topAnchor),
      markView.bottomAnchor.constraint(equalTo: outerRing.bottomAnchor),
      markView.leadingAnchor.constraint(equalTo: outerRing.leadingAnchor),
      markView.trailingAnchor.constraint(equalTo: outerRing.trailingAnchor),
    ])

    let brandLabel = UILabel()
    brandLabel.text = "PassLuma"
    brandLabel.font = .systemFont(ofSize: 22, weight: .semibold)
    brandLabel.textColor = .label
    brandLabel.textAlignment = .center

    statusLabel.text = "Verifying…"
    statusLabel.font = .systemFont(ofSize: 14, weight: .regular)
    statusLabel.textColor = .secondaryLabel
    statusLabel.textAlignment = .center

    spinner.color = PassLumaTheme.accent
    spinner.startAnimating()

    stack.addArrangedSubview(outerRing)
    stack.setCustomSpacing(16, after: outerRing)
    stack.addArrangedSubview(brandLabel)
    stack.setCustomSpacing(6, after: brandLabel)
    stack.addArrangedSubview(statusLabel)
    stack.setCustomSpacing(14, after: statusLabel)
    stack.addArrangedSubview(spinner)

    NSLayoutConstraint.activate([
      stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      stack.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -24),
      stack.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 24),
      stack.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -24),
    ])
  }

  func setStatus(_ text: String) {
    DispatchQueue.main.async { [weak self] in
      self?.statusLabel.text = text
    }
  }

  @objc private func handleCancelTap() {
    onCancel?()
  }
}

// MARK: - ASCredentialProviderViewController Entrypoint

final class CredentialProviderViewController: ASCredentialProviderViewController {
  private let splashController = PassLumaAuthSplashViewController()
  private let listController = PassLumaVaultListViewController()
  private var activePasskeyRequestParamsStorage: Any?
  private var hasAppeared = false
  private var pendingAppearAction: (() -> Void)?
  private var sessionAuthContext: LAContext?
  private var sessionAuthGrantedAt: Date?
  private lazy var navController: UINavigationController = {
    let nav = UINavigationController(rootViewController: splashController)
    let appearance = UINavigationBarAppearance()
    appearance.configureWithOpaqueBackground()
    appearance.backgroundColor = PassLumaTheme.canvas
    appearance.shadowColor = .clear
    appearance.titleTextAttributes = [
      .foregroundColor: UIColor.label,
      .font: UIFont.systemFont(ofSize: 17, weight: .semibold),
    ]
    nav.navigationBar.standardAppearance = appearance
    nav.navigationBar.scrollEdgeAppearance = appearance
    nav.navigationBar.tintColor = .label
    return nav
  }()

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = PassLumaTheme.canvas

    splashController.onCancel = { [weak self] in
      self?.cancelWithError(.userCanceled)
    }
    listController.onCancel = { [weak self] in
      self?.cancelWithError(.userCanceled)
    }
    listController.onSelectPasswordLogin = { [weak self] entry in
      self?.ensureSessionAuth { ctx in
        guard let self, let ctx else {
          self?.cancelWithError(.userCanceled)
          return
        }
        self.resolveAndCompletePassword(
          itemId: entry.itemId,
          fallbackUser: entry.username,
          authContext: ctx
        )
      }
    }
    listController.onSelectPasskey = { [weak self] entry in
      guard let self else { return }
      if #available(iOS 17.0, *),
         let params = self.activePasskeyRequestParamsStorage as? ASPasskeyCredentialRequestParameters {
        self.ensureSessionAuth { [weak self] ctx in
          guard let self, let ctx else {
            self?.cancelWithError(.userCanceled)
            return
          }
          self.resolveAndCompletePasskeyAssertion(
            itemId: entry.itemId,
            rpId: params.relyingPartyIdentifier,
            clientDataHash: params.clientDataHash,
            credentialIdBase64Url: entry.credentialId,
            userHandleBase64Url: entry.userHandle,
            authContext: ctx
          )
        }
      } else {
        self.cancelWithError(.credentialIdentityNotFound)
      }
    }
    listController.onSelectOneTimeCode = { [weak self] entry in
      self?.ensureSessionAuth { ctx in
        guard let self, let ctx else {
          self?.cancelWithError(.userCanceled)
          return
        }
        self.resolveAndCompleteOneTimeCode(itemId: entry.itemId, authContext: ctx)
      }
    }
    listController.onSelectText = { [weak self] itemId, text in
      guard let self else { return }
      if #available(iOS 18.0, *) {
        self.recordRecentUse(itemId: itemId)
        self.extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil)
      } else {
        self.cancelWithError(.failed)
      }
    }
    listController.onAuthenticate = { [weak self] completion in
      self?.ensureSessionAuth(completion: completion)
    }

    addChild(navController)
    navController.view.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(navController.view)
    NSLayoutConstraint.activate([
      navController.view.topAnchor.constraint(equalTo: view.topAnchor),
      navController.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      navController.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      navController.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
    ])
    navController.didMove(toParent: self)
  }

  override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    hasAppeared = true
    if let action = pendingAppearAction {
      pendingAppearAction = nil
      action()
    }
  }

  private func runWhenVisible(_ action: @escaping () -> Void) {
    DispatchQueue.main.async { [weak self] in
      guard let self else { return }
      if self.hasAppeared {
        action()
      } else {
        self.pendingAppearAction = action
      }
    }
  }

  // MARK: - Password & Text & TOTP List Preparation

  private func authenticateAndShowList(mode: AutofillMode, requestedHosts: [String]) {
    // SEC-5: Gate catalog disclosure behind Face ID / Touch ID / device passcode
    // before loading or rendering any vault entries.
    runWhenVisible { [weak self] in
      self?.authenticateBiometrically { [weak self] ctx in
        guard let self, ctx != nil else {
          self?.cancelWithError(.userCanceled)
          return
        }
        let entries = self.loadCatalog()
        let recents = self.loadRecentUsed()
        self.navController.setViewControllers([self.listController], animated: false)
        self.listController.configure(
          mode: mode,
          requestedHosts: requestedHosts,
          entries: entries,
          recentTimestamps: recents
        )
      }
    }
  }

  override func prepareCredentialList(
    for serviceIdentifiers: [ASCredentialServiceIdentifier]
  ) {
    activePasskeyRequestParamsStorage = nil
    let hosts = extractHttpsHosts(from: serviceIdentifiers)
    authenticateAndShowList(mode: .passwordList, requestedHosts: hosts)
  }

  @available(iOS 17.0, *)
  override func prepareCredentialList(
    for serviceIdentifiers: [ASCredentialServiceIdentifier],
    requestParameters: ASPasskeyCredentialRequestParameters
  ) {
    activePasskeyRequestParamsStorage = requestParameters
    var hosts = extractHttpsHosts(from: serviceIdentifiers)
    let rp = requestParameters.relyingPartyIdentifier.lowercased()
    if !rp.isEmpty && !hosts.contains(rp) {
      hosts.insert(rp, at: 0)
    }
    authenticateAndShowList(mode: .passwordList, requestedHosts: hosts)
  }

  @available(iOS 18.0, *)
  override func prepareOneTimeCodeCredentialList(
    for serviceIdentifiers: [ASCredentialServiceIdentifier]
  ) {
    activePasskeyRequestParamsStorage = nil
    let hosts = extractHttpsHosts(from: serviceIdentifiers)
    authenticateAndShowList(mode: .oneTimeCode, requestedHosts: hosts)
  }

  @available(iOS 18.0, *)
  override func prepareInterfaceForUserChoosingTextToInsert() {
    activePasskeyRequestParamsStorage = nil
    let contextHosts = extractHostsFromExtensionContext()
    authenticateAndShowList(mode: .textInsert, requestedHosts: contextHosts)
  }

  private func extractHostsFromExtensionContext() -> [String] {
    var hosts: [String] = []
    for case let item as NSExtensionItem in extensionContext.inputItems {
      guard let info = item.userInfo else { continue }
      for value in info.values {
        if let url = value as? URL,
           url.scheme?.lowercased() == "https",
           let host = url.host?.lowercased(),
           !hosts.contains(host) {
          hosts.append(host)
        } else if let str = value as? String,
                  str.lowercased().hasPrefix("https://"),
                  let url = URL(string: str),
                  let host = url.host?.lowercased(),
                  !hosts.contains(host) {
          hosts.append(host)
        }
      }
    }
    return hosts
  }

  // MARK: - QuickType Direct Fill (Instant Password/TOTP; Passkeys Always Require Biometric UV=1)

  @available(iOS 17.0, *)
  override func provideCredentialWithoutUserInteraction(
    for credentialRequest: any ASCredentialRequest
  ) {
    // Passkeys must always verify user presence/biometrics (WebAuthn UV=1) over the logo splash.
    if credentialRequest is ASPasskeyCredentialRequest {
      cancelWithError(.userInteractionRequired)
      return
    }
    if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest,
       let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
       let itemId = identity.recordIdentifier,
       let password = PassLumaKeychain.read(
         service: PassLumaAutofillConfig.passwordService,
         account: itemId,
         authContext: nil
       ) {
      let credential = ASPasswordCredential(user: identity.user, password: password)
      recordRecentUse(itemId: itemId)
      extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
      return
    }
    if #available(iOS 18.0, *),
       let totpRequest = credentialRequest as? ASOneTimeCodeCredentialRequest,
       let identity = totpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
       let itemId = identity.recordIdentifier,
       let raw = PassLumaKeychain.read(
         service: PassLumaAutofillConfig.totpService,
         account: itemId,
         authContext: nil
       ),
       let code = PassLumaTotp.generateCode(from: raw) {
      recordRecentUse(itemId: itemId)
      extensionContext.completeOneTimeCodeRequest(
        using: ASOneTimeCodeCredential(code: code),
        completionHandler: nil
      )
      return
    }
    // Fallback to interactive biometric splash if item still uses legacy .userPresence ACL.
    cancelWithError(.userInteractionRequired)
  }

  override func provideCredentialWithoutUserInteraction(
    for credentialIdentity: ASPasswordCredentialIdentity
  ) {
    if let itemId = credentialIdentity.recordIdentifier,
       let password = PassLumaKeychain.read(
         service: PassLumaAutofillConfig.passwordService,
         account: itemId,
         authContext: nil
       ) {
      let credential = ASPasswordCredential(user: credentialIdentity.user, password: password)
      recordRecentUse(itemId: itemId)
      extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
      return
    }
    cancelWithError(.userInteractionRequired)
  }

  @available(iOS 17.0, *)
  override func prepareInterfaceToProvideCredential(
    for credentialRequest: any ASCredentialRequest
  ) {
    if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest,
       let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity {
      splashController.setStatus("Verifying to autofill…")
      runWhenVisible { [weak self] in
        self?.authenticateAndProvidePassword(for: identity)
      }
      return
    }
    if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest,
       let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
       let itemId = identity.recordIdentifier {
      splashController.setStatus("Signing in with Passkey…")
      runWhenVisible { [weak self] in
        self?.authenticateBiometrically { [weak self] ctx in
          guard let self, let ctx else {
            self?.cancelWithError(.userCanceled)
            return
          }
          self.resolveAndCompletePasskeyAssertion(
            itemId: itemId,
            rpId: identity.relyingPartyIdentifier,
            clientDataHash: passkeyRequest.clientDataHash,
            credentialIdData: identity.credentialID,
            userHandleData: identity.userHandle,
            authContext: ctx
          )
        }
      }
      return
    }
    if #available(iOS 18.0, *),
       let totpRequest = credentialRequest as? ASOneTimeCodeCredentialRequest,
       let identity = totpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
       let itemId = identity.recordIdentifier {
      splashController.setStatus("Verifying 2FA code…")
      runWhenVisible { [weak self] in
        self?.authenticateBiometrically { [weak self] ctx in
          guard let self, let ctx else {
            self?.cancelWithError(.userCanceled)
            return
          }
          self.resolveAndCompleteOneTimeCode(itemId: itemId, authContext: ctx)
        }
      }
      return
    }
    cancelWithError(.credentialIdentityNotFound)
  }

  @available(iOS 17.0, *)
  override func prepareInterface(
    forPasskeyRegistration registrationRequest: any ASCredentialRequest
  ) {
    guard let passkeyRequest = registrationRequest as? ASPasskeyCredentialRequest,
          let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity
    else {
      cancelWithError(.failed)
      return
    }

    let rawRpId = identity.relyingPartyIdentifier.isEmpty
      ? identity.serviceIdentifier.identifier
      : identity.relyingPartyIdentifier
    let rpId = rawRpId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let userName = identity.userName.isEmpty
      ? (identity.user.isEmpty ? rpId : identity.user)
      : identity.userName
    let userHandle = identity.userHandle.isEmpty ? Data(userName.utf8) : identity.userHandle
    let clientDataHash = passkeyRequest.clientDataHash
    let requiresUv = passkeyRequest.userVerificationPreference != .discouraged

    let confirmVc = PassLumaPasskeyRegistrationViewController(
      rpId: rpId,
      userName: userName,
      onConfirm: { [weak self] done in
        guard let self else {
          done("Extension session ended.")
          return
        }
        let finishCreation: () -> Void = {
          guard let created = PassLumaWebAuthn.createRegistration(
            rpId: rpId,
            clientDataHash: clientDataHash
          ), let regCred = created.credential as? ASPasskeyRegistrationCredential else {
            done("Unable to generate passkey credentials.")
            return
          }
          let itemId = UUID().uuidString.lowercased()
          self.persistCreatedPasskey(
            itemId: itemId,
            rpId: rpId,
            userName: userName,
            userHandle: userHandle,
            created: created
          )
          DispatchQueue.main.async {
            self.extensionContext.completeRegistrationRequest(
              using: regCred,
              completionHandler: nil
            )
          }
        }

        if !requiresUv {
          finishCreation()
          return
        }
        self.authenticateBiometrically { ctx in
          guard ctx != nil else {
            done("Face ID or passcode authentication was canceled. Tap Save Passkey to try again.")
            return
          }
          finishCreation()
        }
      },
      onCancel: { [weak self] in
        self?.cancelWithError(.userCanceled)
      }
    )

    DispatchQueue.main.async {
      self.navController.setViewControllers([confirmVc], animated: false)
    }
  }

  @available(iOS 17.0, *)
  private func resolveAndCompletePasskeyAssertion(
    itemId: String,
    rpId: String,
    clientDataHash: Data,
    credentialIdBase64Url: String? = nil,
    userHandleBase64Url: String? = nil,
    credentialIdData: Data? = nil,
    userHandleData: Data? = nil,
    authContext: LAContext
  ) {
    guard let pkcs8 = PassLumaKeychain.read(
      service: PassLumaAutofillConfig.passkeyService,
      account: itemId,
      authContext: authContext
    ),
    let credId = credentialIdData ?? credentialIdBase64Url.flatMap(PassLumaWebAuthn.decodeBase64Url),
    let handle = userHandleData ?? userHandleBase64Url.flatMap(PassLumaWebAuthn.decodeBase64Url) ?? Optional(Data()),
    let assertion = PassLumaWebAuthn.signAssertion(
      rpId: rpId,
      clientDataHash: clientDataHash,
      privateKeyPkcs8Base64Url: pkcs8,
      credentialId: credId,
      userHandle: handle
    ) else {
      cancelWithError(.credentialIdentityNotFound)
      return
    }
    recordRecentUse(itemId: itemId)
    extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
  }

  @available(iOS 17.0, *)
  private func persistCreatedPasskey(
    itemId: String,
    rpId: String,
    userName: String,
    userHandle: Data,
    created: PassLumaWebAuthn.CreatedPasskey
  ) {
    // 1. Store PKCS#8 private key in shared Keychain (never plaintext JSON)
    PassLumaKeychain.write(
      service: PassLumaAutofillConfig.passkeyService,
      account: itemId,
      value: created.privateKeyPkcs8Base64Url,
      requireUserPresence: true
    )
    PassLumaKeychain.write(
      service: PassLumaAutofillConfig.pendingPasskeyService,
      account: itemId,
      value: created.privateKeyPkcs8Base64Url,
      requireUserPresence: false
    )

    let nowMs = Date().timeIntervalSince1970 * 1000
    let userHandleB64 = PassLumaWebAuthn.encodeBase64Url(userHandle)

    if let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
    ) {
      // 2. Append metadata to pending passkeys queue for main app encryption & cloud sync
      let pendingUrl = container.appendingPathComponent(PassLumaAutofillConfig.pendingPasskeysFilename)
      var pending: [PendingPasskeyMeta] = []
      if let data = try? Data(contentsOf: pendingUrl),
         let decoded = try? JSONDecoder().decode([PendingPasskeyMeta].self, from: data) {
        pending = decoded
      }
      pending.append(
        PendingPasskeyMeta(
          itemId: itemId,
          title: rpId,
          rpId: rpId,
          rpName: rpId,
          userName: userName,
          userDisplayName: userName,
          credentialId: created.credentialIdBase64Url,
          userHandle: userHandleB64,
          publicKeySpki: created.publicKeySpkiBase64Url,
          createdAt: nowMs
        )
      )
      if let out = try? JSONEncoder().encode(pending) {
        Self.writeProtectedFile(out, to: pendingUrl)
      }

      // 3. Add to local encrypted catalog immediately
      var catalog = loadCatalog()
      catalog.insert(
        CatalogEntry(
          itemId: itemId,
          category: "passkeys",
          title: rpId,
          subtitle: "Passkey · \(userName)",
          email: userName.contains("@") ? userName : "",
          username: userName,
          website: "https://\(rpId)",
          hosts: [rpId],
          iconUrl: PassLumaIconPrivacy.buildIconUrl(forHost: rpId),
          isIpHost: false,
          hasTotp: false,
          subdomainOnly: false,
          favorite: false,
          lastUsedAt: nowMs,
          fields: [
            CatalogField(label: "Passkey account", value: userName, secretKey: nil),
            CatalogField(label: "Website", value: rpId, secretKey: nil),
          ],
          rpId: rpId,
          credentialId: created.credentialIdBase64Url,
          userHandle: userHandleB64
        ),
        at: 0
      )
      saveCatalog(catalog, in: container)
    }

    // 4. Register immediately in iOS QuickType store
    let passkeyIdentity = ASPasskeyCredentialIdentity(
      relyingPartyIdentifier: rpId,
      userName: userName,
      credentialID: created.credentialIdData,
      userHandle: userHandle,
      recordIdentifier: itemId
    )
    ASCredentialIdentityStore.shared.saveCredentialIdentities([passkeyIdentity], completion: nil)
  }

  override func prepareInterfaceToProvideCredential(
    for credentialIdentity: ASPasswordCredentialIdentity
  ) {
    runWhenVisible { [weak self] in
      self?.authenticateAndProvidePassword(for: credentialIdentity)
    }
  }

  // MARK: - iOS 26.2+ Strong Password Generation & Password Saving

  @available(iOS 26.2, *)
  override func performWithoutUserInteraction(
    generatePasswordsRequest: ASGeneratePasswordsRequest
  ) {
    let results: [ASGeneratedPassword] = [
      ASGeneratedPassword(
        kind: .strong,
        value: PassLumaPasswordGenerator.generateStrong(length: 20)
      ),
      ASGeneratedPassword(
        kind: .alphanumeric,
        value: PassLumaPasswordGenerator.generateAlphanumeric(length: 18)
      ),
      ASGeneratedPassword(
        kind: .passphrase,
        value: PassLumaPasswordGenerator.generatePassphrase()
      ),
    ]
    extensionContext.completeGeneratePasswordRequest(results: results, completionHandler: nil)
  }

  private func parseServiceHost(_ serviceIdentifier: ASCredentialServiceIdentifier) -> String {
    let rawSvc = serviceIdentifier.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
    if let url = URL(string: rawSvc.contains("://") ? rawSvc : "https://\(rawSvc)"),
       let parsedHost = url.host?.lowercased() {
      return parsedHost
    }
    return rawSvc.lowercased()
  }

  private func loginEntryIdentifiers(_ entry: CatalogEntry) -> [String] {
    var ids: [String] = []
    func add(_ raw: String) {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      if !trimmed.isEmpty && !ids.contains(trimmed) {
        ids.append(trimmed)
      }
    }
    add(entry.username)
    add(entry.email)
    for field in entry.fields {
      let label = field.label.lowercased()
      if label == "email" || label == "username" || label == "alternate username" {
        add(field.value)
      }
    }
    return ids
  }

  private func findMatchingLoginIndex(
    host: String,
    user: String,
    password: String,
    in catalog: [CatalogEntry],
    authContext: LAContext?
  ) -> (index: Int, currentPassword: String?)? {
    let reqRoot = PassLumaVaultListViewController.registrableDomain(host)
    let normalizedUser = user.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

    func hostMatches(_ entry: CatalogEntry) -> Bool {
      guard entry.category == "logins" else { return false }
      return entry.hosts.contains { storedRaw in
        let storedHost = storedRaw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        if storedHost == host { return true }
        if entry.subdomainOnly { return false }
        guard let reqRoot, let storedRoot = PassLumaVaultListViewController.registrableDomain(storedHost) else {
          return false
        }
        return reqRoot == storedRoot
      }
    }

    // 1. Prefer exact domain + identifier match across username, email, and alternate username.
    if !normalizedUser.isEmpty {
      if let idx = catalog.firstIndex(where: { entry in
        hostMatches(entry) && loginEntryIdentifiers(entry).contains(normalizedUser)
      }) {
        let existingPassword = PassLumaKeychain.read(
          service: PassLumaAutofillConfig.passwordService,
          account: catalog[idx].itemId,
          authContext: authContext
        )
        return (idx, existingPassword)
      }
    }

    // 2. Fallback: same domain + identical saved password (handles apps like Snapchat where
    // the user logs in with username, email, or phone number while keeping the exact same password).
    for (idx, entry) in catalog.enumerated() where hostMatches(entry) {
      let existingPassword = PassLumaKeychain.read(
        service: PassLumaAutofillConfig.passwordService,
        account: entry.itemId,
        authContext: authContext
      )
      if let existingPassword, existingPassword == password {
        return (idx, existingPassword)
      }
    }

    // 3. If user was empty and there is a single login for this domain, match it for in-place update.
    if normalizedUser.isEmpty {
      let domainMatches = catalog.indices.filter { hostMatches(catalog[$0]) }
      if domainMatches.count == 1, let idx = domainMatches.first {
        let existingPassword = PassLumaKeychain.read(
          service: PassLumaAutofillConfig.passwordService,
          account: catalog[idx].itemId,
          authContext: authContext
        )
        return (idx, existingPassword)
      }
    }

    return nil
  }

  @available(iOS 26.2, *)
  override func performWithoutUserInteractionIfPossible(
    savePasswordRequest: ASSavePasswordRequest
  ) {
    let user = savePasswordRequest.credential.user.trimmingCharacters(in: .whitespacesAndNewlines)
    let password = savePasswordRequest.credential.password
    let host = parseServiceHost(savePasswordRequest.serviceIdentifier)

    // If this credential already exists in PassLuma with the exact same password,
    // acknowledge silently in the background so iOS never shows a false "Update Password" prompt.
    if !password.isEmpty, !host.isEmpty {
      let catalog = loadCatalog()
      if let match = findMatchingLoginIndex(
        host: host,
        user: user,
        password: password,
        in: catalog,
        authContext: nil
      ), match.currentPassword == password {
        let existing = catalog[match.index]
        let regUser = (user.isEmpty ? existing.username : user).isEmpty
          ? "Login"
          : (user.isEmpty ? existing.username : user)
        let identity = ASPasswordCredentialIdentity(
          serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
          user: regUser,
          recordIdentifier: existing.itemId
        )
        ASCredentialIdentityStore.shared.saveCredentialIdentities([identity], completion: nil)
        recordRecentUse(itemId: existing.itemId)
        extensionContext.completeSavePasswordRequest(completionHandler: nil)
        return
      }
    }

    // SEC-5: Require explicit user authentication before saving a genuinely new or changed password.
    cancelWithError(.userInteractionRequired)
  }

  @available(iOS 26.2, *)
  override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
    runWhenVisible { [weak self] in
      self?.authenticateBiometrically { [weak self] ctx in
        guard let self, ctx != nil else {
          self?.cancelWithError(.userCanceled)
          return
        }
        self.persistSavedPassword(savePasswordRequest)
        self.extensionContext.completeSavePasswordRequest(completionHandler: nil)
      }
    }
  }

  @available(iOS 26.2, *)
  private func persistSavedPassword(_ request: ASSavePasswordRequest) {
    let user = request.credential.user.trimmingCharacters(in: .whitespacesAndNewlines)
    let password = request.credential.password
    guard !password.isEmpty else { return }

    let host = parseServiceHost(request.serviceIdentifier)
    guard !host.isEmpty else { return }

    var catalog = loadCatalog()

    // Check if an existing login already matches this domain + username/email/password so we
    // never create duplicate credentials when iOS offers "Update Password".
    if let match = findMatchingLoginIndex(
      host: host,
      user: user,
      password: password,
      in: catalog,
      authContext: sessionAuthContext
    ) {
      let idx = match.index
      let existing = catalog[idx]
      let existingId = existing.itemId
      let currentPassword = match.currentPassword
      // Always ensure the exact host is registered in iOS QuickType for this existing login
      // so iOS stops prompting "Update Password" for unchanged credentials on subdomains/apps.
      let regUser = (user.isEmpty ? existing.username : user).isEmpty
        ? "Login"
        : (user.isEmpty ? existing.username : user)
      let identity = ASPasswordCredentialIdentity(
        serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
        user: regUser,
        recordIdentifier: existingId
      )
      ASCredentialIdentityStore.shared.saveCredentialIdentities([identity], completion: nil)
      recordRecentUse(itemId: existingId)

      if currentPassword == password {
        // Password did not change — do not duplicate or queue an unnecessary update.
        return
      }

      // Password genuinely changed on an existing login — update in-place using existingId.
      PassLumaKeychain.write(
        service: PassLumaAutofillConfig.passwordService,
        account: existingId,
        value: password,
        requireUserPresence: false
      )
      PassLumaKeychain.write(
        service: PassLumaAutofillConfig.pendingSaveService,
        account: existingId,
        value: password,
        requireUserPresence: false
      )

      if let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
      ) {
        let pendingUrl = container.appendingPathComponent(PassLumaAutofillConfig.pendingSavesFilename)
        var pending: [PendingSaveMeta] = []
        if let data = try? Data(contentsOf: pendingUrl),
           let decoded = try? JSONDecoder().decode([PendingSaveMeta].self, from: data) {
          pending = decoded.filter { $0.itemId != existingId }
        }
        pending.append(
          PendingSaveMeta(
            itemId: existingId,
            title: existing.title,
            url: existing.website.isEmpty ? "https://\(host)" : existing.website,
            username: user.isEmpty ? existing.username : user,
            createdAt: Date().timeIntervalSince1970 * 1000
          )
        )
        if let out = try? JSONEncoder().encode(pending) {
          Self.writeProtectedFile(out, to: pendingUrl)
        }

        var mergedHosts = existing.hosts
        if !mergedHosts.contains(where: { $0.lowercased() == host }) {
          mergedHosts.append(host)
        }
        catalog[idx] = CatalogEntry(
          itemId: existingId,
          category: existing.category,
          title: existing.title,
          subtitle: existing.subtitle,
          email: existing.email,
          username: existing.username,
          website: existing.website,
          hosts: mergedHosts,
          iconUrl: existing.iconUrl,
          isIpHost: existing.isIpHost,
          hasTotp: existing.hasTotp,
          subdomainOnly: existing.subdomainOnly,
          favorite: existing.favorite,
          lastUsedAt: Date().timeIntervalSince1970 * 1000,
          fields: existing.fields,
          rpId: existing.rpId,
          credentialId: existing.credentialId,
          userHandle: existing.userHandle
        )
        saveCatalog(catalog, in: container)
      }
      return
    }

    let itemId = UUID().uuidString.lowercased()
    let title = (request.title?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap {
      $0.isEmpty ? nil : $0
    } ?? host
    let website = "https://\(host)"

    // 1. Store password in shared Keychain for instant QuickType AutoFill & pending main-app sync
    PassLumaKeychain.write(
      service: PassLumaAutofillConfig.passwordService,
      account: itemId,
      value: password,
      requireUserPresence: false
    )
    PassLumaKeychain.write(
      service: PassLumaAutofillConfig.pendingSaveService,
      account: itemId,
      value: password,
      requireUserPresence: false
    )

    // 2. Append non-secret metadata to pending saves queue for the main app to encrypt & cloud-sync
    if let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
    ) {
      let pendingUrl = container.appendingPathComponent(PassLumaAutofillConfig.pendingSavesFilename)
      var pending: [PendingSaveMeta] = []
      if let data = try? Data(contentsOf: pendingUrl),
         let decoded = try? JSONDecoder().decode([PendingSaveMeta].self, from: data) {
        pending = decoded
      }
      pending.append(
        PendingSaveMeta(
          itemId: itemId,
          title: title,
          url: website,
          username: user,
          createdAt: Date().timeIntervalSince1970 * 1000
        )
      )
      if let out = try? JSONEncoder().encode(pending) {
        Self.writeProtectedFile(out, to: pendingUrl)
      }

      // 3. Also append to encrypted local catalog so the new login appears immediately in PassLuma Vault
      let isEmail = user.contains("@")
      var fields: [CatalogField] = []
      if !user.isEmpty {
        fields.append(CatalogField(label: isEmail ? "Email" : "Username", value: user, secretKey: nil))
      }
      fields.append(CatalogField(label: "Password", value: "", secretKey: "password"))
      fields.append(CatalogField(label: "Website", value: website, secretKey: nil))
      catalog.insert(
        CatalogEntry(
          itemId: itemId,
          category: "logins",
          title: title,
          subtitle: user.isEmpty ? host : user,
          email: isEmail ? user : "",
          username: user,
          website: website,
          hosts: [host],
          iconUrl: PassLumaIconPrivacy.buildIconUrl(forHost: host),
          isIpHost: false,
          hasTotp: false,
          subdomainOnly: false,
          favorite: false,
          lastUsedAt: Date().timeIntervalSince1970 * 1000,
          fields: fields
        ),
        at: 0
      )
      saveCatalog(catalog, in: container)
    }

    // 4. Register immediately in iOS QuickType store
    let identity = ASPasswordCredentialIdentity(
      serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
      user: user.isEmpty ? "Login" : user,
      recordIdentifier: itemId
    )
    ASCredentialIdentityStore.shared.saveCredentialIdentities([identity], completion: nil)
  }

  // MARK: - Helpers

  private func extractHttpsHosts(
    from serviceIdentifiers: [ASCredentialServiceIdentifier]
  ) -> [String] {
    return serviceIdentifiers.compactMap { identifier -> String? in
      guard identifier.type == .domain || identifier.type == .URL else { return nil }
      let raw = identifier.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
      // INV-08: Reject explicit non-HTTPS URLs
      if raw.lowercased().hasPrefix("http://") { return nil }
      if let url = URL(string: raw.contains("://") ? raw : "https://\(raw)"),
         url.scheme?.lowercased() == "https",
         let host = url.host?.lowercased() {
        return host
      }
      return nil
    }
  }

  private func loadCatalogKey(createIfMissing: Bool = false) -> SymmetricKey? {
    if let encoded = PassLumaKeychain.read(
      service: PassLumaAutofillConfig.catalogKeyService,
      account: PassLumaAutofillConfig.catalogKeyAccount
    ),
      let raw = Data(base64Encoded: encoded),
      raw.count == 32
    {
      return SymmetricKey(data: raw)
    }
    guard createIfMissing else { return nil }
    let key = SymmetricKey(size: .bits256)
    let raw = key.withUnsafeBytes { Data($0) }
    PassLumaKeychain.write(
      service: PassLumaAutofillConfig.catalogKeyService,
      account: PassLumaAutofillConfig.catalogKeyAccount,
      value: raw.base64EncodedString(),
      requireUserPresence: false
    )
    return key
  }

  private func saveCatalog(_ catalog: [CatalogEntry], in container: URL) {
    guard let encoded = try? JSONEncoder().encode(catalog),
          let key = loadCatalogKey(createIfMissing: true),
          let sealed = try? AES.GCM.seal(encoded, using: key),
          let combined = sealed.combined
    else { return }
    let encUrl = container.appendingPathComponent(PassLumaAutofillConfig.catalogEncFilename)
    Self.writeProtectedFile(combined, to: encUrl)
    try? FileManager.default.removeItem(
      at: container.appendingPathComponent(PassLumaAutofillConfig.catalogFilename)
    )
    try? FileManager.default.removeItem(
      at: container.appendingPathComponent(PassLumaAutofillConfig.indexFilename)
    )
  }

  private func loadCatalog() -> [CatalogEntry] {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
    ) else { return [] }

    // F-05: Prefer AES-256-GCM encrypted catalog (`autofill-catalog.enc`).
    let encUrl = container.appendingPathComponent(PassLumaAutofillConfig.catalogEncFilename)
    if let encrypted = try? Data(contentsOf: encUrl),
       let key = loadCatalogKey(createIfMissing: false),
       let box = try? AES.GCM.SealedBox(combined: encrypted),
       let plaintext = try? AES.GCM.open(box, using: key),
       let decoded = try? JSONDecoder().decode([CatalogEntry].self, from: plaintext) {
      return decoded
    }

    // One-time upgrade fallback for legacy plaintext `autofill-catalog.json` / `autofill-index.json`
    // until the main app opens and re-syncs into `autofill-catalog.enc`.
    let catalogUrl = container.appendingPathComponent(PassLumaAutofillConfig.catalogFilename)
    if let data = try? Data(contentsOf: catalogUrl),
       let decoded = try? JSONDecoder().decode([CatalogEntry].self, from: data) {
      return decoded
    }

    let indexUrl = container.appendingPathComponent(PassLumaAutofillConfig.indexFilename)
    guard let data = try? Data(contentsOf: indexUrl),
          let legacy = try? JSONDecoder().decode([LegacyIndexEntry].self, from: data)
    else { return [] }

    return legacy.map { item in
      let host = item.hosts.first ?? ""
      let website = host.isEmpty ? "" : "https://\(host)"
      let isEmail = item.username.contains("@")
      var fields: [CatalogField] = []
      if !item.username.isEmpty {
        fields.append(
          CatalogField(label: isEmail ? "Email" : "Username", value: item.username, secretKey: nil)
        )
      }
      fields.append(CatalogField(label: "Password", value: "", secretKey: "password"))
      if item.hasTotp {
        fields.append(CatalogField(label: "2FA Code", value: "", secretKey: "totp"))
      }
      if !website.isEmpty {
        fields.append(CatalogField(label: "Website", value: website, secretKey: nil))
      }
      return CatalogEntry(
        itemId: item.itemId,
        category: "logins",
        title: item.title,
        subtitle: item.username.isEmpty ? host : item.username,
        email: isEmail ? item.username : "",
        username: item.username,
        website: website,
        hosts: item.hosts,
        iconUrl: PassLumaIconPrivacy.buildIconUrl(forHost: host),
        isIpHost: false,
        hasTotp: item.hasTotp,
        subdomainOnly: item.subdomainOnly,
        favorite: false,
        lastUsedAt: 0,
        fields: fields
      )
    }
  }

  private func loadRecentUsed() -> [String: Double] {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
    ) else { return [:] }
    let url = container.appendingPathComponent(PassLumaAutofillConfig.recentUsedFilename)
    guard let data = try? Data(contentsOf: url),
          let decoded = try? JSONDecoder().decode([String: Double].self, from: data)
    else { return [:] }
    return decoded
  }

  private func recordRecentUseAsync(itemId: String) {
    guard !itemId.isEmpty else { return }
    DispatchQueue.global(qos: .utility).async { [weak self] in
      self?.recordRecentUse(itemId: itemId)
    }
  }

  private func recordRecentUse(itemId: String) {
    guard !itemId.isEmpty,
          let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: PassLumaAutofillConfig.appGroupId
          )
    else { return }
    let url = container.appendingPathComponent(PassLumaAutofillConfig.recentUsedFilename)
    var recents = loadRecentUsed()
    recents[itemId] = Date().timeIntervalSince1970 * 1000
    if let data = try? JSONEncoder().encode(recents) {
      Self.writeProtectedFile(data, to: url)
    }
  }

  /// SEC-19: Write App Group metadata with `NSFileProtectionComplete` and
  /// `isExcludedFromBackup = true` so iCloud/iTunes backups never receive it.
  private static func writeProtectedFile(_ data: Data, to url: URL) {
    do {
      try data.write(to: url, options: [.atomic, .completeFileProtection])
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      var mutableUrl = url
      try? mutableUrl.setResourceValues(values)
      try? FileManager.default.setAttributes(
        [.protectionKey: FileProtectionType.complete],
        ofItemAtPath: url.path
      )
    } catch {
      // Non-fatal in unprovisioned local builds
    }
  }

  private func authenticateAndProvidePassword(
    for credentialIdentity: ASPasswordCredentialIdentity
  ) {
    authenticateBiometrically { [weak self] ctx in
      guard let self else { return }
      guard let ctx, let itemId = credentialIdentity.recordIdentifier else {
        self.cancelWithError(.userCanceled)
        return
      }
      self.resolveAndCompletePassword(
        itemId: itemId,
        fallbackUser: credentialIdentity.user,
        authContext: ctx
      )
    }
  }

  private func resolveAndCompletePassword(
    itemId: String,
    fallbackUser: String,
    authContext: LAContext
  ) {
    guard let password = PassLumaKeychain.read(
      service: PassLumaAutofillConfig.passwordService,
      account: itemId,
      authContext: authContext
    ) else {
      cancelWithError(.credentialIdentityNotFound)
      return
    }
    let credential = ASPasswordCredential(user: fallbackUser, password: password)
    recordRecentUse(itemId: itemId)
    extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
  }

  private func resolveAndCompleteOneTimeCode(itemId: String, authContext: LAContext) {
    guard #available(iOS 18.0, *),
          let raw = PassLumaKeychain.read(
            service: PassLumaAutofillConfig.totpService,
            account: itemId,
            authContext: authContext
          ),
          let code = PassLumaTotp.generateCode(from: raw)
    else {
      cancelWithError(.credentialIdentityNotFound)
      return
    }
    recordRecentUse(itemId: itemId)
    extensionContext.completeOneTimeCodeRequest(
      using: ASOneTimeCodeCredential(code: code),
      completionHandler: nil
    )
  }

  /// Reuses the authenticated biometric session from this extension presentation
  /// (up to 60 seconds) so tapping a login or Password field after unlocking the
  /// vault list fills immediately without prompting Face ID a second time.
  private func ensureSessionAuth(completion: @escaping (LAContext?) -> Void) {
    if let ctx = sessionAuthContext,
       let grantedAt = sessionAuthGrantedAt,
       Date().timeIntervalSince(grantedAt) < 60 {
      completion(ctx)
      return
    }
    authenticateBiometrically(completion: completion)
  }

  private func authenticateBiometrically(completion: @escaping (LAContext?) -> Void) {
    let ctx = LAContext()
    ctx.touchIDAuthenticationAllowableReuseDuration = 60
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
      completion(nil)
      return
    }
    ctx.evaluatePolicy(
      .deviceOwnerAuthentication,
      localizedReason: "Authenticate to autofill with PassLuma"
    ) { [weak self] success, _ in
      DispatchQueue.main.async {
        if success {
          self?.sessionAuthContext = ctx
          self?.sessionAuthGrantedAt = Date()
          completion(ctx)
        } else {
          completion(nil)
        }
      }
    }
  }

  private func cancelWithError(_ code: ASExtensionError.Code) {
    sessionAuthContext = nil
    sessionAuthGrantedAt = nil
    extensionContext.cancelRequest(
      withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
    )
  }
}
