import AuthenticationServices
import Foundation
import LocalAuthentication
import SafariServices
import Security
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

/// Native messaging handler shared by PassLuma's macOS and iOS Safari Web Extension targets.
/// Bridges Touch ID / Face ID unlock, concealed/expiring clipboard writes, shared App Group
/// sync state, and strictly-allowlisted Cognito JWKS / PassLuma email-auth HTTPS fallbacks
/// when Safari's per-host Web Extension permissions block extension fetches.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
  private static let appGroupId = "group.com.passluma.app"
  private static let biometricKeyService = "com.passluma.app.biometric-vault-key"
  #if os(iOS)
  private static let sharedKeychainAccessGroup = "82CR736PX9.group.com.passluma.app"
  #else
  private static let sharedKeychainAccessGroup = "82CR736PX9.com.passluma.app"
  #endif
  private static let syncStateFileName = "passluma-sync-state.json"
  private static let maxNativeResponseBytes = 65_536
  private static let cognitoJwksPattern =
    #"^https://cognito-idp\.[a-z]{2}-[a-z]+-[0-9]\.amazonaws\.com/[a-z0-9-]+_[A-Za-z0-9]+/\.well-known/jwks\.json$"#
  private static let passlumaEmailAuthPaths: Set<String> = [
    "/api/v1/auth/email/start",
    "/api/v1/auth/email/verify",
  ]
  private static let passlumaApiHostPattern =
    #"^(api\.passluma\.com|[a-z0-9-]+\.execute-api\.[a-z]{2}-[a-z]+-[0-9]\.amazonaws\.com)$"#

  private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
      _ session: URLSession,
      task: URLSessionTask,
      willPerformHTTPRedirection response: HTTPURLResponse,
      newRequest request: URLRequest,
      completionHandler: @escaping (URLRequest?) -> Void
    ) {
      completionHandler(nil)
    }
  }

  func beginRequest(with context: NSExtensionContext) {
    guard let item = context.inputItems.first as? NSExtensionItem,
          let userInfo = item.userInfo as? [String: Any],
          let message = userInfo[SFExtensionMessageKey] as? [String: Any],
          let action = message["action"] as? String
    else {
      complete(context: context, payload: ["ok": false, "error": "invalid_message"])
      return
    }

    switch action {
    case "ping":
      #if os(macOS)
      let platform = "macos"
      #else
      let platform = "ios"
      #endif
      complete(context: context, payload: [
        "ok": true,
        "platform": platform,
        "appGroup": Self.appGroupId,
        "nativeNetwork": true,
      ])

    case "fetch_cognito_jwks":
      guard let rawUrl = message["url"] as? String else {
        complete(context: context, payload: ["ok": false, "error": "missing_url"])
        return
      }
      fetchCognitoJwks(rawUrl: rawUrl) { payload in
        self.complete(context: context, payload: payload)
      }

    case "fetch_email_auth":
      guard let rawUrl = message["url"] as? String,
            let body = message["body"] as? String
      else {
        complete(context: context, payload: ["ok": false, "error": "invalid_request"])
        return
      }
      fetchEmailAuth(rawUrl: rawUrl, body: body) { payload in
        self.complete(context: context, payload: payload)
      }

    case "open_safari_extension_settings":
      #if os(macOS)
      SFSafariApplication.showPreferencesForExtension(
        withIdentifier: Bundle.main.bundleIdentifier ?? "com.passluma.app.safari-extension"
      ) { error in
        self.complete(context: context, payload: [
          "ok": error == nil,
        ])
      }
      #else
      complete(context: context, payload: ["ok": false, "error": "unsupported"])
      #endif

    case "clipboard_copy_concealed":
      guard let text = message["text"] as? String else {
        complete(context: context, payload: ["ok": false, "error": "missing_text"])
        return
      }
      let seconds = min(600, max(0, (message["clearAfterSeconds"] as? Int) ?? 30))
      let ok = copyConcealed(text: text, clearAfterSeconds: seconds)
      complete(context: context, payload: ["ok": ok])

    case "clipboard_clear":
      let ok = clearClipboard()
      complete(context: context, payload: ["ok": ok])

    case "get_sync_state":
      querySyncState { payload in
        self.complete(context: context, payload: payload)
      }

    case "biometric_unlock":
      guard let account = message["account"] as? String, !account.isEmpty else {
        complete(context: context, payload: ["ok": false, "error": "missing_account"])
        return
      }
      let reason = (message["reason"] as? String) ?? "Unlock PassLuma in Safari"
      performBiometricUnlock(account: account, reason: reason) { payload in
        self.complete(context: context, payload: payload)
      }

    default:
      complete(context: context, payload: ["ok": false, "error": "unknown_action"])
    }
  }

  private func complete(context: NSExtensionContext, payload: [String: Any]) {
    let response = NSExtensionItem()
    response.userInfo = [SFExtensionMessageKey: payload]
    context.completeRequest(returningItems: [response], completionHandler: nil)
  }

  private func copyConcealed(text: String, clearAfterSeconds: Int) -> Bool {
    #if os(macOS)
    let pb = NSPasteboard.general
    pb.clearContents()
    let item = NSPasteboardItem()
    item.setString(text, forType: .string)
    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
    let wrote = pb.writeObjects([item])
    if wrote && clearAfterSeconds > 0 {
      let expectedChangeCount = pb.changeCount
      DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(clearAfterSeconds)) {
        if NSPasteboard.general.changeCount == expectedChangeCount {
          NSPasteboard.general.clearContents()
        }
      }
    }
    return wrote
    #elseif os(iOS)
    var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
    if clearAfterSeconds > 0 {
      options[.expirationDate] = Date().addingTimeInterval(TimeInterval(clearAfterSeconds))
    }
    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: text]], options: options)
    return true
    #else
    return false
    #endif
  }

  private func clearClipboard() -> Bool {
    #if os(macOS)
    NSPasteboard.general.clearContents()
    return true
    #elseif os(iOS)
    UIPasteboard.general.items = []
    return true
    #else
    return false
    #endif
  }

  private func querySyncState(completion: @escaping ([String: Any]) -> Void) {
    let laContext = LAContext()
    var bioErr: NSError?
    let biometricsAvailable = laContext.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      error: &bioErr
    )

    var signedIn = false
    var email: String?
    if let containerUrl = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: Self.appGroupId
    ) {
      let stateUrl = containerUrl.appendingPathComponent(Self.syncStateFileName)
      if let data = try? Data(contentsOf: stateUrl),
         let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
      {
        signedIn = (json["signedIn"] as? Bool) == true
        email = json["email"] as? String
      }
    }

    let finalSignedIn = signedIn
    let finalEmail = email
    ASCredentialIdentityStore.shared.getState { state in
      var payload: [String: Any] = [
        "ok": true,
        "signedIn": finalSignedIn,
        "biometricsAvailable": biometricsAvailable,
        "nativePasskeyProviderEnabled": state.isEnabled,
      ]
      if let finalEmail = finalEmail, !finalEmail.isEmpty {
        payload["email"] = finalEmail
      }
      completion(payload)
    }
  }

  private func performBiometricUnlock(
    account: String,
    reason: String,
    completion: @escaping ([String: Any]) -> Void
  ) {
    let context = LAContext()
    var err: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
      completion(["ok": false, "error": "biometrics_unavailable"])
      return
    }
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
      guard ok else {
        completion(["ok": false, "error": "cancelled"])
        return
      }
      var sharedQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Self.biometricKeyService,
        kSecAttrAccount as String: account,
        kSecAttrAccessGroup as String: Self.sharedKeychainAccessGroup,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
      ]
      #if os(macOS)
      sharedQuery[kSecUseDataProtectionKeychain as String] = true
      #endif
      var result: AnyObject?
      var status = SecItemCopyMatching(sharedQuery as CFDictionary, &result)
      if status != errSecSuccess {
        var fallbackQuery: [String: Any] = [
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: Self.biometricKeyService,
          kSecAttrAccount as String: account,
          kSecReturnData as String: true,
          kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        #if os(macOS)
        fallbackQuery[kSecUseDataProtectionKeychain as String] = true
        #endif
        result = nil
        status = SecItemCopyMatching(fallbackQuery as CFDictionary, &result)
      }
      guard status == errSecSuccess,
            let data = result as? Data,
            let secret = String(data: data, encoding: .utf8)
      else {
        completion(["ok": false, "error": "key_not_found"])
        return
      }
      completion(["ok": true, "secret": secret])
    }
  }

  private func matchesRegex(_ value: String, pattern: String) -> Bool {
    guard let regex = try? NSRegularExpression(pattern: pattern) else {
      return false
    }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return regex.firstMatch(in: value, options: [], range: range) != nil
  }

  private func makeEphemeralSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.httpCookieAcceptPolicy = .never
    config.httpShouldSetCookies = false
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = 15
    config.timeoutIntervalForResource = 15
    return URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
  }

  private func performNativeRequest(
    _ request: URLRequest,
    completion: @escaping ([String: Any]) -> Void
  ) {
    let session = makeEphemeralSession()
    let task = session.dataTask(with: request) { data, response, error in
      defer { session.finishTasksAndInvalidate() }
      if error != nil {
        completion(["ok": false, "error": "network_error"])
        return
      }
      guard let http = response as? HTTPURLResponse else {
        completion(["ok": false, "error": "invalid_response"])
        return
      }
      let bytes = data ?? Data()
      if bytes.count > Self.maxNativeResponseBytes {
        completion(["ok": false, "error": "response_too_large"])
        return
      }
      let text = String(data: bytes, encoding: .utf8) ?? ""
      let contentType = http.value(forHTTPHeaderField: "Content-Type") ?? "application/json"
      completion([
        "ok": true,
        "status": http.statusCode,
        "contentType": contentType,
        "body": text,
      ])
    }
    task.resume()
  }

  private func fetchCognitoJwks(
    rawUrl: String,
    completion: @escaping ([String: Any]) -> Void
  ) {
    guard matchesRegex(rawUrl, pattern: Self.cognitoJwksPattern),
          let url = URL(string: rawUrl)
    else {
      completion(["ok": false, "error": "disallowed_url"])
      return
    }
    var request = URLRequest(url: url)
    request.httpMethod = "GET"
    request.setValue("application/json, application/jwk-set+json", forHTTPHeaderField: "Accept")
    performNativeRequest(request, completion: completion)
  }

  private func fetchEmailAuth(
    rawUrl: String,
    body: String,
    completion: @escaping ([String: Any]) -> Void
  ) {
    guard body.utf8.count <= 8_192,
          let url = URL(string: rawUrl),
          url.scheme == "https",
          let host = url.host?.lowercased(),
          matchesRegex(host, pattern: Self.passlumaApiHostPattern),
          Self.passlumaEmailAuthPaths.contains(url.path),
          url.query == nil,
          url.fragment == nil
    else {
      completion(["ok": false, "error": "disallowed_url"])
      return
    }
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.httpBody = Data(body.utf8)
    performNativeRequest(request, completion: completion)
  }
}
