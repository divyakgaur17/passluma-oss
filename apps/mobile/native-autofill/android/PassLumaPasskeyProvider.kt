package com.passluma.app.autofill

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import androidx.fragment.app.FragmentActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * SEC-6: Verifies calling browser signing certificates (against Google's Credential Manager
 * privileged browser allowlist) and native Android app Digital Asset Links
 * (`https://<rpId>/.well-known/assetlinks.json`) before enumerating or signing passkeys.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
object PassLumaCallingAppVerifier {
  private const val TAG = "PassLumaCallerVerify"
  private const val DAL_CACHE_TTL_MS = 10 * 60 * 1000L
  private const val MAX_ASSETLINKS_BYTES = 256 * 1024
  private const val DAL_TIMEOUT_MS = 4000

  data class VerifiedCaller(
    val origin: String,
    val rpId: String,
    val isPrivilegedBrowser: Boolean,
  )

  private data class DalCacheEntry(val verified: Boolean, val expiresAtMs: Long)

  private val dalCache = ConcurrentHashMap<String, DalCacheEntry>()

  // Official release SHA-256 signing fingerprints from gstatic.com/gpm-passkeys-privileged-apps/apps.json
  private const val PRIVILEGED_ALLOWLIST_JSON = """
{
  "apps": [
    {
      "type": "android",
      "info": {
        "package_name": "com.android.chrome",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.chrome.beta",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C" },
          { "build": "release", "cert_fingerprint_sha256": "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.chrome.dev",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "90:44:EE:5F:EE:4B:BC:5E:21:DD:44:66:54:31:C4:EB:1F:1F:71:A3:27:16:A0:BC:92:7B:CB:B3:92:33:CA:BF" },
          { "build": "release", "cert_fingerprint_sha256": "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.chrome.canary",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "20:19:DF:A1:FB:23:EF:BF:70:C5:BC:D1:44:3C:5B:EA:B0:4F:3F:2F:F4:36:6E:9A:C1:E3:45:76:39:A2:4C:FC" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "org.mozilla.firefox",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "org.mozilla.firefox_beta",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "org.mozilla.focus",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.microsoft.emmx",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.brave.browser",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.vivaldi.browser",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.sec.android.app.sbrowser",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.duckduckgo.mobile.android",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4" }
        ]
      }
    },
    {
      "type": "android",
      "info": {
        "package_name": "com.opera.browser",
        "signatures": [
          { "build": "release", "cert_fingerprint_sha256": "5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8" }
        ]
      }
    }
  ]
}
"""

  private val DISALLOWED_PUBLIC_SUFFIXES = setOf(
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "org.in", "net.in", "com.br", "co.jp", "ne.jp", "or.jp",
    "com.cn", "com.mx", "com.sg", "com.hk", "com.tw", "co.nz", "co.za",
    "co.kr", "com.tr", "com.ar", "com.co", "com.my", "com.ph", "com.vn",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app",
    "netlify.app", "herokuapp.com", "appspot.com", "firebaseapp.com",
    "web.app", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
    "s3.amazonaws.com", "fly.dev", "onrender.com", "railway.app",
    "supabase.co", "ngrok.io", "ngrok-free.app", "blogspot.com",
    "wordpress.com", "tumblr.com", "shopify.com", "myshopify.com",
  )

  private val DOMAIN_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
  private val IPV4_REGEX = Regex("^\\d+(?:\\.\\d+){3}$")

  fun isValidRpId(rpId: String): Boolean {
    if (rpId.isEmpty() || rpId.length > 253) return false
    if (rpId.contains(':') || IPV4_REGEX.matches(rpId)) return false
    if (rpId in DISALLOWED_PUBLIC_SUFFIXES) return false
    val labels = rpId.split('.')
    if (labels.size < 2) return false
    if (labels.any { !DOMAIN_LABEL_REGEX.matches(it) }) return false
    if (labels.last().all { it.isDigit() }) return false
    return true
  }

  private fun isRpIdValidForOriginHost(rpId: String, host: String): Boolean {
    val normRp = rpId.trim().lowercase().trimEnd('.')
    val normHost = host.trim().lowercase().trimEnd('.')
    if (!isValidRpId(normRp) || normHost.isEmpty()) return false
    return normHost == normRp || normHost.endsWith(".$normRp")
  }

  private fun sha256ColonHex(bytes: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    return digest.joinToString(":") { "%02X".format(it) }
  }

  private fun extractCallerCertDigests(callingAppInfo: CallingAppInfo): Pair<List<String>, String?> {
    val signingInfo = callingAppInfo.signingInfo
    val signers = if (signingInfo.hasMultipleSigners()) {
      signingInfo.apkContentsSigners?.toList().orEmpty()
    } else {
      signingInfo.signingCertificateHistory?.toList().orEmpty()
    }
    if (signers.isEmpty()) return Pair(emptyList(), null)
    val hexDigests = signers.map { sha256ColonHex(it.toByteArray()) }
    val firstCertHashB64 = PassLumaWebAuthnCrypto.b64UrlEncode(
      PassLumaWebAuthnCrypto.sha256(signers.first().toByteArray()),
    )
    return Pair(hexDigests, "android:apk-key-hash:$firstCertHashB64")
  }

  /**
   * Verifies that `callingAppInfo` is cryptographically authorized for `rpId`.
   * Must be invoked on a background thread (may perform HTTPS Digital Asset Links lookup for native apps).
   */
  fun verifyCallerForRpId(
    callingAppInfo: CallingAppInfo?,
    rawRpId: String,
    providedClientDataHash: ByteArray?,
  ): VerifiedCaller? {
    if (callingAppInfo == null) return null
    val rpId = rawRpId.trim().lowercase().trimEnd('.')
    if (!isValidRpId(rpId)) return null

    if (callingAppInfo.isOriginPopulated()) {
      val privilegedOrigin = try {
        callingAppInfo.getOrigin(PRIVILEGED_ALLOWLIST_JSON)?.trim()
      } catch (e: Exception) {
        Log.w(TAG, "Privileged browser origin verification failed for ${callingAppInfo.packageName}: ${e.message}")
        null
      }
      if (privilegedOrigin.isNullOrEmpty()) return null
      val uri = try {
        Uri.parse(privilegedOrigin)
      } catch (_: Exception) {
        null
      } ?: return null
      val scheme = uri.scheme?.lowercase()
      val host = uri.host?.lowercase()
      if (scheme != "https" || host.isNullOrEmpty() || !uri.userInfo.isNullOrEmpty()) {
        return null
      }
      if (!isRpIdValidForOriginHost(rpId, host)) {
        Log.w(TAG, "Browser origin $host does not match rpId $rpId")
        return null
      }
      return VerifiedCaller(origin = privilegedOrigin, rpId = rpId, isPrivilegedBrowser = true)
    }

    // Native Android app: clientDataHash is strictly reserved for privileged browsers.
    if (providedClientDataHash != null) {
      Log.w(TAG, "Rejected unprivileged caller ${callingAppInfo.packageName} supplying clientDataHash")
      return null
    }
    val (certDigests, androidOrigin) = extractCallerCertDigests(callingAppInfo)
    if (certDigests.isEmpty() || androidOrigin == null) return null

    val pkg = callingAppInfo.packageName.trim()
    if (pkg.isEmpty()) return null
    if (!verifyDigitalAssetLinks(rpId, pkg, certDigests)) {
      Log.w(TAG, "Digital Asset Links verification failed for $pkg on rpId $rpId")
      return null
    }
    return VerifiedCaller(origin = androidOrigin, rpId = rpId, isPrivilegedBrowser = false)
  }

  private fun verifyDigitalAssetLinks(
    rpId: String,
    packageName: String,
    certDigests: List<String>,
  ): Boolean {
    val cacheKey = "$rpId|$packageName|${certDigests.first()}"
    val now = System.currentTimeMillis()
    dalCache[cacheKey]?.let { entry ->
      if (entry.expiresAtMs > now) return entry.verified
      dalCache.remove(cacheKey)
    }

    val verified = fetchAndCheckAssetLinks(rpId, packageName, certDigests.toSet())
    if (verified) {
      dalCache[cacheKey] = DalCacheEntry(true, now + DAL_CACHE_TTL_MS)
    }
    return verified
  }

  private fun fetchAndCheckAssetLinks(
    rpId: String,
    packageName: String,
    certDigestsUpper: Set<String>,
  ): Boolean {
    var conn: HttpURLConnection? = null
    return try {
      val url = URL("https://$rpId/.well-known/assetlinks.json")
      conn = (url.openConnection() as HttpURLConnection).apply {
        requestMethod = "GET"
        instanceFollowRedirects = false
        connectTimeout = DAL_TIMEOUT_MS
        readTimeout = DAL_TIMEOUT_MS
        setRequestProperty("Accept", "application/json")
      }
      if (conn.responseCode != HttpURLConnection.HTTP_OK) return false
      val out = ByteArrayOutputStream()
      conn.inputStream.use { input ->
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
          val n = input.read(buf)
          if (n <= 0) break
          total += n
          if (total > MAX_ASSETLINKS_BYTES) return false
          out.write(buf, 0, n)
        }
      }
      val arr = JSONArray(String(out.toByteArray(), StandardCharsets.UTF_8))
      for (i in 0 until arr.length()) {
        val stmt = arr.optJSONObject(i) ?: continue
        val relations = stmt.optJSONArray("relation") ?: continue
        var hasGetLoginCreds = false
        for (r in 0 until relations.length()) {
          if (relations.optString(r) == "delegate_permission/common.get_login_creds") {
            hasGetLoginCreds = true
            break
          }
        }
        if (!hasGetLoginCreds) continue
        val target = stmt.optJSONObject("target") ?: continue
        if (target.optString("namespace") != "android_app") continue
        if (target.optString("package_name") != packageName) continue
        val fps = target.optJSONArray("sha256_cert_fingerprints") ?: continue
        for (f in 0 until fps.length()) {
          val fp = fps.optString(f).trim().uppercase()
          if (fp in certDigestsUpper) return true
        }
      }
      false
    } catch (e: Exception) {
      Log.w(TAG, "assetlinks.json fetch failed for $rpId: ${e.message}")
      false
    } finally {
      conn?.disconnect()
    }
  }
}

/**
 * Hardware-backed Android Keystore encrypted store for Android 14+ Credential Manager passkeys.
 *
 * SEC-6 architecture:
 * - Non-secret display/matching metadata (`PasskeyMetadata`) is encrypted under an
 *   `UnlockedDeviceRequired` AES-256-GCM Keystore key so `onBeginGetCredentialRequest`
 *   never decrypts private keys.
 * - Each passkey's `privateKeyPkcs8` is encrypted in its own per-item blob using hybrid
 *   RSA-2048 OAEP + AES-256-GCM, where the Keystore RSA private key requires per-use
 *   TEE/StrongBox user authentication (`BiometricPrompt.CryptoObject`). Writing uses only
 *   the RSA public key (works during background vault sync); decrypting strictly requires
 *   biometric/device-credential verification.
 */
object PassLumaPasskeyStore {
  private const val TAG = "PassLumaPasskeyStore"
  private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
  private const val AES_META_ALIAS = "passluma_passkey_meta_aes_v2"
  private const val RSA_SECRET_ALIAS = "passluma_passkey_secret_rsa_v2"
  private const val LEGACY_STORE_FILENAME = "passluma_passkeys_enc.bin"
  private const val META_FILENAME = "passluma_passkey_meta_enc.bin"
  private const val PENDING_FILENAME = "passluma_pending_passkeys_enc.bin"
  private const val SECRETS_DIR = "passluma_pk_secrets"
  private const val GCM_IV_LEN = 12
  private const val GCM_TAG_BITS = 128
  private const val RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

  private val OAEP_SPEC = OAEPParameterSpec(
    "SHA-256",
    "MGF1",
    MGF1ParameterSpec.SHA1,
    PSource.PSpecified.DEFAULT,
  )

  data class PasskeyMetadata(
    val itemId: String,
    val title: String,
    val rpId: String,
    val rpName: String,
    val userName: String,
    val userDisplayName: String,
    val credentialId: String,
    val userHandle: String,
    val publicKeySpki: String,
    val createdAt: Long,
  ) {
    fun toJson(): JSONObject = JSONObject().apply {
      put("itemId", itemId)
      put("title", title)
      put("rpId", rpId)
      put("rpName", rpName)
      put("userName", userName)
      put("userDisplayName", userDisplayName)
      put("credentialId", credentialId)
      put("userHandle", userHandle)
      put("publicKeySpki", publicKeySpki)
      put("createdAt", createdAt)
    }

    companion object {
      fun fromJson(obj: JSONObject): PasskeyMetadata? {
        val itemId = obj.optString("itemId").trim()
        val rpId = obj.optString("rpId").trim().lowercase()
        val credId = obj.optString("credentialId").trim()
        if (itemId.isEmpty() || rpId.isEmpty() || credId.isEmpty()) {
          return null
        }
        val userName = obj.optString("userName").ifBlank { rpId }
        return PasskeyMetadata(
          itemId = itemId,
          title = obj.optString("title").ifBlank { rpId },
          rpId = rpId,
          rpName = obj.optString("rpName").ifBlank { rpId },
          userName = userName,
          userDisplayName = obj.optString("userDisplayName").ifBlank { userName },
          credentialId = credId,
          userHandle = obj.optString("userHandle"),
          publicKeySpki = obj.optString("publicKeySpki"),
          createdAt = obj.optLong("createdAt", System.currentTimeMillis()),
        )
      }
    }
  }

  data class StoredPasskey(
    val itemId: String,
    val title: String,
    val rpId: String,
    val rpName: String,
    val userName: String,
    val userDisplayName: String,
    val credentialId: String,
    val userHandle: String,
    val privateKeyPkcs8: String,
    val publicKeySpki: String,
    val createdAt: Long,
  ) {
    fun toMetadata(): PasskeyMetadata = PasskeyMetadata(
      itemId = itemId,
      title = title,
      rpId = rpId,
      rpName = rpName,
      userName = userName,
      userDisplayName = userDisplayName,
      credentialId = credentialId,
      userHandle = userHandle,
      publicKeySpki = publicKeySpki,
      createdAt = createdAt,
    )

    fun toJson(): JSONObject = toMetadata().toJson().apply {
      put("privateKeyPkcs8", privateKeyPkcs8)
    }

    companion object {
      fun fromJson(obj: JSONObject): StoredPasskey? {
        val meta = PasskeyMetadata.fromJson(obj) ?: return null
        val pkcs8 = obj.optString("privateKeyPkcs8").trim()
        if (pkcs8.isEmpty()) return null
        return StoredPasskey(
          itemId = meta.itemId,
          title = meta.title,
          rpId = meta.rpId,
          rpName = meta.rpName,
          userName = meta.userName,
          userDisplayName = meta.userDisplayName,
          credentialId = meta.credentialId,
          userHandle = meta.userHandle,
          privateKeyPkcs8 = pkcs8,
          publicKeySpki = meta.publicKeySpki,
          createdAt = meta.createdAt,
        )
      }
    }
  }

  private fun safeSecretFilename(itemId: String): String {
    val digest = PassLumaWebAuthnCrypto.b64UrlEncode(
      PassLumaWebAuthnCrypto.sha256(itemId.toByteArray(StandardCharsets.UTF_8)),
    )
    return "pk_$digest.bin"
  }

  private fun getOrCreateMetaKey(): SecretKey {
    val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    val existing = ks.getKey(AES_META_ALIAS, null) as? SecretKey
    if (existing != null) return existing
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
    val specBuilder = KeyGenParameterSpec.Builder(
      AES_META_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      specBuilder.setUnlockedDeviceRequired(true)
    }
    gen.init(specBuilder.build())
    return gen.generateKey()
  }

  private fun hasDeviceAuthentication(context: Context): Boolean {
    val authenticators =
      BiometricManager.Authenticators.BIOMETRIC_STRONG or
        BiometricManager.Authenticators.DEVICE_CREDENTIAL
    return BiometricManager.from(context).canAuthenticate(authenticators) ==
      BiometricManager.BIOMETRIC_SUCCESS
  }

  private fun ensureSecretRsaKeyPair(context: Context): KeyStore? {
    if (!hasDeviceAuthentication(context)) {
      Log.w(TAG, "Device screen lock/biometrics not enrolled; refusing to store passkey private keys")
      return null
    }
    val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    if (ks.containsAlias(RSA_SECRET_ALIAS)) return ks
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
    val specBuilder = KeyGenParameterSpec.Builder(
      RSA_SECRET_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setKeySize(2048)
      .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
      .setUserAuthenticationRequired(true)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      specBuilder.setUnlockedDeviceRequired(true)
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      specBuilder.setUserAuthenticationParameters(
        0,
        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
      )
    }
    kpg.initialize(specBuilder.build())
    kpg.generateKeyPair()
    return ks
  }

  private fun getSecretPublicKey(context: Context): PublicKey? {
    val ks = ensureSecretRsaKeyPair(context) ?: return null
    return ks.getCertificate(RSA_SECRET_ALIAS)?.publicKey
  }

  private fun writeMetaEncrypted(context: Context, filename: String, plaintext: String) {
    try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMetaKey())
      val iv = cipher.iv
      val ct = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
      val out = ByteArray(iv.size + ct.size)
      System.arraycopy(iv, 0, out, 0, iv.size)
      System.arraycopy(ct, 0, out, iv.size, ct.size)
      val file = File(context.filesDir, filename)
      val tmp = File(context.filesDir, "$filename.tmp")
      tmp.writeBytes(out)
      tmp.renameTo(file)
    } catch (e: Exception) {
      Log.w(TAG, "writeMetaEncrypted failed: ${e.message}")
    }
  }

  private fun readMetaEncrypted(context: Context, filename: String): String? {
    val file = File(context.filesDir, filename)
    if (!file.exists()) return null
    return try {
      val raw = file.readBytes()
      if (raw.size <= GCM_IV_LEN) return null
      val iv = raw.copyOfRange(0, GCM_IV_LEN)
      val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateMetaKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
      String(cipher.doFinal(ct), StandardCharsets.UTF_8)
    } catch (e: Exception) {
      Log.w(TAG, "readMetaEncrypted failed: ${e.message}")
      null
    }
  }

  private fun writeSecretPrivateKey(context: Context, itemId: String, pkcs8Base64Url: String): Boolean {
    val pubKey = getSecretPublicKey(context) ?: return false
    val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val iv = ByteArray(GCM_IV_LEN).also { SecureRandom().nextBytes(it) }
    return try {
      val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
      aesCipher.init(
        Cipher.ENCRYPT_MODE,
        SecretKeySpec(dek, "AES"),
        GCMParameterSpec(GCM_TAG_BITS, iv),
      )
      aesCipher.updateAAD(itemId.toByteArray(StandardCharsets.UTF_8))
      val ct = aesCipher.doFinal(pkcs8Base64Url.toByteArray(StandardCharsets.UTF_8))

      val rsaCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION)
      rsaCipher.init(Cipher.ENCRYPT_MODE, pubKey, OAEP_SPEC)
      val wrappedDek = rsaCipher.doFinal(dek)

      val buf = ByteBuffer.allocate(4 + wrappedDek.size + iv.size + ct.size)
      buf.putInt(wrappedDek.size)
      buf.put(wrappedDek)
      buf.put(iv)
      buf.put(ct)

      val dir = File(context.filesDir, SECRETS_DIR)
      if (!dir.exists()) dir.mkdirs()
      val file = File(dir, safeSecretFilename(itemId))
      val tmp = File(dir, "${safeSecretFilename(itemId)}.tmp")
      tmp.writeBytes(buf.array())
      tmp.renameTo(file)
      true
    } catch (e: Exception) {
      Log.w(TAG, "writeSecretPrivateKey failed: ${e.message}")
      false
    } finally {
      dek.fill(0)
    }
  }

  /**
   * Initializes a Keystore RSA-OAEP Cipher for `BiometricPrompt.CryptoObject` so TEE/StrongBox
   * cryptographically enforces user verification before unwrapping the passkey's private key.
   */
  fun initSecretDecryptCipher(context: Context): Cipher? {
    return try {
      val ks = ensureSecretRsaKeyPair(context) ?: return null
      val privKey = ks.getKey(RSA_SECRET_ALIAS, null) as? PrivateKey ?: return null
      val rsaCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION)
      rsaCipher.init(Cipher.DECRYPT_MODE, privKey, OAEP_SPEC)
      rsaCipher
    } catch (e: Exception) {
      Log.w(TAG, "initSecretDecryptCipher failed: ${e.message}")
      null
    }
  }

  /**
   * Decrypts a single passkey's `privateKeyPkcs8` using the TEE-authenticated `rsaCipher`
   * returned by `BiometricPrompt.AuthenticationResult.cryptoObject?.cipher`.
   */
  @Synchronized
  fun decryptPrivateKey(context: Context, itemId: String, rsaCipher: Cipher): String? {
    val file = File(File(context.filesDir, SECRETS_DIR), safeSecretFilename(itemId))
    if (!file.exists()) return null
    val raw = try {
      file.readBytes()
    } catch (_: Exception) {
      return null
    }
    if (raw.size < 4 + GCM_IV_LEN + 16) return null
    val buf = ByteBuffer.wrap(raw)
    val wrappedLen = buf.int
    if (wrappedLen <= 0 || 4 + wrappedLen + GCM_IV_LEN >= raw.size) return null
    val wrappedDek = ByteArray(wrappedLen)
    buf.get(wrappedDek)
    val iv = ByteArray(GCM_IV_LEN)
    buf.get(iv)
    val ct = ByteArray(buf.remaining())
    buf.get(ct)

    val dek = try {
      rsaCipher.doFinal(wrappedDek)
    } catch (e: Exception) {
      Log.w(TAG, "RSA unwrap failed: ${e.message}")
      return null
    }
    return try {
      val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
      aesCipher.init(
        Cipher.DECRYPT_MODE,
        SecretKeySpec(dek, "AES"),
        GCMParameterSpec(GCM_TAG_BITS, iv),
      )
      aesCipher.updateAAD(itemId.toByteArray(StandardCharsets.UTF_8))
      String(aesCipher.doFinal(ct), StandardCharsets.UTF_8)
    } catch (e: Exception) {
      Log.w(TAG, "AES decrypt failed for passkey $itemId: ${e.message}")
      null
    } finally {
      dek.fill(0)
    }
  }

  @Synchronized
  fun replaceSyncedPasskeys(context: Context, jsonArrayStr: String) {
    // Always purge any legacy unauthenticated v1 blob.
    File(context.filesDir, LEGACY_STORE_FILENAME).delete()
    val secretsDir = File(context.filesDir, SECRETS_DIR)
    if (secretsDir.exists()) {
      secretsDir.listFiles()?.forEach { it.delete() }
    }

    val arr = try {
      JSONArray(jsonArrayStr)
    } catch (_: Exception) {
      JSONArray()
    }
    val metaList = JSONArray()
    for (i in 0 until arr.length()) {
      val obj = arr.optJSONObject(i) ?: continue
      val parsed = StoredPasskey.fromJson(obj) ?: continue
      if (writeSecretPrivateKey(context, parsed.itemId, parsed.privateKeyPkcs8)) {
        metaList.put(parsed.toMetadata().toJson())
      }
    }
    writeMetaEncrypted(context, META_FILENAME, metaList.toString())
  }

  @Synchronized
  fun loadAllMetadata(context: Context): List<PasskeyMetadata> {
    val raw = readMetaEncrypted(context, META_FILENAME) ?: return emptyList()
    val arr = try {
      JSONArray(raw)
    } catch (_: Exception) {
      return emptyList()
    }
    val out = ArrayList<PasskeyMetadata>(arr.length())
    for (i in 0 until arr.length()) {
      val obj = arr.optJSONObject(i) ?: continue
      PasskeyMetadata.fromJson(obj)?.let { out.add(it) }
    }
    return out
  }

  @Synchronized
  fun findMetadataById(context: Context, itemId: String): PasskeyMetadata? {
    return loadAllMetadata(context).firstOrNull { it.itemId == itemId }
  }

  @Synchronized
  fun findMatchingMetadata(
    context: Context,
    rpId: String,
    allowCredentialIds: Set<String>,
  ): List<PasskeyMetadata> {
    val normRp = rpId.trim().lowercase()
    if (normRp.isEmpty()) return emptyList()
    return loadAllMetadata(context).filter { pk ->
      val rpMatch = pk.rpId == normRp
      val idMatch = allowCredentialIds.isEmpty() || allowCredentialIds.contains(pk.credentialId)
      rpMatch && idMatch
    }
  }

  @Synchronized
  fun recordCreatedPasskey(context: Context, passkey: StoredPasskey) {
    // 1. Persist private key in TEE-authenticated RSA-OAEP secret store and metadata separately
    if (writeSecretPrivateKey(context, passkey.itemId, passkey.privateKeyPkcs8)) {
      val existing = loadAllMetadata(context).filterNot { it.itemId == passkey.itemId }
      val nextAll = JSONArray()
      nextAll.put(passkey.toMetadata().toJson())
      for (item in existing) nextAll.put(item.toJson())
      writeMetaEncrypted(context, META_FILENAME, nextAll.toString())
    }

    // 2. Append to pending sync queue (UnlockedDeviceRequired) for main app vault encryption & cloud push
    val pendingRaw = readMetaEncrypted(context, PENDING_FILENAME)
    val pending = try {
      if (pendingRaw != null) JSONArray(pendingRaw) else JSONArray()
    } catch (_: Exception) {
      JSONArray()
    }
    pending.put(passkey.toJson())
    writeMetaEncrypted(context, PENDING_FILENAME, pending.toString())
  }

  @Synchronized
  fun drainPendingPasskeys(context: Context): String {
    val raw = readMetaEncrypted(context, PENDING_FILENAME)
    File(context.filesDir, PENDING_FILENAME).delete()
    return raw ?: "[]"
  }

  @Synchronized
  fun clearAll(context: Context) {
    File(context.filesDir, LEGACY_STORE_FILENAME).delete()
    File(context.filesDir, META_FILENAME).delete()
    File(context.filesDir, PENDING_FILENAME).delete()
    val secretsDir = File(context.filesDir, SECRETS_DIR)
    if (secretsDir.exists()) {
      secretsDir.listFiles()?.forEach { it.delete() }
      secretsDir.delete()
    }
  }
}

/**
 * Spec-compliant WebAuthn P-256 ECDSA + RFC 8949 canonical CBOR helper for Android.
 * Byte-for-byte compatible with PassLuma iOS (`CryptoKit`) and Chrome extension (`WebCrypto`).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
object PassLumaWebAuthnCrypto {
  // Matches `PASSLUMA_PASSKEY_AAGUID` ("a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e")
  private val AAGUID = byteArrayOf(
    0xa8.toByte(), 0xf5.toByte(), 0xc7.toByte(), 0xe2.toByte(),
    0x4b, 0x91.toByte(), 0x4d, 0x3a,
    0x9c.toByte(), 0x6e, 0x1f, 0x2a,
    0x3b, 0x4c, 0x5d, 0x6e,
  )

  fun b64UrlEncode(data: ByteArray): String =
    Base64.encodeToString(data, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

  fun b64UrlDecode(input: String): ByteArray =
    Base64.decode(input.trim(), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

  fun sha256(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(data)

  private fun cborHead(major: Int, value: Int): ByteArray {
    val m = (major and 0x07) shl 5
    return when {
      value < 24 -> byteArrayOf((m or value).toByte())
      value <= 0xff -> byteArrayOf((m or 24).toByte(), value.toByte())
      value <= 0xffff -> byteArrayOf(
        (m or 25).toByte(),
        ((value ushr 8) and 0xff).toByte(),
        (value and 0xff).toByte(),
      )
      else -> byteArrayOf(
        (m or 26).toByte(),
        ((value ushr 24) and 0xff).toByte(),
        ((value ushr 16) and 0xff).toByte(),
        ((value ushr 8) and 0xff).toByte(),
        (value and 0xff).toByte(),
      )
    }
  }

  private fun cborBytes(data: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(cborHead(2, data.size))
    out.write(data)
    return out.toByteArray()
  }

  private fun cborText(str: String): ByteArray {
    val utf8 = str.toByteArray(StandardCharsets.UTF_8)
    val out = ByteArrayOutputStream()
    out.write(cborHead(3, utf8.size))
    out.write(utf8)
    return out.toByteArray()
  }

  private fun toUnsigned32Bytes(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    val out = ByteArray(32)
    when {
      raw.size == 32 -> System.arraycopy(raw, 0, out, 0, 32)
      raw.size > 32 -> System.arraycopy(raw, raw.size - 32, out, 0, 32)
      else -> System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
    }
    return out
  }

  private fun encodeCoseEc2PublicKey(pubKey: ECPublicKey): ByteArray {
    val x = toUnsigned32Bytes(pubKey.w.affineX)
    val y = toUnsigned32Bytes(pubKey.w.affineY)
    val out = ByteArrayOutputStream()
    // CTAP2 canonical key order: 1 (kty: EC2), 3 (alg: ES256/-7), -1 (crv: P-256), -2 (x), -3 (y)
    out.write(byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21))
    out.write(cborBytes(x))
    out.write(0x22)
    out.write(cborBytes(y))
    return out.toByteArray()
  }

  data class RegistrationResult(
    val responseJson: String,
    val storedPasskey: PassLumaPasskeyStore.StoredPasskey,
  )

  fun createPasskey(
    requestJson: String,
    verifiedCaller: PassLumaCallingAppVerifier.VerifiedCaller,
    providedClientDataHash: ByteArray?,
  ): RegistrationResult {
    if (providedClientDataHash != null && !verifiedCaller.isPrivilegedBrowser) {
      throw SecurityException("Unprivileged caller cannot supply clientDataHash")
    }
    val req = JSONObject(requestJson)
    val rpObj = req.getJSONObject("rp")
    val rpId = verifiedCaller.rpId
    val rpName = rpObj.optString("name").ifBlank { rpId }
    val userObj = req.getJSONObject("user")
    val userHandle = userObj.getString("id")
    val userName = userObj.optString("name").ifBlank { rpId }
    val userDisplayName = userObj.optString("displayName").ifBlank { userName }
    val challenge = req.getString("challenge")

    val credIdBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val credIdB64 = b64UrlEncode(credIdBytes)

    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"))
    val keyPair = kpg.generateKeyPair()
    val ecPub = keyPair.public as ECPublicKey
    val cosePub = encodeCoseEc2PublicKey(ecPub)

    val rpHash = sha256(rpId.toByteArray(StandardCharsets.UTF_8))
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
    // Only called after mandatory BiometricPrompt user verification succeeds.
    val authDataOut = ByteArrayOutputStream().apply {
      write(rpHash)
      write(0x5D)
      write(byteArrayOf(0, 0, 0, 0)) // signCount = 0
      write(AAGUID)
      write(byteArrayOf(((credIdBytes.size ushr 8) and 0xff).toByte(), (credIdBytes.size and 0xff).toByte()))
      write(credIdBytes)
      write(cosePub)
    }
    val authData = authDataOut.toByteArray()

    // Canonical RFC 8949 CBOR: "fmt", "attStmt", "authData"
    val attOut = ByteArrayOutputStream().apply {
      write(0xa3)
      write(cborText("fmt"))
      write(cborText("none"))
      write(cborText("attStmt"))
      write(0xa0)
      write(cborText("authData"))
      write(cborBytes(authData))
    }
    val attestationObject = attOut.toByteArray()

    val clientDataJsonBytes = if (providedClientDataHash != null) {
      // Verified privileged browsers supply clientDataHash and assemble their own clientDataJSON
      "{}".toByteArray(StandardCharsets.UTF_8)
    } else {
      JSONObject().apply {
        put("type", "webauthn.create")
        put("challenge", challenge)
        put("origin", verifiedCaller.origin)
        put("crossOrigin", false)
      }.toString().toByteArray(StandardCharsets.UTF_8)
    }

    val spkiBytes = ecPub.encoded
    val pkcs8Bytes = keyPair.private.encoded
    val itemId = UUID.randomUUID().toString().lowercase()
    val nowMs = System.currentTimeMillis()

    val responseJson = JSONObject().apply {
      put("id", credIdB64)
      put("rawId", credIdB64)
      put("type", "public-key")
      put("authenticatorAttachment", "platform")
      put(
        "response",
        JSONObject().apply {
          put("clientDataJSON", b64UrlEncode(clientDataJsonBytes))
          put("attestationObject", b64UrlEncode(attestationObject))
          put("authenticatorData", b64UrlEncode(authData))
          put("publicKey", b64UrlEncode(spkiBytes))
          put("publicKeyAlgorithm", -7)
          put("transports", JSONArray().put("internal").put("hybrid"))
        },
      )
      put("clientExtensionResults", JSONObject())
    }.toString()

    val stored = PassLumaPasskeyStore.StoredPasskey(
      itemId = itemId,
      title = rpName,
      rpId = rpId,
      rpName = rpName,
      userName = userName,
      userDisplayName = userDisplayName,
      credentialId = credIdB64,
      userHandle = userHandle,
      privateKeyPkcs8 = b64UrlEncode(pkcs8Bytes),
      publicKeySpki = b64UrlEncode(spkiBytes),
      createdAt = nowMs,
    )
    pkcs8Bytes.fill(0)
    return RegistrationResult(responseJson, stored)
  }

  fun signAssertion(
    requestJson: String,
    verifiedCaller: PassLumaCallingAppVerifier.VerifiedCaller,
    providedClientDataHash: ByteArray?,
    metadata: PassLumaPasskeyStore.PasskeyMetadata,
    privateKeyPkcs8: String,
  ): String {
    if (providedClientDataHash != null && !verifiedCaller.isPrivilegedBrowser) {
      throw SecurityException("Unprivileged caller cannot supply clientDataHash")
    }
    val rpId = verifiedCaller.rpId
    if (metadata.rpId != rpId) {
      throw SecurityException("Passkey rpId mismatch")
    }
    val req = JSONObject(requestJson)
    val challenge = req.getString("challenge")

    val clientDataJsonBytes: ByteArray
    val clientDataHash: ByteArray
    if (providedClientDataHash != null) {
      clientDataJsonBytes = "{}".toByteArray(StandardCharsets.UTF_8)
      clientDataHash = providedClientDataHash
    } else {
      clientDataJsonBytes = JSONObject().apply {
        put("type", "webauthn.get")
        put("challenge", challenge)
        put("origin", verifiedCaller.origin)
        put("crossOrigin", false)
      }.toString().toByteArray(StandardCharsets.UTF_8)
      clientDataHash = sha256(clientDataJsonBytes)
    }

    val rpHash = sha256(rpId.toByteArray(StandardCharsets.UTF_8))
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
    // Only called after hardware-backed BiometricPrompt.CryptoObject verification succeeds.
    val authData = ByteArrayOutputStream().apply {
      write(rpHash)
      write(0x1D)
      write(byteArrayOf(0, 0, 0, 0)) // signCount = 0
    }.toByteArray()

    val payload = ByteArray(authData.size + clientDataHash.size)
    System.arraycopy(authData, 0, payload, 0, authData.size)
    System.arraycopy(clientDataHash, 0, payload, authData.size, clientDataHash.size)

    val pkcs8Bytes = b64UrlDecode(privateKeyPkcs8)
    val sigBytes = try {
      val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
      Signature.getInstance("SHA256withECDSA").run {
        initSign(privateKey)
        update(payload)
        sign()
      }
    } finally {
      pkcs8Bytes.fill(0)
    }

    return JSONObject().apply {
      put("id", metadata.credentialId)
      put("rawId", metadata.credentialId)
      put("type", "public-key")
      put("authenticatorAttachment", "platform")
      put(
        "response",
        JSONObject().apply {
          put("clientDataJSON", b64UrlEncode(clientDataJsonBytes))
          put("authenticatorData", b64UrlEncode(authData))
          put("signature", b64UrlEncode(sigBytes))
          if (metadata.userHandle.isNotEmpty()) {
            put("userHandle", metadata.userHandle)
          }
        },
      )
      put("clientExtensionResults", JSONObject())
    }.toString()
  }
}

/**
 * Android 14+ (API 34+) Credential Manager Provider Service for PassLuma native Passkeys.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PassLumaCredentialProviderService : CredentialProviderService() {
  companion object {
    private const val TAG = "PassLumaCredService"
    private val requestCodeSeq = AtomicInteger(40000)
    private val verifyExecutor = Executors.newCachedThreadPool()
  }

  override fun onBeginCreateCredentialRequest(
    request: BeginCreateCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
  ) {
    if (request !is BeginCreatePublicKeyCredentialRequest) {
      callback.onError(CreateCredentialUnknownException("Unsupported credential type"))
      return
    }
    verifyExecutor.execute {
      if (cancellationSignal.isCanceled) return@execute
      try {
        val reqJson = JSONObject(request.requestJson)
        val rpObj = reqJson.optJSONObject("rp")
        val rpId = rpObj?.optString("id")?.ifBlank { rpObj.optString("name") }?.trim()?.lowercase().orEmpty()
        val verified = PassLumaCallingAppVerifier.verifyCallerForRpId(
          callingAppInfo = request.callingAppInfo,
          rawRpId = rpId,
          providedClientDataHash = request.clientDataHash,
        )
        if (verified == null) {
          callback.onError(CreateCredentialUnknownException("Caller origin verification failed for $rpId"))
          return@execute
        }

        val rpLabel = rpObj?.optString("name")?.ifBlank { verified.rpId } ?: verified.rpId
        val intent = Intent(applicationContext, PassLumaPasskeyActivity::class.java).apply {
          action = PassLumaPasskeyActivity.ACTION_CREATE_PASSKEY
        }
        val pendingIntent = PendingIntent.getActivity(
          applicationContext,
          requestCodeSeq.incrementAndGet(),
          intent,
          PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val createEntry = CreateEntry.Builder(
          accountName = "PassLuma Vault",
          pendingIntent = pendingIntent,
        )
          .setDescription("Save passkey for $rpLabel in PassLuma")
          .build()

        callback.onResult(
          BeginCreateCredentialResponse.Builder()
            .addCreateEntry(createEntry)
            .build(),
        )
      } catch (e: Exception) {
        Log.w(TAG, "onBeginCreateCredentialRequest failed: ${e.message}")
        callback.onError(CreateCredentialUnknownException(e.message))
      }
    }
  }

  override fun onBeginGetCredentialRequest(
    request: BeginGetCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
  ) {
    verifyExecutor.execute {
      if (cancellationSignal.isCanceled) return@execute
      val builder = BeginGetCredentialResponse.Builder()
      var count = 0

      for (option in request.beginGetCredentialOptions) {
        if (option !is BeginGetPublicKeyCredentialOption) continue
        try {
          val reqJson = JSONObject(option.requestJson)
          val rpId = reqJson.optString("rpId").trim().lowercase()
          // SEC-6: Verify calling browser signature / Digital Asset Links BEFORE
          // enumerating any passkeys so malicious apps cannot probe usernames/rpIds.
          val verified = PassLumaCallingAppVerifier.verifyCallerForRpId(
            callingAppInfo = request.callingAppInfo,
            rawRpId = rpId,
            providedClientDataHash = option.clientDataHash,
          ) ?: continue

          val allowIds = HashSet<String>()
          val allowArr = reqJson.optJSONArray("allowCredentials")
          if (allowArr != null) {
            for (i in 0 until allowArr.length()) {
              val id = allowArr.optJSONObject(i)?.optString("id")?.trim()
              if (!id.isNullOrEmpty()) allowIds.add(id)
            }
          }
          // Reads non-secret metadata only; private keys remain locked behind BiometricPrompt.CryptoObject.
          val matches = PassLumaPasskeyStore.findMatchingMetadata(
            applicationContext,
            verified.rpId,
            allowIds,
          )
          for (pk in matches) {
            val intent = Intent(applicationContext, PassLumaPasskeyActivity::class.java).apply {
              action = PassLumaPasskeyActivity.ACTION_GET_PASSKEY
              putExtra(PassLumaPasskeyActivity.EXTRA_ITEM_ID, pk.itemId)
            }
            val pendingIntent = PendingIntent.getActivity(
              applicationContext,
              requestCodeSeq.incrementAndGet(),
              intent,
              PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val entry = PublicKeyCredentialEntry.Builder(
              context = applicationContext,
              username = pk.userName,
              pendingIntent = pendingIntent,
              beginGetPublicKeyCredentialOption = option,
            )
              .setDisplayName(pk.userDisplayName)
              .build()
            builder.addCredentialEntry(entry)
            count++
          }
        } catch (e: Exception) {
          Log.w(TAG, "Failed parsing get option: ${e.message}")
        }
      }

      if (count == 0) {
        callback.onError(NoCredentialException("No matching PassLuma passkeys"))
        return@execute
      }
      callback.onResult(builder.build())
    }
  }

  override fun onClearCredentialStateRequest(
    request: ProviderClearCredentialStateRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<Void?, androidx.credentials.exceptions.ClearCredentialException>,
  ) {
    callback.onResult(null)
  }
}

/**
 * Biometric confirmation activity launched by Android Credential Manager PendingIntents
 * to complete native passkey creation and sign-in without opening the main PassLuma UI.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PassLumaPasskeyActivity : FragmentActivity() {
  companion object {
    const val ACTION_CREATE_PASSKEY = "com.passluma.app.action.CREATE_PASSKEY"
    const val ACTION_GET_PASSKEY = "com.passluma.app.action.GET_PASSKEY"
    const val EXTRA_ITEM_ID = "passluma_passkey_item_id"
    private val verifyExecutor = Executors.newCachedThreadPool()
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    when (intent?.action) {
      ACTION_CREATE_PASSKEY -> handleCreatePasskey()
      ACTION_GET_PASSKEY -> handleGetPasskey()
      else -> {
        setResult(Activity.RESULT_CANCELED)
        finish()
      }
    }
  }

  private fun authenticateUser(
    title: String,
    subtitle: String,
    cryptoObject: BiometricPrompt.CryptoObject? = null,
    onAuthenticated: (BiometricPrompt.AuthenticationResult) -> Unit,
    onCanceled: (String) -> Unit,
  ) {
    val authenticators =
      BiometricManager.Authenticators.BIOMETRIC_STRONG or
        BiometricManager.Authenticators.DEVICE_CREDENTIAL
    val canAuth = BiometricManager.from(this).canAuthenticate(authenticators)
    if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
      // SEC-6: Fail closed when no screen lock/biometrics are enrolled; never silently
      // bypass verification or assert WebAuthn UV=1 without real user verification.
      onCanceled("Set up a device screen lock or biometrics to use PassLuma passkeys.")
      return
    }

    val prompt = BiometricPrompt(
      this,
      ContextCompat.getMainExecutor(this),
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          onAuthenticated(result)
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          onCanceled(errString.toString())
        }
      },
    )
    val info = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setSubtitle(subtitle)
      .setAllowedAuthenticators(authenticators)
      .build()
    if (cryptoObject != null) {
      prompt.authenticate(info, cryptoObject)
    } else {
      prompt.authenticate(info)
    }
  }

  private fun handleCreatePasskey() {
    val providerReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
    val createReq = providerReq?.callingRequest as? CreatePublicKeyCredentialRequest
    if (providerReq == null || createReq == null) {
      finishCreateError(CreateCredentialUnknownException("Invalid passkey registration request"))
      return
    }

    val (rpId, rpLabel) = try {
      val rp = JSONObject(createReq.requestJson).optJSONObject("rp")
      val id = rp?.optString("id")?.ifBlank { rp.optString("name") }?.trim()?.lowercase().orEmpty()
      val label = rp?.optString("name")?.ifBlank { id } ?: "this site"
      Pair(id, label)
    } catch (_: Exception) {
      Pair("", "this site")
    }

    verifyExecutor.execute {
      val verified = PassLumaCallingAppVerifier.verifyCallerForRpId(
        callingAppInfo = providerReq.callingAppInfo,
        rawRpId = rpId,
        providedClientDataHash = createReq.clientDataHash,
      )
      runOnUiThread {
        if (isFinishing || isDestroyed) return@runOnUiThread
        if (verified == null) {
          finishCreateError(
            CreateCredentialUnknownException("Caller origin verification failed for $rpId"),
          )
          return@runOnUiThread
        }
        authenticateUser(
          title = "Save passkey in PassLuma",
          subtitle = "Verify to create a passkey for $rpLabel",
          onAuthenticated = {
            try {
              val created = PassLumaWebAuthnCrypto.createPasskey(
                requestJson = createReq.requestJson,
                verifiedCaller = verified,
                providedClientDataHash = createReq.clientDataHash,
              )
              PassLumaPasskeyStore.recordCreatedPasskey(applicationContext, created.storedPasskey)
              val resultData = Intent()
              PendingIntentHandler.setCreateCredentialResponse(
                resultData,
                CreatePublicKeyCredentialResponse(created.responseJson),
              )
              setResult(Activity.RESULT_OK, resultData)
              finish()
            } catch (e: Exception) {
              finishCreateError(
                CreateCredentialUnknownException(e.message ?: "Passkey creation failed"),
              )
            }
          },
          onCanceled = { msg ->
            finishCreateError(CreateCredentialCancellationException(msg))
          },
        )
      }
    }
  }

  private fun handleGetPasskey() {
    val providerReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
    val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
    val option = providerReq?.credentialOptions
      ?.filterIsInstance<GetPublicKeyCredentialOption>()
      ?.firstOrNull()
    if (providerReq == null || option == null || itemId.isNullOrBlank()) {
      finishGetError(GetCredentialUnknownException("Invalid passkey sign-in request"))
      return
    }
    val metadata = PassLumaPasskeyStore.findMetadataById(applicationContext, itemId)
    if (metadata == null) {
      finishGetError(NoCredentialException("Passkey not found in PassLuma"))
      return
    }
    val requestedRpId = try {
      JSONObject(option.requestJson).optString("rpId").ifBlank { metadata.rpId }.trim().lowercase()
    } catch (_: Exception) {
      ""
    }
    if (requestedRpId != metadata.rpId) {
      finishGetError(GetCredentialUnknownException("Passkey relying party mismatch"))
      return
    }

    verifyExecutor.execute {
      val verified = PassLumaCallingAppVerifier.verifyCallerForRpId(
        callingAppInfo = providerReq.callingAppInfo,
        rawRpId = requestedRpId,
        providedClientDataHash = option.clientDataHash,
      )
      runOnUiThread {
        if (isFinishing || isDestroyed) return@runOnUiThread
        if (verified == null) {
          finishGetError(
            GetCredentialUnknownException("Caller origin verification failed for $requestedRpId"),
          )
          return@runOnUiThread
        }
        val decryptCipher = PassLumaPasskeyStore.initSecretDecryptCipher(applicationContext)
        if (decryptCipher == null) {
          finishGetError(
            GetCredentialUnknownException("Set up a device screen lock or biometrics to use PassLuma passkeys."),
          )
          return@runOnUiThread
        }
        authenticateUser(
          title = "Sign in with PassLuma",
          subtitle = "${metadata.userName} · ${metadata.rpName}",
          cryptoObject = BiometricPrompt.CryptoObject(decryptCipher),
          onAuthenticated = { result ->
            try {
              val authedCipher = result.cryptoObject?.cipher
                ?: throw SecurityException("Missing authenticated Keystore cipher")
              val pkcs8 = PassLumaPasskeyStore.decryptPrivateKey(
                applicationContext,
                metadata.itemId,
                authedCipher,
              ) ?: throw SecurityException("Unable to unlock passkey private key")
              val assertionJson = PassLumaWebAuthnCrypto.signAssertion(
                requestJson = option.requestJson,
                verifiedCaller = verified,
                providedClientDataHash = option.clientDataHash,
                metadata = metadata,
                privateKeyPkcs8 = pkcs8,
              )
              val resultData = Intent()
              PendingIntentHandler.setGetCredentialResponse(
                resultData,
                GetCredentialResponse(PublicKeyCredential(assertionJson)),
              )
              setResult(Activity.RESULT_OK, resultData)
              finish()
            } catch (e: Exception) {
              finishGetError(
                GetCredentialUnknownException(e.message ?: "Passkey sign-in failed"),
              )
            }
          },
          onCanceled = { msg ->
            finishGetError(GetCredentialCancellationException(msg))
          },
        )
      }
    }
  }

  private fun finishCreateError(err: CreateCredentialException) {
    val resultData = Intent()
    PendingIntentHandler.setCreateCredentialException(resultData, err)
    setResult(Activity.RESULT_OK, resultData)
    finish()
  }

  private fun finishGetError(err: GetCredentialException) {
    val resultData = Intent()
    PendingIntentHandler.setGetCredentialException(resultData, err)
    setResult(Activity.RESULT_OK, resultData)
    finish()
  }
}
