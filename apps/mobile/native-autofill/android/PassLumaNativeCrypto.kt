package com.passluma.app.autofill

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

/**
 * Hardware-accelerated native AES-256-GCM vault record encryption/decryption matching
 * `@passluma/crypto` byte-for-byte, RFC 6238 TOTP generation, sensitive clipboard handling,
 * and Android Hardware Keystore RSA-OAEP biometric key wrapping (`D-03`).
 */
object PassLumaNativeCrypto {
  private const val TAG = "PassLumaCrypto"
  private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
  private const val RSA_ALIAS = "passluma_autofill_bio_rsa_v1"
  private const val DPOP_EC_ALIAS = "passluma_dpop_device_ec_p256_v1"
  private const val PREFS_NAME = "passluma_autofill_vault_v1"
  private const val KEY_WRAPPED = "wrapped_vault_key"
  private const val KEY_ISSUER = "issuer"
  private const val KEY_SUBJECT = "subject"
  private const val KEY_VAULT_ID = "vault_id"
  private const val KEY_AUTOLOCK_MS = "autolock_ms"
  private const val DEFAULT_AUTOLOCK_MS = 15L * 60L * 1000L // Default: 15 minutes
  private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

  private val mainHandler = Handler(Looper.getMainLooper())
  private var pendingClearRunnable: Runnable? = null

  private val OAEP_SPEC = OAEPParameterSpec(
    "SHA-256",
    "MGF1",
    MGF1ParameterSpec.SHA1,
    PSource.PSpecified.DEFAULT,
  )

  data class AutofillVaultContext(
    val issuer: String,
    val subject: String,
    val vaultId: String,
  )

  data class DecryptedLogin(
    val title: String,
    val username: String,
    val password: String,
    val totp: String? = null,
  )

  data class DecryptedCard(
    val itemId: String,
    val title: String,
    val cardholderName: String,
    val cardNumber: String,
    val expirationMonth: Int,
    val expirationYear: Int,
  )

  data class DecryptedProfile(
    val itemId: String,
    val title: String,
    val fullName: String,
    val email: String,
    val phone: String,
    val street: String,
    val city: String,
    val state: String,
    val postalCode: String,
    val country: String,
  )

  fun decodeBase64Url(input: String): ByteArray {
    return Base64.decode(input, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
  }

  fun encodeBase64Url(bytes: ByteArray): String {
    return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
  }

  private fun jsonEscape(value: String): String {
    val sb = StringBuilder(value.length + 2)
    sb.append('"')
    for (ch in value) {
      when (ch) {
        '"' -> sb.append("\\\"")
        '\\' -> sb.append("\\\\")
        '\b' -> sb.append("\\b")
        '\u000C' -> sb.append("\\f")
        '\n' -> sb.append("\\n")
        '\r' -> sb.append("\\r")
        '\t' -> sb.append("\\t")
        else -> if (ch.code < 0x20) {
          sb.append(String.format("\\u%04x", ch.code))
        } else {
          sb.append(ch)
        }
      }
    }
    sb.append('"')
    return sb.toString()
  }

  /**
   * Produces the exact UTF-8 bytes of `JSON.stringify(["passluma-vault-record",1,issuer,subject,vaultId,itemId,keyVersion,clientRevision])`
   * without escaping forward slashes (matching JS `recordAad` in `@passluma/crypto`).
   */
  fun buildRecordAad(
    issuer: String,
    subject: String,
    vaultId: String,
    itemId: String,
    keyVersion: Int,
    clientRevision: Int,
  ): ByteArray {
    val json = StringBuilder(160)
      .append("[\"passluma-vault-record\",1,")
      .append(jsonEscape(issuer)).append(',')
      .append(jsonEscape(subject)).append(',')
      .append(jsonEscape(vaultId)).append(',')
      .append(jsonEscape(itemId)).append(',')
      .append(keyVersion).append(',')
      .append(clientRevision).append(']')
      .toString()
    return json.toByteArray(StandardCharsets.UTF_8)
  }

  fun decryptEnvelopeToJsonString(
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
    itemId: String,
    keyVersion: Int,
    clientRevision: Int,
    envelopeJson: String,
  ): String? {
    val env = JSONObject(envelopeJson)
    if (env.optInt("version", 0) != 1) return null
    val nonce = decodeBase64Url(env.getString("nonce"))
    val ciphertext = decodeBase64Url(env.getString("ciphertext"))
    if (nonce.size != 12) return null

    val aad = buildRecordAad(issuer, subject, vaultId, itemId, keyVersion, clientRevision)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(
      Cipher.DECRYPT_MODE,
      SecretKeySpec(rawVaultKey, "AES"),
      GCMParameterSpec(128, nonce),
    )
    cipher.updateAAD(aad)
    val plainBytes = cipher.doFinal(ciphertext)
    return try {
      String(plainBytes, StandardCharsets.UTF_8)
    } finally {
      plainBytes.fill(0)
    }
  }

  /**
   * Copies sensitive text with Android 13+ `EXTRA_IS_SENSITIVE` masking (F-16) and
   * schedules automatic clearing if the clipboard still holds the copied secret.
   */
  fun copySensitiveToClipboard(context: Context, secret: String, clearAfterMs: Long) {
    mainHandler.post {
      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@post
      val clip = ClipData.newPlainText("PassLuma", secret)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
          putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
      }
      cm.setPrimaryClip(clip)

      pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
      pendingClearRunnable = null
      if (clearAfterMs > 0L && secret.isNotEmpty()) {
        val clearTask = Runnable {
          pendingClearRunnable = null
          try {
            val current = cm.primaryClip?.getItemAt(0)?.text?.toString()
            if (current == secret) {
              if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
              } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
              }
            }
          } catch (_: Exception) {
            // Ignore background clipboard restrictions
          }
        }
        pendingClearRunnable = clearTask
        mainHandler.postDelayed(clearTask, clearAfterMs)
      }
    }
  }

  /**
   * RFC 6238 TOTP generator supporting raw Base32 secrets and `otpauth://totp/...` URIs.
   */
  fun generateTotpCode(secretOrUri: String): String? {
    val trimmed = secretOrUri.trim()
    if (trimmed.isEmpty()) return null
    var rawSecret = trimmed
    var algorithm = "HmacSHA1"
    var digits = 6
    var period = 30L

    if (trimmed.lowercase().startsWith("otpauth://")) {
      try {
        val uri = Uri.parse(trimmed)
        rawSecret = uri.getQueryParameter("secret") ?: return null
        algorithm = when (uri.getQueryParameter("algorithm")?.uppercase()) {
          "SHA256" -> "HmacSHA256"
          "SHA512" -> "HmacSHA512"
          else -> "HmacSHA1"
        }
        digits = uri.getQueryParameter("digits")?.toIntOrNull()?.coerceIn(6, 8) ?: 6
        period = uri.getQueryParameter("period")?.toLongOrNull()?.coerceAtLeast(1L) ?: 30L
      } catch (_: Exception) {
        return null
      }
    }

    val keyBytes = decodeBase32(rawSecret) ?: return null
    return try {
      val counter = (System.currentTimeMillis() / 1000L) / period
      val msg = ByteBuffer.allocate(8).putLong(counter).array()
      val mac = Mac.getInstance(algorithm)
      mac.init(SecretKeySpec(keyBytes, algorithm))
      val hash = mac.doFinal(msg)
      val offset = hash[hash.lastIndex].toInt() and 0x0F
      val binary =
        ((hash[offset].toInt() and 0x7F) shl 24) or
        ((hash[offset + 1].toInt() and 0xFF) shl 16) or
        ((hash[offset + 2].toInt() and 0xFF) shl 8) or
        (hash[offset + 3].toInt() and 0xFF)
      val mod = 10.0.pow(digits).toInt()
      (binary % mod).toString().padStart(digits, '0')
    } catch (_: Exception) {
      null
    } finally {
      keyBytes.fill(0)
    }
  }

  private fun decodeBase32(input: String): ByteArray? {
    val clean = input.uppercase().replace("=", "").replace(" ", "").replace("-", "")
    if (clean.isEmpty()) return null
    val out = ByteArray((clean.length * 5) / 8)
    var buffer = 0
    var bitsLeft = 0
    var outIdx = 0
    for (ch in clean) {
      val val5 = when (ch) {
        in 'A'..'Z' -> ch - 'A'
        in '2'..'7' -> (ch - '2') + 26
        else -> return null
      }
      buffer = (buffer shl 5) or val5
      bitsLeft += 5
      if (bitsLeft >= 8) {
        bitsLeft -= 8
        if (outIdx < out.size) {
          out[outIdx++] = ((buffer shr bitsLeft) and 0xFF).toByte()
        }
      }
    }
    return if (outIdx == 0) null else out.copyOf(outIdx)
  }

  /**
   * Decrypts a single login row directly from SQLite in <1ms for zero-redirect Autofill.
   */
  fun readAndDecryptSingleLogin(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
    itemId: String,
  ): DecryptedLogin? {
    val dbFile = File(context.filesDir, "SQLite/passluma-vault.db")
    if (!dbFile.exists()) return null
    val db = SQLiteDatabase.openDatabase(dbFile.path, null, SQLiteDatabase.OPEN_READONLY)
    return db.use { database ->
      database.rawQuery(
        """
        SELECT key_version, client_revision, envelope_json
        FROM vault_items
        WHERE item_id = ? AND vault_id = ? AND is_fence = 0 AND deleted_at IS NULL
        LIMIT 1
        """.trimIndent(),
        arrayOf(itemId, vaultId),
      ).use { cursor ->
        if (!cursor.moveToFirst()) return@use null
        val keyVersion = cursor.getInt(0)
        val clientRevision = cursor.getInt(1)
        val envelopeJson = cursor.getString(2)
        val plainJson = decryptEnvelopeToJsonString(
          rawVaultKey,
          issuer,
          subject,
          vaultId,
          itemId,
          keyVersion,
          clientRevision,
          envelopeJson,
        ) ?: return@use null
        val obj = JSONObject(plainJson)
        if (obj.optInt("schema", 0) != 1) return@use null
        val username = obj.optString("username", "").ifEmpty { obj.optString("email", "") }
        val password = obj.optString("password", "")
        val title = obj.optString("title", "")
        val totp = obj.optString("totp", "").ifEmpty { null }
        DecryptedLogin(title = title, username = username, password = password, totp = totp)
      }
    }
  }

  /**
   * Decrypts non-trashed PAYMENT_CARD items in RAM for checkout autofill (strictly NO CVV/PIN).
   */
  fun readAndDecryptPaymentCards(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
  ): List<DecryptedCard> {
    val dbFile = File(context.filesDir, "SQLite/passluma-vault.db")
    if (!dbFile.exists()) return emptyList()
    val results = mutableListOf<DecryptedCard>()
    val db = SQLiteDatabase.openDatabase(dbFile.path, null, SQLiteDatabase.OPEN_READONLY)
    val secretKey = SecretKeySpec(rawVaultKey, "AES")
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    db.use { database ->
      database.rawQuery(
        """
        SELECT item_id, key_version, client_revision, envelope_json
        FROM vault_items
        WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL
        """.trimIndent(),
        arrayOf(vaultId),
      ).use { cursor ->
        while (cursor.moveToNext()) {
          try {
            val itemId = cursor.getString(0)
            val keyVersion = cursor.getInt(1)
            val clientRevision = cursor.getInt(2)
            val env = JSONObject(cursor.getString(3))
            if (env.optInt("version", 0) != 1) continue
            val nonce = decodeBase64Url(env.getString("nonce"))
            val ct = decodeBase64Url(env.getString("ciphertext"))
            if (nonce.size != 12) continue
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, nonce))
            cipher.updateAAD(buildRecordAad(issuer, subject, vaultId, itemId, keyVersion, clientRevision))
            val plainBytes = cipher.doFinal(ct)
            val plainJson = try {
              String(plainBytes, StandardCharsets.UTF_8)
            } finally {
              plainBytes.fill(0)
            }
            if (!plainJson.contains("\"PAYMENT_CARD\"")) continue
            val obj = JSONObject(plainJson)
            if (obj.optString("type") != "PAYMENT_CARD") continue
            if (obj.optString("trashedAt", "").isNotEmpty()) continue
            val num = obj.optString("cardNumber", "").replace(" ", "")
            if (num.isEmpty()) continue
            results.add(
              DecryptedCard(
                itemId = itemId,
                title = obj.optString("title", "Payment card"),
                cardholderName = obj.optString("cardholderName", ""),
                cardNumber = num,
                expirationMonth = obj.optInt("expirationMonth", 12),
                expirationYear = obj.optInt("expirationYear", 2029),
              ),
            )
            if (results.size >= 5) break
          } catch (_: Exception) {
            // Skip
          }
        }
      }
    }
    return results
  }

  /**
   * Decrypts non-trashed PERSONAL_IDENTITY and ADDRESS items in RAM for form autofill.
   */
  fun readAndDecryptPersonalProfiles(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
  ): List<DecryptedProfile> {
    val dbFile = File(context.filesDir, "SQLite/passluma-vault.db")
    if (!dbFile.exists()) return emptyList()
    val results = mutableListOf<DecryptedProfile>()
    val db = SQLiteDatabase.openDatabase(dbFile.path, null, SQLiteDatabase.OPEN_READONLY)
    val secretKey = SecretKeySpec(rawVaultKey, "AES")
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    db.use { database ->
      database.rawQuery(
        """
        SELECT item_id, key_version, client_revision, envelope_json
        FROM vault_items
        WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL
        """.trimIndent(),
        arrayOf(vaultId),
      ).use { cursor ->
        while (cursor.moveToNext()) {
          try {
            val itemId = cursor.getString(0)
            val keyVersion = cursor.getInt(1)
            val clientRevision = cursor.getInt(2)
            val env = JSONObject(cursor.getString(3))
            if (env.optInt("version", 0) != 1) continue
            val nonce = decodeBase64Url(env.getString("nonce"))
            val ct = decodeBase64Url(env.getString("ciphertext"))
            if (nonce.size != 12) continue
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, nonce))
            cipher.updateAAD(buildRecordAad(issuer, subject, vaultId, itemId, keyVersion, clientRevision))
            val plainBytes = cipher.doFinal(ct)
            val plainJson = try {
              String(plainBytes, StandardCharsets.UTF_8)
            } finally {
              plainBytes.fill(0)
            }
            if (!plainJson.contains("\"PERSONAL_IDENTITY\"") && !plainJson.contains("\"ADDRESS\"")) continue
            val obj = JSONObject(plainJson)
            val type = obj.optString("type")
            if (obj.optString("trashedAt", "").isNotEmpty()) continue
            if (type == "PERSONAL_IDENTITY") {
              val fullName = listOf(
                obj.optString("firstName", ""),
                obj.optString("middleName", ""),
                obj.optString("lastName", ""),
              ).filter { it.isNotBlank() }.joinToString(" ")
              val email = obj.optJSONArray("emails")?.optString(0) ?: ""
              val phone = obj.optJSONArray("phones")?.optString(0) ?: ""
              results.add(
                DecryptedProfile(
                  itemId = itemId,
                  title = obj.optString("title", fullName.ifEmpty { "Personal info" }),
                  fullName = fullName,
                  email = email,
                  phone = phone,
                  street = obj.optString("residentialAddress", ""),
                  city = obj.optString("city", ""),
                  state = obj.optString("state", ""),
                  postalCode = obj.optString("postalCode", ""),
                  country = obj.optString("country", ""),
                ),
              )
            } else if (type == "ADDRESS") {
              val street = listOf(
                obj.optString("streetLine1", ""),
                obj.optString("streetLine2", ""),
              ).filter { it.isNotBlank() }.joinToString(", ")
              results.add(
                DecryptedProfile(
                  itemId = itemId,
                  title = obj.optString("title", "Address"),
                  fullName = obj.optString("recipientName", ""),
                  email = "",
                  phone = obj.optString("phone", ""),
                  street = street,
                  city = obj.optString("city", ""),
                  state = obj.optString("state", ""),
                  postalCode = obj.optString("postalCode", ""),
                  country = obj.optString("country", ""),
                ),
              )
            }
            if (results.size >= 5) break
          } catch (_: Exception) {
            // Skip
          }
        }
      }
    }
    return results
  }

  /**
   * Encrypts a newly submitted browser login with AES-256-GCM + exact `recordAad`, persists it
   * into `vault_items` + `pending_mutations` in SQLite (INV-06), and appends to `autofill-index.json`.
   */
  fun encryptAndQueueNewLogin(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
    domain: String,
    username: String,
    password: String,
  ): Boolean {
    val dbFile = File(context.filesDir, "SQLite/passluma-vault.db")
    if (!dbFile.exists()) return false
    val db = SQLiteDatabase.openDatabase(dbFile.path, null, SQLiteDatabase.OPEN_READWRITE)
    return try {
      var keyVersion = 1
      db.rawQuery(
        "SELECT key_version FROM vault_meta WHERE vault_id = ? LIMIT 1",
        arrayOf(vaultId),
      ).use { c ->
        if (c.moveToFirst()) keyVersion = c.getInt(0).coerceAtLeast(1)
      }

      val nowMs = System.currentTimeMillis()
      val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
      }.format(Date(nowMs))

      val itemId = UUID.randomUUID().toString()
      val mutationId = UUID.randomUUID().toString()
      val url = "https://$domain"
      val plaintextObj = JSONObject().apply {
        put("schema", 1)
        put("title", domain)
        put("url", url)
        put("username", username)
        if (username.contains("@")) put("email", username)
        put("password", password)
        put("notes", "")
        put("favorite", false)
        put("custom", JSONArray())
        put("createdAt", iso)
        put("updatedAt", iso)
      }
      val plainBytes = plaintextObj.toString().toByteArray(StandardCharsets.UTF_8)
      val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
      val aad = buildRecordAad(issuer, subject, vaultId, itemId, keyVersion, 1)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(rawVaultKey, "AES"), GCMParameterSpec(128, nonce))
      cipher.updateAAD(aad)
      val ciphertext = try {
        cipher.doFinal(plainBytes)
      } finally {
        plainBytes.fill(0)
      }

      val envelopeObj = JSONObject().apply {
        put("version", 1)
        put("nonce", encodeBase64Url(nonce))
        put("ciphertext", encodeBase64Url(ciphertext))
      }
      val envelopeJson = envelopeObj.toString()
      val submittedAt = nowMs / 1000L
      val mutationObj = JSONObject().apply {
        put("kind", "upsert")
        put("vaultId", vaultId)
        put("keyVersion", keyVersion)
        put("itemId", itemId)
        put("mutationId", mutationId)
        put("expectedRevision", 0)
        put("clientRevision", 1)
        put("envelope", envelopeObj)
        put("requiredReaderVersion", 1)
        put("submittedAt", submittedAt)
      }

      db.beginTransaction()
      try {
        val itemVals = ContentValues().apply {
          put("item_id", itemId)
          put("vault_id", vaultId)
          put("key_version", keyVersion)
          put("revision", 1)
          put("sequence", 0)
          put("client_revision", 1)
          put("envelope_json", envelopeJson)
          putNull("deleted_at")
          put("is_fence", 0)
        }
        db.insertWithOnConflict("vault_items", null, itemVals, SQLiteDatabase.CONFLICT_REPLACE)

        val mutVals = ContentValues().apply {
          put("mutation_id", mutationId)
          put("item_id", itemId)
          put("vault_id", vaultId)
          put("key_version", keyVersion)
          put("kind", "upsert")
          put("expected_revision", 0)
          put("payload_json", mutationObj.toString())
          put("submitted_at", submittedAt)
          put("created_at", nowMs)
        }
        db.insertWithOnConflict("pending_mutations", null, mutVals, SQLiteDatabase.CONFLICT_REPLACE)
        db.setTransactionSuccessful()
      } finally {
        db.endTransaction()
      }

      // Immediately append non-secret entry to autofill-index.json
      try {
        val indexFile = File(context.filesDir, "autofill-index.json")
        val arr = if (indexFile.exists()) JSONArray(indexFile.readText()) else JSONArray()
        arr.put(
          JSONObject().apply {
            put("itemId", itemId)
            put("title", domain)
            put("username", username)
            put("hosts", JSONArray().put(domain.lowercase()))
            put("hasTotp", false)
            put("subdomainOnly", false)
          },
        )
        indexFile.writeText(arr.toString())
      } catch (_: Exception) {
        // Non-fatal; refreshed on next app sync
      }
      true
    } catch (err: Exception) {
      Log.w(TAG, "encryptAndQueueNewLogin failed: ${err.message}")
      false
    } finally {
      db.close()
    }
  }

  /**
   * Bulk-decrypts all active rows in `SQLite/passluma-vault.db` on a background thread
   * using hardware AES-NI/ARMv8 Crypto Extensions (typically ~50ms for 2,600+ items).
   */
  fun readAndDecryptAllEntriesJson(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
  ): String {
    val dbFile = File(context.filesDir, "SQLite/passluma-vault.db")
    if (!dbFile.exists()) return "[]"
    val db = SQLiteDatabase.openDatabase(dbFile.path, null, SQLiteDatabase.OPEN_READONLY)
    val secretKey = SecretKeySpec(rawVaultKey, "AES")
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    val out = StringBuilder(262_144)
    out.append('[')
    var first = true

    db.use { database ->
      database.rawQuery(
        """
        SELECT item_id, key_version, revision, client_revision, envelope_json
        FROM vault_items
        WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL
        """.trimIndent(),
        arrayOf(vaultId),
      ).use { cursor ->
        while (cursor.moveToNext()) {
          val itemId = cursor.getString(0)
          val keyVersion = cursor.getInt(1)
          val revision = cursor.getInt(2)
          val clientRevision = cursor.getInt(3)
          val envelopeJson = cursor.getString(4)
          try {
            val env = JSONObject(envelopeJson)
            if (env.optInt("version", 0) != 1) continue
            val nonce = decodeBase64Url(env.getString("nonce"))
            val ciphertext = decodeBase64Url(env.getString("ciphertext"))
            if (nonce.size != 12) continue

            val aad = buildRecordAad(issuer, subject, vaultId, itemId, keyVersion, clientRevision)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            val plainBytes = cipher.doFinal(ciphertext)
            val plainJson = try {
              String(plainBytes, StandardCharsets.UTF_8)
            } finally {
              plainBytes.fill(0)
            }

            if (plainJson.contains("\"type\":\"VAULT_SETTINGS\"")) {
              continue
            }

            if (!first) out.append(',')
            first = false
            out.append("{\"id\":").append(jsonEscape(itemId))
              .append(",\"revision\":").append(revision)
              .append(",\"item\":").append(plainJson)
              .append('}')
          } catch (_: Exception) {
            // Skip unreadable record without failing the entire vault
          }
        }
      }
    }
    out.append(']')
    return out.toString()
  }

  fun cacheBiometricAutofillKey(
    context: Context,
    rawVaultKey: ByteArray,
    issuer: String,
    subject: String,
    vaultId: String,
  ): Boolean {
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      if (!ks.containsAlias(RSA_ALIAS)) {
        generateBiometricRsaKeyPair()
      }
      val publicKey = ks.getCertificate(RSA_ALIAS)?.publicKey ?: run {
        generateBiometricRsaKeyPair()
        ks.getCertificate(RSA_ALIAS)?.publicKey
      } ?: return false

      val cipher = Cipher.getInstance(RSA_TRANSFORMATION)
      cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SPEC)
      val wrapped = cipher.doFinal(rawVaultKey)

      context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        .edit()
        .putString(KEY_WRAPPED, Base64.encodeToString(wrapped, Base64.NO_WRAP))
        .putString(KEY_ISSUER, issuer)
        .putString(KEY_SUBJECT, subject)
        .putString(KEY_VAULT_ID, vaultId)
        .apply()
      true
    } catch (err: Exception) {
      Log.w(TAG, "cacheBiometricAutofillKey failed: ${err.message}")
      false
    }
  }

  fun hasBiometricAutofillKey(context: Context): Boolean {
    val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    if (prefs.getString(KEY_WRAPPED, null).isNullOrEmpty()) return false
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      ks.containsAlias(RSA_ALIAS)
    } catch (_: Exception) {
      false
    }
  }

  fun getAutofillVaultContext(context: Context): AutofillVaultContext? {
    val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    val issuer = prefs.getString(KEY_ISSUER, null) ?: return null
    val subject = prefs.getString(KEY_SUBJECT, null) ?: return null
    val vaultId = prefs.getString(KEY_VAULT_ID, null) ?: return null
    return AutofillVaultContext(issuer = issuer, subject = subject, vaultId = vaultId)
  }

  fun createBiometricDecryptCipher(context: Context): Cipher? {
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      val privateKey = ks.getKey(RSA_ALIAS, null) ?: return null
      val cipher = Cipher.getInstance(RSA_TRANSFORMATION)
      cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SPEC)
      cipher
    } catch (_: KeyPermanentlyInvalidatedException) {
      clearBiometricAutofillKey(context)
      null
    } catch (err: Exception) {
      Log.w(TAG, "createBiometricDecryptCipher failed: ${err.message}")
      null
    }
  }

  fun unwrapVaultKey(context: Context, authenticatedCipher: Cipher): ByteArray? {
    val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    val wrappedB64 = prefs.getString(KEY_WRAPPED, null) ?: return null
    return try {
      val wrapped = Base64.decode(wrappedB64, Base64.NO_WRAP)
      authenticatedCipher.doFinal(wrapped)
    } catch (err: Exception) {
      Log.w(TAG, "unwrapVaultKey failed: ${err.message}")
      null
    }
  }

  fun clearBiometricAutofillKey(context: Context) {
    PassLumaSessionKeyCache.lock()
    context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .edit()
      .clear()
      .apply()
    try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      if (ks.containsAlias(RSA_ALIAS)) {
        ks.deleteEntry(RSA_ALIAS)
      }
    } catch (_: Exception) {
      // Ignore
    }
  }

  fun getAutoLockTimeoutMs(context: Context): Long {
    return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .getLong(KEY_AUTOLOCK_MS, DEFAULT_AUTOLOCK_MS)
  }

  fun setAutoLockTimeoutMs(context: Context, timeoutMs: Long) {
    context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .edit()
      .putLong(KEY_AUTOLOCK_MS, timeoutMs)
      .apply()
    PassLumaSessionKeyCache.updateTimeout(timeoutMs)
  }

  private fun generateBiometricRsaKeyPair() {
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
    val builder = KeyGenParameterSpec.Builder(
      RSA_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setKeySize(2048)
      .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    }
    kpg.initialize(builder.build())
    kpg.generateKeyPair()
  }

  // --- Hardware-backed non-exportable EC P-256 DPoP Device Key (F-03) ---

  fun hasHardwareDPoPKey(): Boolean {
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      ks.containsAlias(DPOP_EC_ALIAS)
    } catch (_: Exception) {
      false
    }
  }

  fun getOrCreateHardwareDPoPPublicJwk(): Pair<String, String>? {
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      if (!ks.containsAlias(DPOP_EC_ALIAS)) {
        generateHardwareDPoPKeyPair()
      }
      val pub = ks.getCertificate(DPOP_EC_ALIAS)?.publicKey as? ECPublicKey ?: run {
        generateHardwareDPoPKeyPair()
        ks.getCertificate(DPOP_EC_ALIAS)?.publicKey as? ECPublicKey
      } ?: return null

      val x = toUnsigned32Bytes(pub.w.affineX.toByteArray())
      val y = toUnsigned32Bytes(pub.w.affineY.toByteArray())
      encodeBase64Url(x) to encodeBase64Url(y)
    } catch (err: Exception) {
      Log.w(TAG, "getOrCreateHardwareDPoPPublicJwk failed: ${err.message}")
      null
    }
  }

  fun signWithHardwareDPoP(data: ByteArray): ByteArray? {
    return try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      val entry = ks.getEntry(DPOP_EC_ALIAS, null) as? KeyStore.PrivateKeyEntry ?: return null
      val sig = Signature.getInstance("SHA256withECDSA")
      sig.initSign(entry.privateKey)
      sig.update(data)
      derEcdsaToP1363(sig.sign())
    } catch (err: Exception) {
      Log.w(TAG, "signWithHardwareDPoP failed: ${err.message}")
      null
    }
  }

  fun deleteHardwareDPoPKey() {
    try {
      val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      if (ks.containsAlias(DPOP_EC_ALIAS)) {
        ks.deleteEntry(DPOP_EC_ALIAS)
      }
    } catch (_: Exception) {
      // Ignore
    }
  }

  private fun generateHardwareDPoPKeyPair() {
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
    val baseBuilder = { strongBox: Boolean ->
      KeyGenParameterSpec.Builder(DPOP_EC_ALIAS, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .apply {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            setUnlockedDeviceRequired(true)
            if (strongBox) setIsStrongBoxBacked(true)
          }
        }
        .build()
    }
    try {
      // Prefer StrongBox hardware security module when available, falling back to TEE Keystore
      kpg.initialize(baseBuilder(true))
      kpg.generateKeyPair()
    } catch (_: Exception) {
      kpg.initialize(baseBuilder(false))
      kpg.generateKeyPair()
    }
  }

  private fun toUnsigned32Bytes(raw: ByteArray): ByteArray {
    var start = 0
    while (start < raw.size - 1 && raw[start] == 0.toByte()) start++
    val len = raw.size - start
    val out = ByteArray(32)
    if (len >= 32) {
      System.arraycopy(raw, raw.size - 32, out, 0, 32)
    } else {
      System.arraycopy(raw, start, out, 32 - len, len)
    }
    return out
  }

  /**
   * Converts an ASN.1 DER-encoded ECDSA signature (`30 len 02 rLen r 02 sLen s`)
   * into the 64-byte IEEE P1363 `r || s` format required by RFC 7515 ES256 / DPoP.
   */
  private fun derEcdsaToP1363(der: ByteArray): ByteArray {
    require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
    var offset = 2
    if ((der[1].toInt() and 0x80) != 0) {
      offset += der[1].toInt() and 0x7F
    }
    require(der[offset] == 0x02.toByte()) { "Missing r INTEGER" }
    val rLen = der[offset + 1].toInt() and 0xFF
    val rBytes = der.copyOfRange(offset + 2, offset + 2 + rLen)
    offset += 2 + rLen

    require(der[offset] == 0x02.toByte()) { "Missing s INTEGER" }
    val sLen = der[offset + 1].toInt() and 0xFF
    val sBytes = der.copyOfRange(offset + 2, offset + 2 + sLen)

    val out = ByteArray(64)
    System.arraycopy(toUnsigned32Bytes(rBytes), 0, out, 0, 32)
    System.arraycopy(toUnsigned32Bytes(sBytes), 0, out, 32, 32)
    return out
  }
}

/**
 * In-memory (RAM-only) unlocked vault session cache matching the configured Auto-lock model.
 */
object PassLumaSessionKeyCache {
  private const val MAX_SESSION_TTL_MS = 15L * 60L * 1000L

  data class ActiveSession(
    val rawVaultKey: ByteArray,
    val context: PassLumaNativeCrypto.AutofillVaultContext,
  )

  private var rawKey: ByteArray? = null
  private var vaultCtx: PassLumaNativeCrypto.AutofillVaultContext? = null
  private var unlockedAtElapsedMs: Long = 0L
  private var timeoutMs: Long = MAX_SESSION_TTL_MS

  private fun clampTimeoutMs(autoLockTimeoutMs: Long): Long {
    // SEC-20: Disallow infinite (< 0) RAM key retention and bound TTL to 15 minutes.
    if (autoLockTimeoutMs <= 0L) return 0L
    return autoLockTimeoutMs.coerceAtMost(MAX_SESSION_TTL_MS)
  }

  @Synchronized
  fun unlock(
    key: ByteArray,
    ctx: PassLumaNativeCrypto.AutofillVaultContext,
    autoLockTimeoutMs: Long,
  ) {
    val bounded = clampTimeoutMs(autoLockTimeoutMs)
    if (bounded == 0L) {
      lock()
      return
    }
    rawKey?.fill(0)
    rawKey = key.copyOf()
    vaultCtx = ctx
    unlockedAtElapsedMs = SystemClock.elapsedRealtime()
    timeoutMs = bounded
  }

  @Synchronized
  fun updateTimeout(autoLockTimeoutMs: Long) {
    val bounded = clampTimeoutMs(autoLockTimeoutMs)
    timeoutMs = bounded
    if (bounded == 0L) {
      lock()
    }
  }

  @Synchronized
  fun getActiveSession(): ActiveSession? {
    val k = rawKey ?: return null
    val ctx = vaultCtx ?: return null
    val now = SystemClock.elapsedRealtime()
    // SEC-20: Enforce absolute expiry from unlock time (never slide/extend on autofill reads).
    if (timeoutMs <= 0L || now - unlockedAtElapsedMs >= timeoutMs) {
      lock()
      return null
    }
    return ActiveSession(rawVaultKey = k.copyOf(), context = ctx)
  }

  @Synchronized
  fun lock() {
    rawKey?.fill(0)
    rawKey = null
    vaultCtx = null
    unlockedAtElapsedMs = 0L
  }
}
