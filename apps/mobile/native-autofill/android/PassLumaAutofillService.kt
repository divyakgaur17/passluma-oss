package com.passluma.app.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BlendMode
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.passluma.app.R
import org.json.JSONArray
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * PassLuma Android AutofillService (API 30+):
 * - Logins (zero-prompt direct fill while unlocked, biometric overlay when locked)
 * - 2FA / TOTP one-tap code autofill on OTP fields
 * - Payment cards (cardholder, card number, expiry — strictly NO CVV/PIN per INV-07)
 * - Personal Info & Addresses (name, email, phone, street, city, state, postal code, country)
 * - Save-on-submit (`onSaveRequest`) for new HTTPS logins into encrypted SQLite + `pending_mutations`
 * - Pinned PassLuma keyboard icon -> native "Search PassLuma" bottom sheet
 */
class PassLumaAutofillService : AutofillService() {

  companion object {
    const val EXTRA_USERNAME_ID = "com.passluma.app.autofill.EXTRA_USERNAME_ID"
    const val EXTRA_PASSWORD_ID = "com.passluma.app.autofill.EXTRA_PASSWORD_ID"
    const val EXTRA_CC_NAME_ID = "com.passluma.app.autofill.EXTRA_CC_NAME_ID"
    const val EXTRA_CC_NUMBER_ID = "com.passluma.app.autofill.EXTRA_CC_NUMBER_ID"
    const val EXTRA_CC_EXP_MONTH_ID = "com.passluma.app.autofill.EXTRA_CC_EXP_MONTH_ID"
    const val EXTRA_CC_EXP_YEAR_ID = "com.passluma.app.autofill.EXTRA_CC_EXP_YEAR_ID"
    const val EXTRA_CC_EXP_DATE_ID = "com.passluma.app.autofill.EXTRA_CC_EXP_DATE_ID"
    const val EXTRA_FULL_NAME_ID = "com.passluma.app.autofill.EXTRA_FULL_NAME_ID"
    const val EXTRA_EMAIL_ID = "com.passluma.app.autofill.EXTRA_EMAIL_ID"
    const val EXTRA_PHONE_ID = "com.passluma.app.autofill.EXTRA_PHONE_ID"
    const val EXTRA_STREET_ID = "com.passluma.app.autofill.EXTRA_STREET_ID"
    const val EXTRA_CITY_ID = "com.passluma.app.autofill.EXTRA_CITY_ID"
    const val EXTRA_STATE_ID = "com.passluma.app.autofill.EXTRA_STATE_ID"
    const val EXTRA_POSTAL_CODE_ID = "com.passluma.app.autofill.EXTRA_POSTAL_CODE_ID"
    const val EXTRA_COUNTRY_ID = "com.passluma.app.autofill.EXTRA_COUNTRY_ID"
    const val EXTRA_ITEM_ID = "com.passluma.app.autofill.EXTRA_ITEM_ID"
    const val EXTRA_DOMAIN = "com.passluma.app.autofill.EXTRA_DOMAIN"
    const val EXTRA_APP_PACKAGE = "com.passluma.app.autofill.EXTRA_APP_PACKAGE"
    const val EXTRA_MODE = "com.passluma.app.autofill.EXTRA_MODE"
    const val MODE_FILL = "fill"
    const val MODE_SEARCH = "search"
    const val MODE_CARD = "card"
    const val MODE_PROFILE = "profile"

    // SEC-17: Pin official release SHA-256 signing certificates for trusted browsers
    // (from gstatic.com/gpm-passkeys-privileged-apps/apps.json) so sideloaded spoofed
    // packages cannot forge ViewNode.webDomain.
    private val TRUSTED_BROWSER_CERT_SHA256: Map<String, Set<String>> = mapOf(
      "com.android.chrome" to setOf(
        "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
      ),
      "com.chrome.beta" to setOf(
        "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C",
        "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A",
      ),
      "com.chrome.dev" to setOf(
        "90:44:EE:5F:EE:4B:BC:5E:21:DD:44:66:54:31:C4:EB:1F:1F:71:A3:27:16:A0:BC:92:7B:CB:B3:92:33:CA:BF",
        "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A",
      ),
      "com.chrome.canary" to setOf(
        "20:19:DF:A1:FB:23:EF:BF:70:C5:BC:D1:44:3C:5B:EA:B0:4F:3F:2F:F4:36:6E:9A:C1:E3:45:76:39:A2:4C:FC",
      ),
      "org.mozilla.firefox" to setOf(
        "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
      ),
      "org.mozilla.firefox_beta" to setOf(
        "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
      ),
      "org.mozilla.focus" to setOf(
        "62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC",
      ),
      "com.microsoft.emmx" to setOf(
        "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9",
      ),
      "com.brave.browser" to setOf(
        "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC",
      ),
      "com.vivaldi.browser" to setOf(
        "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E",
      ),
      "com.sec.android.app.sbrowser" to setOf(
        "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42",
      ),
      "com.duckduckgo.mobile.android" to setOf(
        "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4",
      ),
      "com.opera.browser" to setOf(
        "5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8",
      ),
    )

    private val DISALLOWED_PUBLIC_SUFFIXES = setOf(
      "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
      "co.in", "org.in", "net.in", "com.br", "co.jp", "ne.jp", "or.jp",
      "com.cn", "com.mx", "com.sg", "com.hk", "com.tw", "co.nz", "co.za",
      "co.kr", "com.tr", "com.ar", "com.co", "com.my", "com.ph", "com.vn",
      "eu.org", "github.io", "gitlab.io", "pages.dev", "workers.dev",
      "vercel.app", "netlify.app", "herokuapp.com", "appspot.com",
      "firebaseapp.com", "web.app", "azurewebsites.net", "cloudfront.net",
      "amazonaws.com", "s3.amazonaws.com", "fly.dev", "onrender.com",
      "railway.app", "supabase.co", "ngrok.io", "ngrok-free.app",
      "blogspot.com", "wordpress.com", "tumblr.com", "shopify.com",
      "myshopify.com", "atlassian.net",
    )

    private val DOMAIN_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val IPV4_REGEX = Regex("^\\d+(?:\\.\\d+){3}$")
    private val browserCertVerifyCache = ConcurrentHashMap<String, Boolean>()

    private val PASSWORD_HINTS = setOf("password", "current-password", "new-password", "passwd", "passcode")
    private val USERNAME_HINTS = setOf("username", "email", "emailaddress", "email_address", "login", "userid", "user_id", "account")
    private val OTP_HINTS = setOf("2fa", "totp", "otp", "one-time-code", "verification_code", "2faappotp", "smsotpcode")
    private val CVV_BLOCK_HINTS = setOf("cvv", "cvc", "csc", "securitycode", "creditcardsecuritycode", "cc-csc")
  }

  private data class MatchEntry(
    val title: String,
    val username: String,
    val itemId: String,
    val hasTotp: Boolean,
  )

  private data class CardMetaEntry(
    val itemId: String,
    val title: String,
    val last4: String,
    val expMonth: Int,
    val expYear: Int,
  )

  private data class ProfileMetaEntry(
    val itemId: String,
    val title: String,
  )

  private data class ParsedFields(
    var usernameId: AutofillId? = null,
    var passwordId: AutofillId? = null,
    var usernameText: String? = null,
    var passwordText: String? = null,
    var otpId: AutofillId? = null,
    var ccNameId: AutofillId? = null,
    var ccNumberId: AutofillId? = null,
    var ccExpMonthId: AutofillId? = null,
    var ccExpYearId: AutofillId? = null,
    var ccExpDateId: AutofillId? = null,
    var fullNameId: AutofillId? = null,
    var emailId: AutofillId? = null,
    var phoneId: AutofillId? = null,
    var streetId: AutofillId? = null,
    var cityId: AutofillId? = null,
    var stateId: AutofillId? = null,
    var postalCodeId: AutofillId? = null,
    var countryId: AutofillId? = null,
    var webDomain: String? = null,
    var webScheme: String? = null,
    var hasConflictingDomain: Boolean = false,
  )

  override fun onFillRequest(
    request: FillRequest,
    cancellationSignal: CancellationSignal,
    callback: FillCallback,
  ) {
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess(null)
      return
    }

    val callerPackage = structure.activityComponent.packageName
    if (callerPackage == packageName) {
      callback.onSuccess(null)
      return
    }

    val fields = ParsedFields()
    for (i in 0 until structure.windowNodeCount) {
      traverse(structure.getWindowNodeAt(i).rootViewNode, fields)
    }

    val isTrustedBrowser = isVerifiedTrustedBrowser(callerPackage)
    val rawScheme = fields.webScheme?.lowercase()
    // INV-08 / SEC-17: Refuse non-HTTPS schemes and fail closed when a browser
    // reports a webDomain without an explicit "https" webScheme.
    if (rawScheme != null && rawScheme != "https") {
      callback.onSuccess(null)
      return
    }
    if (isTrustedBrowser && fields.webDomain != null && rawScheme != "https") {
      callback.onSuccess(null)
      return
    }
    if (isTrustedBrowser && fields.hasConflictingDomain) {
      callback.onSuccess(null)
      return
    }

    val webDomain = if (isTrustedBrowser) fields.webDomain?.lowercase() else null
    val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      request.inlineSuggestionsRequest?.inlinePresentationSpecs ?: emptyList()
    } else {
      emptyList()
    }
    val maxInline = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      request.inlineSuggestionsRequest?.maxSuggestionCount ?: 0
    } else {
      0
    }

    val hasLoginForm = fields.usernameId != null || fields.passwordId != null
    val hasOtpForm = fields.otpId != null && !hasLoginForm
    val hasCardForm = fields.ccNumberId != null || fields.ccExpDateId != null || fields.ccExpMonthId != null
    val hasProfileForm = fields.streetId != null || fields.postalCodeId != null ||
      (fields.phoneId != null && fields.fullNameId != null)

    if (!hasLoginForm && !hasOtpForm && !hasCardForm && !hasProfileForm) {
      callback.onSuccess(null)
      return
    }

    val activeSession = PassLumaSessionKeyCache.getActiveSession()
    val responseBuilder = FillResponse.Builder()
    var datasetIndex = 0

    try {
      // Case 1: Standalone 2FA / OTP field on trusted HTTPS browser while unlocked
      if (hasOtpForm && webDomain != null && activeSession != null) {
        val totpMatches = loadMatchingEntries(webDomain).filter { it.hasTotp }
        for (entry in totpMatches.take(4)) {
          val login = PassLumaNativeCrypto.readAndDecryptSingleLogin(
            this,
            activeSession.rawVaultKey,
            activeSession.context.issuer,
            activeSession.context.subject,
            activeSession.context.vaultId,
            entry.itemId,
          )
          val code = login?.totp?.let { PassLumaNativeCrypto.generateTotpCode(it) } ?: continue
          val formatted = if (code.length == 6) "${code.substring(0, 3)} ${code.substring(3)}" else code
          val spec = specAt(inlineSpecs, maxInline, datasetIndex)
          val ds = buildSimpleDirectDataset(
            requestCode = 1200 + datasetIndex,
            title = "2FA · $formatted",
            subtitle = entry.title,
            values = listOf(fields.otpId!! to code),
            inlineSpec = spec,
          )
          responseBuilder.addDataset(ds)
          datasetIndex += 1
        }
        if (datasetIndex > 0) {
          callback.onSuccess(responseBuilder.build())
          return
        }
        callback.onSuccess(null)
        return
      }

      // Case 2: Payment Card checkout form (SEC-17 + PERF-10: read lightweight
      // non-secret card summary metadata off disk instead of decrypting the whole
      // SQLite vault on Android's binder thread; full PAN decrypts only after auth)
      if (hasCardForm && !hasLoginForm) {
        if (activeSession == null && !PassLumaNativeCrypto.hasBiometricAutofillKey(this)) {
          callback.onSuccess(null)
          return
        }
        val cards = loadIndexedCardSummaries()
        for (card in cards) {
          val expMm = card.expMonth.toString().padStart(2, '0')
          val expYy = (card.expYear % 100).toString().padStart(2, '0')
          val targetIds = listOfNotNull(
            fields.ccNameId,
            fields.ccNumberId,
            fields.ccExpMonthId,
            fields.ccExpYearId,
            fields.ccExpDateId,
          )
          if (targetIds.isEmpty()) continue

          val spec = specAt(inlineSpecs, maxInline, datasetIndex)
          responseBuilder.addDataset(
            buildSensitiveAuthDataset(
              requestCode = 1300 + datasetIndex,
              title = "${card.title} •••• ${card.last4}",
              subtitle = "Expires $expMm/$expYy · Verify to fill",
              mode = MODE_CARD,
              itemId = card.itemId,
              fields = fields,
              targetIds = targetIds,
              domain = webDomain,
              callerPackage = callerPackage,
              inlineSpec = spec,
            ),
          )
          datasetIndex += 1
        }
        callback.onSuccess(if (datasetIndex > 0) responseBuilder.build() else null)
        return
      }

      // Case 3: Personal Info / Address form (SEC-17 + PERF-10: read lightweight
      // non-secret profile summaries off disk instead of decrypting the whole vault
      // on Android's binder thread; PII decrypts only after user authentication)
      if (hasProfileForm && !hasLoginForm) {
        if (activeSession == null && !PassLumaNativeCrypto.hasBiometricAutofillKey(this)) {
          callback.onSuccess(null)
          return
        }
        val profiles = loadIndexedProfileSummaries()
        for (p in profiles) {
          val targetIds = listOfNotNull(
            fields.fullNameId,
            fields.emailId,
            fields.phoneId,
            fields.streetId,
            fields.cityId,
            fields.stateId,
            fields.postalCodeId,
            fields.countryId,
          )
          if (targetIds.isEmpty()) continue

          val spec = specAt(inlineSpecs, maxInline, datasetIndex)
          responseBuilder.addDataset(
            buildSensitiveAuthDataset(
              requestCode = 1400 + datasetIndex,
              title = p.title,
              subtitle = "Verify to fill personal info",
              mode = MODE_PROFILE,
              itemId = p.itemId,
              fields = fields,
              targetIds = targetIds,
              domain = webDomain,
              callerPackage = callerPackage,
              inlineSpec = spec,
            ),
          )
          datasetIndex += 1
        }
        callback.onSuccess(if (datasetIndex > 0) responseBuilder.build() else null)
        return
      }

      // Case 4: Login form (default)
      val matches = if (webDomain != null) loadMatchingEntries(webDomain) else emptyList()
      val reservePinnedSlot = if (maxInline >= 2 && inlineSpecs.isNotEmpty()) 1 else 0
      val maxRegularInline = (maxInline - reservePinnedSlot).coerceAtLeast(0)

      for (entry in matches.take(5)) {
        val subtitle = entry.username.ifEmpty { webDomain ?: "PassLuma" }
        val spec = specAt(inlineSpecs, maxRegularInline, datasetIndex)
        val directLogin = if (activeSession != null) {
          PassLumaNativeCrypto.readAndDecryptSingleLogin(
            this,
            activeSession.rawVaultKey,
            activeSession.context.issuer,
            activeSession.context.subject,
            activeSession.context.vaultId,
            entry.itemId,
          )
        } else {
          null
        }
        val dataset = if (directLogin != null) {
          buildDirectFillDataset(
            requestCode = 1000 + datasetIndex,
            title = entry.title,
            subtitle = subtitle,
            fields = fields,
            username = directLogin.username,
            password = directLogin.password,
            inlineSpec = spec,
          )
        } else {
          buildAuthDataset(
            requestCode = 1000 + datasetIndex,
            title = entry.title,
            subtitle = subtitle,
            fields = fields,
            itemId = entry.itemId,
            mode = MODE_FILL,
            domain = webDomain,
            callerPackage = callerPackage,
            inlineSpec = spec,
            pinnedIconOnly = false,
          )
        }
        responseBuilder.addDataset(dataset)
        datasetIndex += 1
      }

      if (matches.isEmpty()) {
        val spec = specAt(inlineSpecs, maxRegularInline, datasetIndex)
        responseBuilder.addDataset(
          buildAuthDataset(
            requestCode = 1000 + datasetIndex,
            title = "Search PassLuma",
            subtitle = webDomain ?: "Choose a login to autofill",
            fields = fields,
            itemId = null,
            mode = MODE_SEARCH,
            domain = webDomain,
            callerPackage = callerPackage,
            inlineSpec = spec,
            pinnedIconOnly = false,
          ),
        )
        datasetIndex += 1
      }

      // Pinned PassLuma keyboard icon -> native "Search PassLuma" bottom sheet
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineSpecs.isNotEmpty() && maxInline > 0) {
        responseBuilder.addDataset(
          buildAuthDataset(
            requestCode = 1099,
            title = "Search PassLuma",
            subtitle = webDomain ?: "Open PassLuma search sheet",
            fields = fields,
            itemId = null,
            mode = MODE_SEARCH,
            domain = webDomain,
            callerPackage = callerPackage,
            inlineSpec = inlineSpecs.last(),
            pinnedIconOnly = true,
          ),
        )
      }

      // Offer Android "Save to PassLuma" on trusted HTTPS login forms while unlocked
      if (activeSession != null && isTrustedBrowser && webDomain != null && fields.passwordId != null) {
        val saveIds = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
        val saveType = if (fields.usernameId != null) {
          SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
        } else {
          SaveInfo.SAVE_DATA_TYPE_PASSWORD
        }
        responseBuilder.setSaveInfo(
          SaveInfo.Builder(saveType, saveIds)
            .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            .build(),
        )
      }

      Log.d(
        "PassLumaAutofill",
        "onFillRequest pkg=$callerPackage unlocked=${activeSession != null} matches=${matches.size} inlineSpecs=${inlineSpecs.size}",
      )
      callback.onSuccess(responseBuilder.build())
    } finally {
      activeSession?.rawVaultKey?.fill(0)
    }
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onFailure("No form data to save.")
      return
    }
    val callerPackage = structure.activityComponent.packageName
    if (!isVerifiedTrustedBrowser(callerPackage)) {
      callback.onFailure("Saving logins is only supported for trusted HTTPS browsers.")
      return
    }

    val fields = ParsedFields()
    for (i in 0 until structure.windowNodeCount) {
      traverse(structure.getWindowNodeAt(i).rootViewNode, fields)
    }
    val rawScheme = fields.webScheme?.lowercase()
    val domain = fields.webDomain?.lowercase()
    val password = fields.passwordText?.trim() ?: ""
    val username = fields.usernameText?.trim() ?: ""

    if (
      fields.hasConflictingDomain ||
      domain.isNullOrEmpty() ||
      rawScheme != "https" ||
      password.isEmpty()
    ) {
      callback.onFailure("Could not verify HTTPS origin or password to save.")
      return
    }

    val activeSession = PassLumaSessionKeyCache.getActiveSession()
    if (activeSession == null) {
      callback.onFailure("Unlock PassLuma first to save new logins.")
      return
    }

    val saved = try {
      PassLumaNativeCrypto.encryptAndQueueNewLogin(
        context = this,
        rawVaultKey = activeSession.rawVaultKey,
        issuer = activeSession.context.issuer,
        subject = activeSession.context.subject,
        vaultId = activeSession.context.vaultId,
        domain = domain,
        username = username,
        password = password,
      )
    } finally {
      activeSession.rawVaultKey.fill(0)
    }

    if (saved) {
      callback.onSuccess()
    } else {
      callback.onFailure("Could not encrypt and save login locally.")
    }
  }

  private fun specAt(
    specs: List<InlinePresentationSpec>,
    maxCount: Int,
    idx: Int,
  ): InlinePresentationSpec? {
    if (idx >= maxCount || specs.isEmpty()) return null
    return specs[idx.coerceAtMost(specs.lastIndex)]
  }

  @SuppressLint("RestrictedApi")
  private fun buildSimpleDirectDataset(
    requestCode: Int,
    title: String,
    subtitle: String,
    values: List<Pair<AutofillId, String>>,
    inlineSpec: InlinePresentationSpec?,
  ): Dataset {
    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
      setTextViewText(android.R.id.text1, title)
      setTextViewText(android.R.id.text2, subtitle)
    }
    val builder = Dataset.Builder(presentation)
    attachInlinePresentation(builder, requestCode, title, subtitle, inlineSpec, false)
    for ((id, text) in values) {
      builder.setValue(id, AutofillValue.forText(text))
    }
    return builder.build()
  }

  @SuppressLint("RestrictedApi")
  private fun buildDirectFillDataset(
    requestCode: Int,
    title: String,
    subtitle: String,
    fields: ParsedFields,
    username: String,
    password: String,
    inlineSpec: InlinePresentationSpec?,
  ): Dataset {
    val values = mutableListOf<Pair<AutofillId, String>>()
    if (fields.usernameId != null && username.isNotEmpty()) values.add(fields.usernameId!! to username)
    if (fields.passwordId != null && password.isNotEmpty()) values.add(fields.passwordId!! to password)
    return buildSimpleDirectDataset(requestCode, title, subtitle, values, inlineSpec)
  }

  @SuppressLint("RestrictedApi")
  private fun attachInlinePresentation(
    builder: Dataset.Builder,
    requestCode: Int,
    title: String,
    subtitle: String,
    inlineSpec: InlinePresentationSpec?,
    pinnedIconOnly: Boolean,
  ) {
    if (
      Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
      inlineSpec != null &&
      UiVersions.getVersions(inlineSpec.style).contains(UiVersions.INLINE_UI_VERSION_1)
    ) {
      try {
        val attribution = PendingIntent.getActivity(
          this,
          2000 + requestCode,
          Intent(Intent.ACTION_VIEW, Uri.parse("passluma://")).apply {
            setPackage(packageName)
          },
          PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val contentBuilder = InlineSuggestionUi.newContentBuilder(attribution)
          .setContentDescription(if (pinnedIconOnly) "Search PassLuma" else "PassLuma: $title")
        if (!pinnedIconOnly) {
          contentBuilder.setTitle(title).setSubtitle(subtitle)
        }
        try {
          val icon = Icon.createWithResource(this, R.mipmap.ic_launcher).apply {
            setTintBlendMode(BlendMode.DST)
          }
          contentBuilder.setStartIcon(icon)
        } catch (_: Exception) {
          // Icon optional
        }
        val inlinePresentation = InlinePresentation(
          contentBuilder.build().slice,
          inlineSpec,
          pinnedIconOnly,
        )
        builder.setInlinePresentation(inlinePresentation)
      } catch (err: Exception) {
        Log.w("PassLumaAutofill", "InlinePresentation failed: ${err.message}")
      }
    }
  }

  @SuppressLint("RestrictedApi")
  private fun buildAuthDataset(
    requestCode: Int,
    title: String,
    subtitle: String,
    fields: ParsedFields,
    itemId: String?,
    mode: String,
    domain: String?,
    callerPackage: String,
    inlineSpec: InlinePresentationSpec?,
    pinnedIconOnly: Boolean,
  ): Dataset {
    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
      setTextViewText(android.R.id.text1, title)
      setTextViewText(android.R.id.text2, subtitle)
    }

    val authIntent = Intent(this, PassLumaAutofillActivity::class.java).apply {
      fields.usernameId?.let { putExtra(EXTRA_USERNAME_ID, it) }
      fields.passwordId?.let { putExtra(EXTRA_PASSWORD_ID, it) }
      putExtra(EXTRA_MODE, mode)
      if (itemId != null) putExtra(EXTRA_ITEM_ID, itemId)
      if (domain != null) putExtra(EXTRA_DOMAIN, domain)
      putExtra(EXTRA_APP_PACKAGE, callerPackage)
    }

    val pendingIntent = PendingIntent.getActivity(
      this,
      requestCode,
      authIntent,
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
    )

    val builder = Dataset.Builder(presentation)
      .setAuthentication(pendingIntent.intentSender)

    attachInlinePresentation(builder, requestCode, title, subtitle, inlineSpec, pinnedIconOnly)
    fields.usernameId?.let { builder.setValue(it, null) }
    fields.passwordId?.let { builder.setValue(it, null) }
    return builder.build()
  }

  @SuppressLint("RestrictedApi")
  private fun buildSensitiveAuthDataset(
    requestCode: Int,
    title: String,
    subtitle: String,
    mode: String,
    itemId: String,
    fields: ParsedFields,
    targetIds: List<AutofillId>,
    domain: String?,
    callerPackage: String,
    inlineSpec: InlinePresentationSpec?,
  ): Dataset {
    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
      setTextViewText(android.R.id.text1, title)
      setTextViewText(android.R.id.text2, subtitle)
    }

    val authIntent = Intent(this, PassLumaAutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, mode)
      putExtra(EXTRA_ITEM_ID, itemId)
      if (domain != null) putExtra(EXTRA_DOMAIN, domain)
      putExtra(EXTRA_APP_PACKAGE, callerPackage)
      if (mode == MODE_CARD) {
        fields.ccNameId?.let { putExtra(EXTRA_CC_NAME_ID, it) }
        fields.ccNumberId?.let { putExtra(EXTRA_CC_NUMBER_ID, it) }
        fields.ccExpMonthId?.let { putExtra(EXTRA_CC_EXP_MONTH_ID, it) }
        fields.ccExpYearId?.let { putExtra(EXTRA_CC_EXP_YEAR_ID, it) }
        fields.ccExpDateId?.let { putExtra(EXTRA_CC_EXP_DATE_ID, it) }
      } else {
        fields.fullNameId?.let { putExtra(EXTRA_FULL_NAME_ID, it) }
        fields.emailId?.let { putExtra(EXTRA_EMAIL_ID, it) }
        fields.phoneId?.let { putExtra(EXTRA_PHONE_ID, it) }
        fields.streetId?.let { putExtra(EXTRA_STREET_ID, it) }
        fields.cityId?.let { putExtra(EXTRA_CITY_ID, it) }
        fields.stateId?.let { putExtra(EXTRA_STATE_ID, it) }
        fields.postalCodeId?.let { putExtra(EXTRA_POSTAL_CODE_ID, it) }
        fields.countryId?.let { putExtra(EXTRA_COUNTRY_ID, it) }
      }
    }

    val pendingIntent = PendingIntent.getActivity(
      this,
      requestCode,
      authIntent,
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
    )

    val builder = Dataset.Builder(presentation)
      .setAuthentication(pendingIntent.intentSender)

    attachInlinePresentation(builder, requestCode, title, subtitle, inlineSpec, false)
    for (id in targetIds) {
      builder.setValue(id, null)
    }
    return builder.build()
  }

  @Suppress("DEPRECATION")
  private fun isVerifiedTrustedBrowser(pkg: String): Boolean {
    val expectedCerts = TRUSTED_BROWSER_CERT_SHA256[pkg] ?: return false
    return try {
      val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
      } else {
        packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
      }
      val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        info.longVersionCode
      } else {
        info.versionCode.toLong()
      }
      val cacheKey = "$pkg:$versionCode"
      browserCertVerifyCache[cacheKey]?.let { return it }

      val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        val signingInfo = info.signingInfo
        when {
          signingInfo == null -> emptyArray()
          signingInfo.hasMultipleSigners() -> signingInfo.apkContentsSigners
          else -> signingInfo.signingCertificateHistory
        }
      } else {
        info.signatures ?: emptyArray()
      }

      val verified = signatures.any { sig ->
        val digest = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
        val hex = digest.joinToString(":") { "%02X".format(it) }
        hex in expectedCerts
      }
      browserCertVerifyCache[cacheKey] = verified
      verified
    } catch (_: Exception) {
      false
    }
  }

  private fun isValidRegistrableHost(rawHost: String): Boolean {
    val host = rawHost.trim().lowercase().trimEnd('.')
    if (host.isEmpty() || host.length > 253) return false
    if (host.contains(':') || IPV4_REGEX.matches(host)) return false
    if (host in DISALLOWED_PUBLIC_SUFFIXES) return false
    val labels = host.split('.')
    if (labels.size < 2) return false
    if (labels.any { !DOMAIN_LABEL_REGEX.matches(it) }) return false
    if (labels.last().all { it.isDigit() }) return false
    return true
  }

  private fun traverse(node: AssistStructure.ViewNode?, out: ParsedFields) {
    if (node == null) return

    if (node.webDomain != null) {
      val domain = node.webDomain!!.lowercase()
      if (out.webDomain == null) {
        out.webDomain = domain
        out.webScheme = node.webScheme
      } else if (out.webDomain != domain) {
        out.hasConflictingDomain = true
      } else if (out.webScheme == null && node.webScheme != null) {
        out.webScheme = node.webScheme
      }
    }

    val autofillId = node.autofillId
    if (autofillId != null) {
      classifyNode(node, autofillId, out)
    }

    for (i in 0 until node.childCount) {
      traverse(node.getChildAt(i), out)
    }
  }

  private fun nodeTextValue(node: AssistStructure.ViewNode): String? {
    val afVal = node.autofillValue
    if (afVal != null && afVal.isText) {
      return afVal.textValue?.toString()
    }
    return node.text?.toString()
  }

  private fun classifyNode(
    node: AssistStructure.ViewNode,
    id: AutofillId,
    out: ParsedFields,
  ) {
    val hints = node.autofillHints
    if (hints != null) {
      for (rawHint in hints) {
        val hint = rawHint.lowercase()
        // INV-07: Strictly ignore CVV/CSC security code fields
        if (CVV_BLOCK_HINTS.any { hint.contains(it) }) return
        when {
          hint == View.AUTOFILL_HINT_PASSWORD || hint in PASSWORD_HINTS -> {
            if (out.passwordId == null || node.isFocused) {
              out.passwordId = id
              out.passwordText = nodeTextValue(node)
            }
            return
          }
          hint == View.AUTOFILL_HINT_USERNAME || hint == View.AUTOFILL_HINT_EMAIL_ADDRESS || hint in USERNAME_HINTS -> {
            if (out.usernameId == null || node.isFocused) {
              out.usernameId = id
              out.usernameText = nodeTextValue(node)
            }
            if (hint.contains("email") && out.emailId == null) out.emailId = id
            return
          }
          OTP_HINTS.any { hint.contains(it) } -> {
            if (out.otpId == null || node.isFocused) out.otpId = id
            return
          }
          hint == View.AUTOFILL_HINT_CREDIT_CARD_NUMBER || hint == "cc-number" -> {
            out.ccNumberId = id; return
          }
          hint == View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_MONTH || hint == "cc-exp-month" -> {
            out.ccExpMonthId = id; return
          }
          hint == View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_YEAR || hint == "cc-exp-year" -> {
            out.ccExpYearId = id; return
          }
          hint == View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_DATE || hint == "cc-exp" -> {
            out.ccExpDateId = id; return
          }
          hint == "cc-name" -> {
            out.ccNameId = id; return
          }
          hint == View.AUTOFILL_HINT_NAME || hint == "name" -> {
            if (out.fullNameId == null) out.fullNameId = id; return
          }
          hint == View.AUTOFILL_HINT_PHONE || hint == "tel" -> {
            if (out.phoneId == null) out.phoneId = id; return
          }
          hint == View.AUTOFILL_HINT_POSTAL_ADDRESS || hint == "street-address" -> {
            if (out.streetId == null) out.streetId = id; return
          }
          hint == View.AUTOFILL_HINT_POSTAL_CODE || hint == "postal-code" -> {
            if (out.postalCodeId == null) out.postalCodeId = id; return
          }
          hint == "address-level2" -> {
            if (out.cityId == null) out.cityId = id; return
          }
          hint == "address-level1" -> {
            if (out.stateId == null) out.stateId = id; return
          }
          hint == "country-name" || hint == "country" -> {
            if (out.countryId == null) out.countryId = id; return
          }
        }
      }
    }

    val htmlInfo = node.htmlInfo
    if (htmlInfo != null && htmlInfo.tag.equals("input", ignoreCase = true)) {
      val attrs = htmlInfo.attributes.orEmpty()
      var inputTypeAttr = ""
      var autocompleteAttr = ""
      var nameOrId = ""
      for (pair in attrs) {
        val key = pair.first?.lowercase() ?: continue
        val value = pair.second?.lowercase() ?: ""
        when (key) {
          "type" -> inputTypeAttr = value
          "autocomplete" -> autocompleteAttr = value
          "name", "id" -> nameOrId += " $value"
        }
      }
      if (CVV_BLOCK_HINTS.any { autocompleteAttr.contains(it) || nameOrId.contains(it) }) return
      if (autocompleteAttr.contains("one-time-code") || matchesKeyword(nameOrId, OTP_HINTS)) {
        if (out.otpId == null || node.isFocused) out.otpId = id
        return
      }
      if (autocompleteAttr == "cc-number") { out.ccNumberId = id; return }
      if (autocompleteAttr == "cc-name") { out.ccNameId = id; return }
      if (autocompleteAttr == "cc-exp") { out.ccExpDateId = id; return }
      if (autocompleteAttr == "cc-exp-month") { out.ccExpMonthId = id; return }
      if (autocompleteAttr == "cc-exp-year") { out.ccExpYearId = id; return }
      if (autocompleteAttr == "street-address") { out.streetId = id; return }
      if (autocompleteAttr == "postal-code") { out.postalCodeId = id; return }
      if (autocompleteAttr == "tel") { out.phoneId = id; return }

      if (inputTypeAttr == "password" || autocompleteAttr.contains("password")) {
        if (out.passwordId == null || node.isFocused) {
          out.passwordId = id
          out.passwordText = nodeTextValue(node)
        }
        return
      }
      if (
        inputTypeAttr == "email" ||
        autocompleteAttr.contains("username") ||
        autocompleteAttr.contains("email") ||
        ((inputTypeAttr == "text" || inputTypeAttr.isEmpty()) && matchesKeyword(nameOrId, USERNAME_HINTS))
      ) {
        if (out.usernameId == null || node.isFocused) {
          out.usernameId = id
          out.usernameText = nodeTextValue(node)
        }
        if (inputTypeAttr == "email" && out.emailId == null) out.emailId = id
        return
      }
    }

    val inputType = node.inputType
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    val inputClass = inputType and InputType.TYPE_MASK_CLASS
    if (inputClass == InputType.TYPE_CLASS_TEXT) {
      when (variation) {
        InputType.TYPE_TEXT_VARIATION_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD -> {
          if (out.passwordId == null || node.isFocused) {
            out.passwordId = id
            out.passwordText = nodeTextValue(node)
          }
          return
        }
        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
        InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> {
          if (out.usernameId == null || node.isFocused) {
            out.usernameId = id
            out.usernameText = nodeTextValue(node)
          }
          if (out.emailId == null) out.emailId = id
          return
        }
      }
    }

    val isEditable = node.autofillType == View.AUTOFILL_TYPE_TEXT ||
      inputClass == InputType.TYPE_CLASS_TEXT ||
      node.className?.contains("EditText", ignoreCase = true) == true
    if (!isEditable) return

    val probe = listOfNotNull(node.hint, node.idEntry, node.contentDescription?.toString())
      .joinToString(" ")
      .lowercase()
    if (probe.isEmpty() || CVV_BLOCK_HINTS.any { probe.contains(it) }) return

    if (matchesKeyword(probe, PASSWORD_HINTS)) {
      if (out.passwordId == null || node.isFocused) {
        out.passwordId = id
        out.passwordText = nodeTextValue(node)
      }
    } else if (matchesKeyword(probe, OTP_HINTS)) {
      if (out.otpId == null || node.isFocused) out.otpId = id
    } else if (matchesKeyword(probe, USERNAME_HINTS)) {
      if (out.usernameId == null || node.isFocused) {
        out.usernameId = id
        out.usernameText = nodeTextValue(node)
      }
    }
  }

  private fun matchesKeyword(text: String, keywords: Set<String>): Boolean {
    return keywords.any { kw -> text.contains(kw) }
  }

  private fun loadIndexedCardSummaries(): List<CardMetaEntry> {
    val file = File(filesDir, "autofill-cards-profiles.json")
    if (!file.exists()) return emptyList()
    return try {
      val root = org.json.JSONObject(file.readText())
      val arr = root.optJSONArray("cards") ?: return emptyList()
      val out = ArrayList<CardMetaEntry>(arr.length())
      for (i in 0 until arr.length()) {
        val obj = arr.optJSONObject(i) ?: continue
        val itemId = obj.optString("itemId")
        val last4 = obj.optString("last4")
        if (itemId.isEmpty() || last4.isEmpty()) continue
        out.add(
          CardMetaEntry(
            itemId = itemId,
            title = obj.optString("title").ifEmpty { "Payment Card" },
            last4 = last4,
            expMonth = obj.optInt("expMonth", 1),
            expYear = obj.optInt("expYear", 2030),
          ),
        )
      }
      out
    } catch (_: Exception) {
      emptyList()
    }
  }

  private fun loadIndexedProfileSummaries(): List<ProfileMetaEntry> {
    val file = File(filesDir, "autofill-cards-profiles.json")
    if (!file.exists()) return emptyList()
    return try {
      val root = org.json.JSONObject(file.readText())
      val arr = root.optJSONArray("profiles") ?: return emptyList()
      val out = ArrayList<ProfileMetaEntry>(arr.length())
      for (i in 0 until arr.length()) {
        val obj = arr.optJSONObject(i) ?: continue
        val itemId = obj.optString("itemId")
        if (itemId.isEmpty()) continue
        out.add(
          ProfileMetaEntry(
            itemId = itemId,
            title = obj.optString("title").ifEmpty { "Personal Info" },
          ),
        )
      }
      out
    } catch (_: Exception) {
      emptyList()
    }
  }

  private fun loadMatchingEntries(host: String): List<MatchEntry> {
    val normalizedHost = host.trim().lowercase().trimEnd('.')
    if (!isValidRegistrableHost(normalizedHost)) return emptyList()
    val file = File(filesDir, "autofill-index.json")
    if (!file.exists()) return emptyList()
    return try {
      val arr = JSONArray(file.readText())
      val results = mutableListOf<MatchEntry>()
      for (i in 0 until arr.length()) {
        val obj = arr.getJSONObject(i)
        val hosts = obj.optJSONArray("hosts") ?: continue
        val subdomainOnly = obj.optBoolean("subdomainOnly", false)
        var matched = false
        for (j in 0 until hosts.length()) {
          val stored = hosts.optString(j).trim().lowercase().trimEnd('.')
          if (stored.isEmpty()) continue
          if (normalizedHost == stored) {
            matched = true
            break
          }
          if (!subdomainOnly && isValidRegistrableHost(stored) && normalizedHost.endsWith(".$stored")) {
            matched = true
            break
          }
        }
        if (matched) {
          results.add(
            MatchEntry(
              title = obj.optString("title"),
              username = obj.optString("username"),
              itemId = obj.optString("itemId"),
              hasTotp = obj.optBoolean("hasTotp", false),
            ),
          )
        }
      }
      results
    } catch (_: Exception) {
      emptyList()
    }
  }
}
