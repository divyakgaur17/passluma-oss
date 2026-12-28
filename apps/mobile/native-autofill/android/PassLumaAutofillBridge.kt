package com.passluma.app.autofill

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.service.autofill.Dataset
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.RemoteViews
import android.widget.TextView
import android.widget.Toast
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.facebook.react.ReactPackage
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.uimanager.ViewManager
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.passluma.app.R
import org.json.JSONArray
import java.io.File
import java.lang.ref.WeakReference
import java.util.concurrent.Executors

/**
 * Holds the currently pending Android Autofill session when falling back to React Native
 * Master Password unlock.
 */
object PassLumaAutofillSession {
  private var activityRef: WeakReference<PassLumaAutofillActivity>? = null
  private var usernameId: AutofillId? = null
  private var passwordId: AutofillId? = null

  @Synchronized
  fun start(
    activity: PassLumaAutofillActivity,
    username: AutofillId?,
    password: AutofillId?,
  ) {
    activityRef = WeakReference(activity)
    usernameId = username
    passwordId = password
  }

  @Synchronized
  fun isActive(): Boolean = activityRef?.get()?.isFinishing == false

  @Synchronized
  fun complete(packageName: String, username: String, password: String): Boolean {
    val activity = activityRef?.get() ?: return false
    val uId = usernameId
    val pId = passwordId
    clear(activity)

    if (uId == null && pId == null) {
      activity.runOnUiThread {
        activity.setResult(Activity.RESULT_CANCELED)
        activity.finish()
      }
      return false
    }

    val reply = buildFillReply(packageName, uId, pId, username, password)
    activity.runOnUiThread {
      activity.setResult(Activity.RESULT_OK, reply)
      activity.finish()
    }
    return true
  }

  fun buildFillReply(
    packageName: String,
    usernameId: AutofillId?,
    passwordId: AutofillId?,
    username: String,
    password: String,
  ): Intent {
    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
      setTextViewText(android.R.id.text1, "PassLuma")
    }
    val builder = Dataset.Builder(presentation)
    if (usernameId != null && username.isNotEmpty()) {
      builder.setValue(usernameId, AutofillValue.forText(username))
    }
    if (passwordId != null && password.isNotEmpty()) {
      builder.setValue(passwordId, AutofillValue.forText(password))
    }
    return Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build())
  }

  @Synchronized
  fun cancel() {
    val activity = activityRef?.get() ?: return
    clear(activity)
    activity.runOnUiThread {
      activity.setResult(Activity.RESULT_CANCELED)
      activity.finish()
    }
  }

  @Synchronized
  fun clear(activity: PassLumaAutofillActivity) {
    if (activityRef?.get() === activity) {
      activityRef = null
      usernameId = null
      passwordId = null
    }
  }
}

/**
 * Native translucent overlay Activity launched directly on top of Chrome/Brave/apps by
 * `PassLumaAutofillService`:
 * - `mode == "fill"`: shows Android BiometricPrompt right over Chrome, decrypts the single login
 *   from SQLite in <2ms, and fills immediately without ever opening MainActivity.
 * - `mode == "search"`: shows a "Search PassLuma" bottom sheet right over Chrome;
 *   tapping any item authenticates with BiometricPrompt and fills immediately in-place.
 * - Falls back to `passluma://autofill` in MainActivity if biometrics aren't configured or Master
 *   Password is requested.
 */
class PassLumaAutofillActivity : FragmentActivity() {
  private var launchedMain = false
  private var usernameId: AutofillId? = null
  private var passwordId: AutofillId? = null
  private var domain: String? = null
  private var appPkg: String? = null

  private data class IndexEntry(
    val itemId: String,
    val title: String,
    val username: String,
    val hosts: List<String>,
  )

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

    usernameId = readParcelableExtra(PassLumaAutofillService.EXTRA_USERNAME_ID)
    passwordId = readParcelableExtra(PassLumaAutofillService.EXTRA_PASSWORD_ID)
    val itemId = intent.getStringExtra(PassLumaAutofillService.EXTRA_ITEM_ID)
    val mode = intent.getStringExtra(PassLumaAutofillService.EXTRA_MODE) ?: PassLumaAutofillService.MODE_FILL
    domain = intent.getStringExtra(PassLumaAutofillService.EXTRA_DOMAIN)
    appPkg = intent.getStringExtra(PassLumaAutofillService.EXTRA_APP_PACKAGE)

    PassLumaAutofillSession.start(this, usernameId, passwordId)

    if (mode == PassLumaAutofillService.MODE_CARD && !itemId.isNullOrEmpty()) {
      authenticateAndFillSensitive(mode, itemId)
      return
    }
    if (mode == PassLumaAutofillService.MODE_PROFILE && !itemId.isNullOrEmpty()) {
      authenticateAndFillSensitive(mode, itemId)
      return
    }

    if (mode == PassLumaAutofillService.MODE_SEARCH || itemId.isNullOrEmpty()) {
      showSearchBottomSheet()
      return
    }

    if (tryFillFromActiveSession(itemId)) {
      return
    }

    if (canUseNativeBiometricAutofill()) {
      authenticateAndFillItem(itemId)
    } else {
      handoffToMainActivity(itemId)
    }
  }

  override fun onRestart() {
    super.onRestart()
    if (launchedMain && !isFinishing) {
      PassLumaAutofillSession.clear(this)
      setResult(Activity.RESULT_CANCELED)
      finish()
    }
  }

  override fun onDestroy() {
    PassLumaAutofillSession.clear(this)
    super.onDestroy()
  }

  private fun tryFillFromActiveSession(itemId: String): Boolean {
    val active = PassLumaSessionKeyCache.getActiveSession() ?: return false
    val login = try {
      PassLumaNativeCrypto.readAndDecryptSingleLogin(
        this,
        active.rawVaultKey,
        active.context.issuer,
        active.context.subject,
        active.context.vaultId,
        itemId,
      )
    } finally {
      active.rawVaultKey.fill(0)
    } ?: return false

    PassLumaAutofillSession.clear(this)
    autoCopyTotpIfPresent(login.totp)
    val reply = PassLumaAutofillSession.buildFillReply(
      packageName,
      usernameId,
      passwordId,
      login.username,
      login.password,
    )
    setResult(Activity.RESULT_OK, reply)
    finish()
    return true
  }

  private fun autoCopyTotpIfPresent(totpSecret: String?) {
    if (totpSecret.isNullOrBlank()) return
    val code = PassLumaNativeCrypto.generateTotpCode(totpSecret) ?: return
    PassLumaNativeCrypto.copySensitiveToClipboard(this, code, 30_000L)
    Toast.makeText(this, "PassLuma: 2FA code copied", Toast.LENGTH_SHORT).show()
  }

  private fun buildSensitiveDatasetReply(values: List<Pair<AutofillId, String>>): Intent {
    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
      setTextViewText(android.R.id.text1, "PassLuma")
    }
    val builder = Dataset.Builder(presentation)
    for ((id, text) in values) {
      builder.setValue(id, AutofillValue.forText(text))
    }
    return Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build())
  }

  private fun completeSensitiveFill(
    mode: String,
    itemId: String,
    rawVaultKey: ByteArray,
    ctx: PassLumaNativeCrypto.AutofillVaultContext,
  ): Boolean {
    val values = mutableListOf<Pair<AutofillId, String>>()
    if (mode == PassLumaAutofillService.MODE_CARD) {
      val card = PassLumaNativeCrypto.readAndDecryptPaymentCards(
        this,
        rawVaultKey,
        ctx.issuer,
        ctx.subject,
        ctx.vaultId,
      ).firstOrNull { it.itemId == itemId } ?: return false
      val expMm = card.expirationMonth.toString().padStart(2, '0')
      val expYy = (card.expirationYear % 100).toString().padStart(2, '0')
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CC_NAME_ID)?.let {
        if (card.cardholderName.isNotEmpty()) values.add(it to card.cardholderName)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CC_NUMBER_ID)?.let {
        values.add(it to card.cardNumber)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CC_EXP_MONTH_ID)?.let {
        values.add(it to expMm)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CC_EXP_YEAR_ID)?.let {
        values.add(it to card.expirationYear.toString())
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CC_EXP_DATE_ID)?.let {
        values.add(it to "$expMm/$expYy")
      }
    } else {
      val profile = PassLumaNativeCrypto.readAndDecryptPersonalProfiles(
        this,
        rawVaultKey,
        ctx.issuer,
        ctx.subject,
        ctx.vaultId,
      ).firstOrNull { it.itemId == itemId } ?: return false
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_FULL_NAME_ID)?.let {
        if (profile.fullName.isNotEmpty()) values.add(it to profile.fullName)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_EMAIL_ID)?.let {
        if (profile.email.isNotEmpty()) values.add(it to profile.email)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_PHONE_ID)?.let {
        if (profile.phone.isNotEmpty()) values.add(it to profile.phone)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_STREET_ID)?.let {
        if (profile.street.isNotEmpty()) values.add(it to profile.street)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_CITY_ID)?.let {
        if (profile.city.isNotEmpty()) values.add(it to profile.city)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_STATE_ID)?.let {
        if (profile.state.isNotEmpty()) values.add(it to profile.state)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_POSTAL_CODE_ID)?.let {
        if (profile.postalCode.isNotEmpty()) values.add(it to profile.postalCode)
      }
      readParcelableExtra<AutofillId>(PassLumaAutofillService.EXTRA_COUNTRY_ID)?.let {
        if (profile.country.isNotEmpty()) values.add(it to profile.country)
      }
    }
    if (values.isEmpty()) return false
    PassLumaAutofillSession.clear(this)
    setResult(Activity.RESULT_OK, buildSensitiveDatasetReply(values))
    finish()
    return true
  }

  private fun authenticateAndFillSensitive(mode: String, itemId: String) {
    val label = if (mode == PassLumaAutofillService.MODE_CARD) "payment card" else "personal info"
    val targetLabel = domain ?: appPkg ?: "this app"
    if (canUseNativeBiometricAutofill()) {
      val cipher = PassLumaNativeCrypto.createBiometricDecryptCipher(this)
      val vaultCtx = PassLumaNativeCrypto.getAutofillVaultContext(this)
      if (cipher != null && vaultCtx != null) {
        val prompt = BiometricPrompt(
          this,
          ContextCompat.getMainExecutor(this),
          object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
              val authedCipher = result.cryptoObject?.cipher
              val rawKey = authedCipher?.let {
                PassLumaNativeCrypto.unwrapVaultKey(this@PassLumaAutofillActivity, it)
              }
              if (rawKey == null) {
                setResult(Activity.RESULT_CANCELED)
                finish()
                return
              }
              val ok = try {
                completeSensitiveFill(mode, itemId, rawKey, vaultCtx)
              } finally {
                rawKey.fill(0)
              }
              if (!ok) {
                setResult(Activity.RESULT_CANCELED)
                finish()
              }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
              PassLumaAutofillSession.clear(this@PassLumaAutofillActivity)
              setResult(Activity.RESULT_CANCELED)
              finish()
            }
          },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
          .setTitle("Fill $label with PassLuma")
          .setSubtitle("Verify to fill into $targetLabel")
          .setNegativeButtonText("Cancel")
          .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
          .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        return
      }
    }

    // Fallback when hardware biometrics aren't configured: require explicit confirmation
    // in PassLuma's FLAG_SECURE dialog before releasing sensitive card/profile data.
    val active = PassLumaSessionKeyCache.getActiveSession()
    if (active == null) {
      setResult(Activity.RESULT_CANCELED)
      finish()
      return
    }
    active.rawVaultKey.fill(0)
    AlertDialog.Builder(this)
      .setTitle("Fill $label?")
      .setMessage("Allow PassLuma to fill your $label into $targetLabel?")
      .setPositiveButton("Fill") { _, _ ->
        val session = PassLumaSessionKeyCache.getActiveSession()
        if (session == null) {
          setResult(Activity.RESULT_CANCELED)
          finish()
          return@setPositiveButton
        }
        val ok = try {
          completeSensitiveFill(mode, itemId, session.rawVaultKey, session.context)
        } finally {
          session.rawVaultKey.fill(0)
        }
        if (!ok) {
          setResult(Activity.RESULT_CANCELED)
          finish()
        }
      }
      .setNegativeButton("Cancel") { _, _ ->
        setResult(Activity.RESULT_CANCELED)
        finish()
      }
      .setOnCancelListener {
        setResult(Activity.RESULT_CANCELED)
        finish()
      }
      .show()
  }

  private fun canUseNativeBiometricAutofill(): Boolean {
    if (!PassLumaNativeCrypto.hasBiometricAutofillKey(this)) return false
    val status = BiometricManager.from(this)
      .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    return status == BiometricManager.BIOMETRIC_SUCCESS
  }

  private fun authenticateAndFillItem(itemId: String) {
    val cipher = PassLumaNativeCrypto.createBiometricDecryptCipher(this)
    val vaultCtx = PassLumaNativeCrypto.getAutofillVaultContext(this)
    if (cipher == null || vaultCtx == null) {
      handoffToMainActivity(itemId)
      return
    }

    val prompt = BiometricPrompt(
      this,
      ContextCompat.getMainExecutor(this),
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val authedCipher = result.cryptoObject?.cipher
          if (authedCipher == null) {
            handoffToMainActivity(itemId)
            return
          }
          val rawKey = PassLumaNativeCrypto.unwrapVaultKey(this@PassLumaAutofillActivity, authedCipher)
          if (rawKey == null) {
            handoffToMainActivity(itemId)
            return
          }
          val login = try {
            // Keep RAM session unlocked for the user's configured Auto-lock timeout
            PassLumaSessionKeyCache.unlock(
              rawKey,
              vaultCtx,
              PassLumaNativeCrypto.getAutoLockTimeoutMs(this@PassLumaAutofillActivity),
            )
            PassLumaNativeCrypto.readAndDecryptSingleLogin(
              this@PassLumaAutofillActivity,
              rawKey,
              vaultCtx.issuer,
              vaultCtx.subject,
              vaultCtx.vaultId,
              itemId,
            )
          } finally {
            rawKey.fill(0)
          }

          if (login == null) {
            handoffToMainActivity(itemId)
            return
          }

          PassLumaAutofillSession.clear(this@PassLumaAutofillActivity)
          autoCopyTotpIfPresent(login.totp)
          val reply = PassLumaAutofillSession.buildFillReply(
            packageName,
            usernameId,
            passwordId,
            login.username,
            login.password,
          )
          setResult(Activity.RESULT_OK, reply)
          finish()
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON) {
            handoffToMainActivity(itemId)
          } else {
            PassLumaAutofillSession.clear(this@PassLumaAutofillActivity)
            setResult(Activity.RESULT_CANCELED)
            finish()
          }
        }
      },
    )

    val info = BiometricPrompt.PromptInfo.Builder()
      .setTitle("Autofill with PassLuma")
      .setSubtitle(domain ?: "Verify your identity to fill password")
      .setNegativeButtonText("Use Master Password")
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .build()

    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
  }

  private fun handoffToMainActivity(itemId: String?) {
    val uriBuilder = Uri.Builder()
      .scheme("passluma")
      .authority("autofill")
      .appendQueryParameter("session", "1")
    if (!itemId.isNullOrEmpty()) uriBuilder.appendQueryParameter("itemId", itemId)
    if (!domain.isNullOrEmpty()) uriBuilder.appendQueryParameter("domain", domain)
    if (!appPkg.isNullOrEmpty()) uriBuilder.appendQueryParameter("app", appPkg)

    val mainIntent = Intent(Intent.ACTION_VIEW, uriBuilder.build()).apply {
      setPackage(packageName)
    }
    launchedMain = true
    startActivity(mainIntent)
  }

  private fun dp(value: Int): Int =
    TypedValue.applyDimension(
      TypedValue.COMPLEX_UNIT_DIP,
      value.toFloat(),
      resources.displayMetrics,
    ).toInt()

  private fun loadAllIndexEntries(): List<IndexEntry> {
    val file = File(filesDir, "autofill-index.json")
    if (!file.exists()) return emptyList()
    return try {
      val arr = JSONArray(file.readText())
      val list = ArrayList<IndexEntry>(arr.length())
      for (i in 0 until arr.length()) {
        val obj = arr.getJSONObject(i)
        val hostsArr = obj.optJSONArray("hosts")
        val hosts = mutableListOf<String>()
        if (hostsArr != null) {
          for (j in 0 until hostsArr.length()) {
            hosts.add(hostsArr.optString(j).lowercase())
          }
        }
        list.add(
          IndexEntry(
            itemId = obj.optString("itemId"),
            title = obj.optString("title"),
            username = obj.optString("username"),
            hosts = hosts,
          ),
        )
      }
      val d = domain?.lowercase()
      if (!d.isNullOrEmpty()) {
        list.sortBy { entry ->
          if (entry.hosts.any { h -> d == h || d.endsWith(".$h") || h.contains(d) }) 0 else 1
        }
      }
      list
    } catch (_: Exception) {
      emptyList()
    }
  }

  private fun showSearchBottomSheet() {
    val allEntries = loadAllIndexEntries()
    val filtered = ArrayList<IndexEntry>(allEntries)

    val root = FrameLayout(this).apply {
      layoutParams = FrameLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.MATCH_PARENT,
      )
      setOnClickListener {
        setResult(Activity.RESULT_CANCELED)
        finish()
      }
    }

    val sheetHeight = (resources.displayMetrics.heightPixels * 0.72f).toInt()
    val sheet = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      isClickable = true
      background = GradientDrawable().apply {
        setColor(Color.parseColor("#13171B"))
        cornerRadii = floatArrayOf(
          dp(24).toFloat(), dp(24).toFloat(),
          dp(24).toFloat(), dp(24).toFloat(),
          0f, 0f, 0f, 0f,
        )
      }
      setPadding(dp(16), dp(10), dp(16), dp(16))
      layoutParams = FrameLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        sheetHeight,
        Gravity.BOTTOM,
      )
    }

    // Drag handle
    val handle = View(this).apply {
      background = GradientDrawable().apply {
        setColor(Color.parseColor("#3B424A"))
        cornerRadius = dp(3).toFloat()
      }
      layoutParams = LinearLayout.LayoutParams(dp(40), dp(4)).apply {
        gravity = Gravity.CENTER_HORIZONTAL
        bottomMargin = dp(14)
      }
    }
    sheet.addView(handle)

    // Header row
    val header = LinearLayout(this).apply {
      orientation = LinearLayout.HORIZONTAL
      gravity = Gravity.CENTER_VERTICAL
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      ).apply { bottomMargin = dp(12) }
    }
    val logo = ImageView(this).apply {
      setImageResource(R.mipmap.ic_launcher)
      layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply {
        marginEnd = dp(10)
      }
    }
    val titleView = TextView(this).apply {
      text = if (domain != null) "Search PassLuma · $domain" else "Search PassLuma"
      setTextColor(Color.WHITE)
      textSize = 17f
      setTypeface(null, Typeface.BOLD)
      maxLines = 1
      ellipsize = TextUtils.TruncateAt.END
      layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    val closeBtn = TextView(this).apply {
      text = "✕"
      setTextColor(Color.parseColor("#9BA3AC"))
      textSize = 18f
      setPadding(dp(12), dp(4), dp(4), dp(4))
      setOnClickListener {
        setResult(Activity.RESULT_CANCELED)
        finish()
      }
    }
    header.addView(logo)
    header.addView(titleView)
    header.addView(closeBtn)
    sheet.addView(header)

    // Search input
    val searchInput = EditText(this).apply {
      hint = "Search logins..."
      setHintTextColor(Color.parseColor("#8B949E"))
      setTextColor(Color.WHITE)
      textSize = 15f
      isSingleLine = true
      background = GradientDrawable().apply {
        setColor(Color.parseColor("#1E2226"))
        setStroke(dp(1), Color.parseColor("#2B3137"))
        cornerRadius = dp(999).toFloat()
      }
      setPadding(dp(16), dp(11), dp(16), dp(11))
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      ).apply { bottomMargin = dp(12) }
    }
    sheet.addView(searchInput)

    // Results list
    val adapter = object : BaseAdapter() {
      override fun getCount(): Int = filtered.size
      override fun getItem(position: Int): IndexEntry = filtered[position]
      override fun getItemId(position: Int): Long = position.toLong()
      override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
        val entry = filtered[position]
        val row = (convertView as? LinearLayout) ?: LinearLayout(this@PassLumaAutofillActivity).apply {
          orientation = LinearLayout.VERTICAL
          background = GradientDrawable().apply {
            setColor(Color.parseColor("#1E2226"))
            cornerRadius = dp(14).toFloat()
          }
          setPadding(dp(14), dp(12), dp(14), dp(12))
          val t1 = TextView(this@PassLumaAutofillActivity).apply {
            id = android.R.id.text1
            setTextColor(Color.WHITE)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
          }
          val t2 = TextView(this@PassLumaAutofillActivity).apply {
            id = android.R.id.text2
            setTextColor(Color.parseColor("#9BA3AC"))
            textSize = 13f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
          }
          addView(t1)
          addView(t2)
        }
        row.findViewById<TextView>(android.R.id.text1).text = entry.title
        row.findViewById<TextView>(android.R.id.text2).text =
          entry.username.ifEmpty { entry.hosts.firstOrNull() ?: "PassLuma login" }
        return row
      }
    }

    val listView = ListView(this).apply {
      this.adapter = adapter
      divider = null
      dividerHeight = dp(8)
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        0,
        1f,
      )
      setOnItemClickListener { _, _, position, _ ->
        val selected = filtered.getOrNull(position) ?: return@setOnItemClickListener
        if (tryFillFromActiveSession(selected.itemId)) {
          return@setOnItemClickListener
        }
        if (canUseNativeBiometricAutofill()) {
          authenticateAndFillItem(selected.itemId)
        } else {
          handoffToMainActivity(selected.itemId)
        }
      }
    }
    sheet.addView(listView)

    searchInput.addTextChangedListener(object : TextWatcher {
      override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
      override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
      override fun afterTextChanged(s: Editable?) {
        val q = s?.toString()?.trim()?.lowercase() ?: ""
        filtered.clear()
        if (q.isEmpty()) {
          filtered.addAll(allEntries)
        } else {
          for (e in allEntries) {
            if (
              e.title.lowercase().contains(q) ||
              e.username.lowercase().contains(q) ||
              e.hosts.any { it.contains(q) }
            ) {
              filtered.add(e)
            }
          }
        }
        adapter.notifyDataSetChanged()
      }
    })

    root.addView(sheet)
    setContentView(root)
  }

  @Suppress("DEPRECATION")
  private inline fun <reified T : android.os.Parcelable> readParcelableExtra(key: String): T? {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      intent.getParcelableExtra(key, T::class.java)
    } else {
      intent.getParcelableExtra(key)
    }
  }
}

/**
 * React Native native module for:
 * - Fast native AES-256-GCM bulk SQLite vault decryption (10-30x faster than JS bridge)
 * - Hardware-backed Android Keystore biometric key caching for zero-redirect Autofill
 * - Android Autofill & Chromium 3P Autofill status detection and settings deep-links
 */
class PassLumaAutofillModule(
  private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext) {

  companion object {
    private val IO_EXECUTOR = Executors.newSingleThreadExecutor()
    private val CHROMIUM_BROWSERS = listOf(
      "com.android.chrome" to "Google Chrome",
      "com.chrome.beta" to "Chrome Beta",
      "com.chrome.dev" to "Chrome Dev",
      "com.brave.browser" to "Brave",
      "com.microsoft.emmx" to "Microsoft Edge",
      "com.vivaldi.browser" to "Vivaldi",
      "com.opera.browser" to "Opera",
    )
  }

  override fun getName(): String = "PassLumaAutofill"

  @ReactMethod
  fun decryptAllVaultEntries(
    vaultKeyBase64Url: String,
    issuer: String,
    subject: String,
    vaultId: String,
    promise: Promise,
  ) {
    IO_EXECUTOR.execute {
      val rawKey = try {
        PassLumaNativeCrypto.decodeBase64Url(vaultKeyBase64Url)
      } catch (err: Exception) {
        promise.reject("INVALID_KEY", err.message, err)
        return@execute
      }
      try {
        val json = PassLumaNativeCrypto.readAndDecryptAllEntriesJson(
          reactContext,
          rawKey,
          issuer,
          subject,
          vaultId,
        )
        promise.resolve(json)
      } catch (err: Exception) {
        promise.reject("DECRYPT_ERROR", err.message, err)
      } finally {
        rawKey.fill(0)
      }
    }
  }

  @ReactMethod
  fun cacheAutofillVaultContext(
    vaultKeyBase64Url: String,
    issuer: String,
    subject: String,
    vaultId: String,
    promise: Promise,
  ) {
    IO_EXECUTOR.execute {
      val rawKey = try {
        PassLumaNativeCrypto.decodeBase64Url(vaultKeyBase64Url)
      } catch (err: Exception) {
        promise.resolve(false)
        return@execute
      }
      try {
        val ok = PassLumaNativeCrypto.cacheBiometricAutofillKey(
          reactContext,
          rawKey,
          issuer,
          subject,
          vaultId,
        )
        promise.resolve(ok)
      } finally {
        rawKey.fill(0)
      }
    }
  }

  @ReactMethod
  fun setUnlockedSession(
    vaultKeyBase64Url: String,
    issuer: String,
    subject: String,
    vaultId: String,
    autoLockTimeoutMs: Double,
    promise: Promise,
  ) {
    IO_EXECUTOR.execute {
      val rawKey = try {
        PassLumaNativeCrypto.decodeBase64Url(vaultKeyBase64Url)
      } catch (_: Exception) {
        promise.resolve(false)
        return@execute
      }
      try {
        val timeout = autoLockTimeoutMs.toLong()
        PassLumaNativeCrypto.setAutoLockTimeoutMs(reactContext, timeout)
        PassLumaSessionKeyCache.unlock(
          rawKey,
          PassLumaNativeCrypto.AutofillVaultContext(issuer, subject, vaultId),
          timeout,
        )
        promise.resolve(true)
      } finally {
        rawKey.fill(0)
      }
    }
  }

  @ReactMethod
  fun clearUnlockedSession(promise: Promise) {
    PassLumaSessionKeyCache.lock()
    promise.resolve(true)
  }

  @ReactMethod
  fun getAutoLockTimeoutMs(promise: Promise) {
    promise.resolve(PassLumaNativeCrypto.getAutoLockTimeoutMs(reactContext).toDouble())
  }

  @ReactMethod
  fun hasHardwareDPoPKey(promise: Promise) {
    IO_EXECUTOR.execute {
      promise.resolve(PassLumaNativeCrypto.hasHardwareDPoPKey())
    }
  }

  @ReactMethod
  fun getOrCreateHardwareDPoPPublicJwk(promise: Promise) {
    IO_EXECUTOR.execute {
      val xy = PassLumaNativeCrypto.getOrCreateHardwareDPoPPublicJwk()
      if (xy == null) {
        promise.resolve(null)
        return@execute
      }
      val map = Arguments.createMap().apply {
        putString("kty", "EC")
        putString("crv", "P-256")
        putString("x", xy.first)
        putString("y", xy.second)
      }
      promise.resolve(map)
    }
  }

  @ReactMethod
  fun signWithHardwareDPoP(payloadBase64Url: String, promise: Promise) {
    IO_EXECUTOR.execute {
      val data = try {
        PassLumaNativeCrypto.decodeBase64Url(payloadBase64Url)
      } catch (err: Exception) {
        promise.reject("DPOP_INVALID_INPUT", err.message, err)
        return@execute
      }
      val sig = PassLumaNativeCrypto.signWithHardwareDPoP(data)
      if (sig == null) {
        promise.reject("DPOP_SIGN_FAILED", "Hardware Keystore ES256 signing failed")
        return@execute
      }
      promise.resolve(PassLumaNativeCrypto.encodeBase64Url(sig))
    }
  }

  @ReactMethod
  fun deleteHardwareDPoPKey(promise: Promise) {
    IO_EXECUTOR.execute {
      PassLumaNativeCrypto.deleteHardwareDPoPKey()
      promise.resolve(true)
    }
  }

  @ReactMethod
  fun copySensitiveText(text: String, clearAfterMs: Double, promise: Promise) {
    PassLumaNativeCrypto.copySensitiveToClipboard(reactContext, text, clearAfterMs.toLong())
    promise.resolve(true)
  }

  @ReactMethod
  fun setAutoLockTimeoutMs(timeoutMs: Double, promise: Promise) {
    PassLumaNativeCrypto.setAutoLockTimeoutMs(reactContext, timeoutMs.toLong())
    promise.resolve(true)
  }

  @ReactMethod
  fun clearAutofillVaultContext(promise: Promise) {
    IO_EXECUTOR.execute {
      PassLumaNativeCrypto.clearBiometricAutofillKey(reactContext)
      PassLumaPasskeyStore.clearAll(reactContext)
      promise.resolve(true)
    }
  }

  @ReactMethod
  fun syncAndroidPasskeys(passkeysJson: String, promise: Promise) {
    IO_EXECUTOR.execute {
      PassLumaPasskeyStore.replaceSyncedPasskeys(reactContext, passkeysJson)
      promise.resolve(true)
    }
  }

  @ReactMethod
  fun drainPendingPasskeySaves(promise: Promise) {
    IO_EXECUTOR.execute {
      promise.resolve(PassLumaPasskeyStore.drainPendingPasskeys(reactContext))
    }
  }

  @ReactMethod
  fun clearAndroidPasskeys(promise: Promise) {
    IO_EXECUTOR.execute {
      PassLumaPasskeyStore.clearAll(reactContext)
      promise.resolve(true)
    }
  }

  @ReactMethod
  fun isAutofillServiceEnabled(promise: Promise) {
    try {
      val manager = reactContext.getSystemService(AutofillManager::class.java)
      promise.resolve(manager?.hasEnabledAutofillServices() == true)
    } catch (_: Exception) {
      promise.resolve(false)
    }
  }

  @ReactMethod
  fun openAutofillSettings(promise: Promise) {
    try {
      val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
        data = Uri.parse("package:${reactContext.packageName}")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      }
      val activity = reactContext.currentActivity
      if (activity != null) {
        activity.startActivity(intent)
      } else {
        reactContext.startActivity(intent)
      }
      promise.resolve(true)
    } catch (_: Exception) {
      try {
        val fallback = Intent(Settings.ACTION_SETTINGS).apply {
          addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        reactContext.startActivity(fallback)
        promise.resolve(true)
      } catch (err: Exception) {
        promise.reject("AUTOFILL_SETTINGS_ERROR", err.message, err)
      }
    }
  }

  @ReactMethod
  fun getBrowserAutofillStatuses(promise: Promise) {
    val result = Arguments.createArray()
    val pm = reactContext.packageManager
    for ((pkg, fallbackName) in CHROMIUM_BROWSERS) {
      val appInfo = try {
        pm.getApplicationInfo(pkg, 0)
      } catch (_: Exception) {
        null
      } ?: continue

      val prefIntent = buildBrowserAutofillIntent(pkg)
      val supportsSettings = prefIntent.resolveActivity(pm) != null
      val thirdPartyEnabled = queryChromiumThirdPartyState(pkg)

      if (!supportsSettings && thirdPartyEnabled == null) continue

      val label = pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { fallbackName } ?: fallbackName
      val map = Arguments.createMap().apply {
        putString("packageName", pkg)
        putString("label", label)
        putBoolean("thirdPartyEnabled", thirdPartyEnabled == true)
        putBoolean("statusKnown", thirdPartyEnabled != null)
        putBoolean("supportsSettings", supportsSettings)
      }
      result.pushMap(map)
    }
    promise.resolve(result)
  }

  @ReactMethod
  fun openBrowserAutofillSettings(packageName: String, promise: Promise) {
    try {
      val intent = buildBrowserAutofillIntent(packageName)
      if (intent.resolveActivity(reactContext.packageManager) != null) {
        reactContext.startActivity(intent)
        promise.resolve(true)
        return
      }
      val launch = reactContext.packageManager.getLaunchIntentForPackage(packageName)
      if (launch != null) {
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        reactContext.startActivity(launch)
        promise.resolve(true)
        return
      }
      promise.resolve(false)
    } catch (err: Exception) {
      promise.reject("BROWSER_SETTINGS_ERROR", err.message, err)
    }
  }

  @ReactMethod
  fun hasActiveAutofillSession(promise: Promise) {
    promise.resolve(PassLumaAutofillSession.isActive())
  }

  @ReactMethod
  fun completeAutofill(username: String, password: String, promise: Promise) {
    val ok = PassLumaAutofillSession.complete(reactContext.packageName, username, password)
    if (ok) {
      val current = reactContext.currentActivity
      current?.runOnUiThread { current.moveTaskToBack(true) }
    }
    promise.resolve(ok)
  }

  @ReactMethod
  fun requestPlayIntegrityToken(
    nonceBase64Url: String,
    cloudProjectNumber: String,
    promise: Promise,
  ) {
    try {
      val manager = IntegrityManagerFactory.create(reactContext)
      val builder = IntegrityTokenRequest.builder().setNonce(nonceBase64Url)
      val parsedProject = cloudProjectNumber.trim().toLongOrNull()
      if (parsedProject != null && parsedProject > 0L) {
        builder.setCloudProjectNumber(parsedProject)
      }
      manager.requestIntegrityToken(builder.build())
        .addOnSuccessListener { response ->
          val token = response.token()
          if (token.isNullOrBlank()) {
            promise.reject("PLAY_INTEGRITY_EMPTY", "Play Integrity returned an empty token")
          } else {
            promise.resolve(token)
          }
        }
        .addOnFailureListener { err ->
          promise.reject("PLAY_INTEGRITY_ERROR", err.message ?: "Play Integrity failed", err)
        }
    } catch (err: Exception) {
      promise.reject("PLAY_INTEGRITY_ERROR", err.message ?: "Play Integrity unavailable", err)
    }
  }

  @ReactMethod
  fun cancelAutofill(promise: Promise) {
    PassLumaAutofillSession.cancel()
    val current = reactContext.currentActivity
    current?.runOnUiThread { current.moveTaskToBack(true) }
    promise.resolve(true)
  }

  private fun buildBrowserAutofillIntent(packageName: String): Intent {
    return Intent(Intent.ACTION_APPLICATION_PREFERENCES).apply {
      addCategory(Intent.CATEGORY_DEFAULT)
      addCategory(Intent.CATEGORY_APP_BROWSER)
      addCategory(Intent.CATEGORY_PREFERENCE)
      setPackage(packageName)
      addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
  }

  private fun queryChromiumThirdPartyState(packageName: String): Boolean? {
    val uri = Uri.parse(
      "content://$packageName.AutofillThirdPartyModeContentProvider/autofill_third_party_mode",
    )
    return try {
      reactContext.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
        if (!cursor.moveToFirst()) return null
        val colIdx = cursor.getColumnIndex("autofill_third_party_state")
          .takeIf { it >= 0 } ?: 0
        cursor.getInt(colIdx) == 1
      }
    } catch (_: Exception) {
      null
    }
  }
}

class PassLumaAutofillPackage : ReactPackage {
  override fun createNativeModules(
    reactContext: ReactApplicationContext,
  ): List<NativeModule> = listOf(PassLumaAutofillModule(reactContext))

  override fun createViewManagers(
    reactContext: ReactApplicationContext,
  ): List<ViewManager<*, *>> = emptyList()
}
