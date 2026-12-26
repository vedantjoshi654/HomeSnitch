package com.homesnitch.app.data

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

class SecurePrefs(context: Context, prefsOverride: SharedPreferences? = null) {
    private val prefs: SharedPreferences = prefsOverride ?: createEncryptedOrFallback(context)

    private fun createEncryptedOrFallback(context: Context): SharedPreferences {
        return runCatching {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                context,
                "homesnitch_secure_prefs",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }.getOrElse {
            context.getSharedPreferences("homesnitch_prefs_fallback", Context.MODE_PRIVATE)
        }
    }

    fun getPairing(): PairingConfig = PairingConfig(
        baseUrl = prefs.getString(KEY_BASE_URL, "") ?: "",
        lanUrl = prefs.getString(KEY_LAN_URL, "") ?: "",
        tailscaleUrl = prefs.getString(KEY_TS_URL, "") ?: "",
        token = prefs.getString(KEY_TOKEN, "") ?: "",
    )

    fun savePairing(cfg: PairingConfig) {
        prefs.edit()
            .putString(KEY_BASE_URL, cfg.baseUrl.trimEnd('/'))
            .putString(KEY_LAN_URL, cfg.lanUrl.trimEnd('/'))
            .putString(KEY_TS_URL, cfg.tailscaleUrl.trimEnd('/'))
            .putString(KEY_TOKEN, cfg.token.trim())
            .apply()
    }

    fun clearPairing() {
        prefs.edit()
            .remove(KEY_BASE_URL)
            .remove(KEY_LAN_URL)
            .remove(KEY_TS_URL)
            .remove(KEY_TOKEN)
            .apply()
    }

    var shieldDesiredOn: Boolean
        get() = prefs.getBoolean(KEY_SHIELD_ON, false)
        set(v) = prefs.edit().putBoolean(KEY_SHIELD_ON, v).apply()

    var useDoHUpstream: Boolean
        get() = prefs.getBoolean(KEY_DOH_UPSTREAM, true)
        set(v) = prefs.edit().putBoolean(KEY_DOH_UPSTREAM, v).apply()

    var dohEndpoint: String
        get() = prefs.getString(KEY_DOH_ENDPOINT, "https://1.1.1.1/dns-query") ?: "https://1.1.1.1/dns-query"
        set(v) = prefs.edit().putString(KEY_DOH_ENDPOINT, v.trim()).apply()

    var udpUpstream: String
        get() = prefs.getString(KEY_UDP_UPSTREAM, "1.1.1.1") ?: "1.1.1.1"
        set(v) = prefs.edit().putString(KEY_UDP_UPSTREAM, v.trim()).apply()

    var excludedApps: Set<String>
        get() = prefs.getStringSet(KEY_EXCLUDED_APPS, emptySet()) ?: emptySet()
        set(v) = prefs.edit().putStringSet(KEY_EXCLUDED_APPS, v).apply()

    var deviceLabel: String
        get() = prefs.getString(KEY_DEVICE_LABEL, "${Build.MANUFACTURER} ${Build.MODEL}".trim()) ?: "Android Device"
        set(v) = prefs.edit().putString(KEY_DEVICE_LABEL, v.trim()).apply()

    var localBypassUntilSec: Long
        get() = prefs.getLong(KEY_LOCAL_BYPASS_UNTIL, 0L)
        set(v) = prefs.edit().putLong(KEY_LOCAL_BYPASS_UNTIL, v).apply()

    companion object {
        private const val KEY_BASE_URL = "pairing_base_url"
        private const val KEY_LAN_URL = "pairing_lan_url"
        private const val KEY_TS_URL = "pairing_ts_url"
        private const val KEY_TOKEN = "pairing_token"
        private const val KEY_SHIELD_ON = "shield_desired_on"
        private const val KEY_DOH_UPSTREAM = "shield_doh_upstream"
        private const val KEY_DOH_ENDPOINT = "shield_doh_endpoint"
        private const val KEY_UDP_UPSTREAM = "shield_udp_upstream"
        private const val KEY_EXCLUDED_APPS = "shield_excluded_apps"
        private const val KEY_DEVICE_LABEL = "android_device_label"
        private const val KEY_LOCAL_BYPASS_UNTIL = "shield_bypass_until"
    }
}
