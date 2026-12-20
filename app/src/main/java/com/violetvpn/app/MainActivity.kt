package com.violetvpn.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.json.JSONObject

/**
 * Main activity for Violet VPN.
 * Hosts the WebView interface, handles VPN & notification permissions,
 * and bridges UI commands to VioletVpnService.
 */
class MainActivity : AppCompatActivity() {

    companion object {
        private const val TAG = "MainActivity"
    }

    private lateinit var webView: WebView
    private var pendingConfigJson: String? = null
    private var receiverRegistered = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService(pendingConfigJson)
        } else {
            notifyWebViewState(VioletVpnService.STATE_DISCONNECTED, "VPN permission denied", false)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) {
            Log.w(TAG, "POST_NOTIFICATIONS permission denied; foreground notification may be hidden")
        }
    }

    private val vpnStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != VioletVpnService.ACTION_VPN_STATE_CHANGED) return
            val state = intent.getStringExtra(VioletVpnService.EXTRA_STATE)
                ?: VioletVpnService.STATE_DISCONNECTED
            val message = intent.getStringExtra(VioletVpnService.EXTRA_MESSAGE) ?: ""
            val libboxActive = intent.getBooleanExtra(VioletVpnService.EXTRA_LIBBOX_ACTIVE, false)
            notifyWebViewState(state, message, libboxActive)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestNotificationPermissionIfNeeded()

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            webViewClient = WebViewClient()
            addJavascriptInterface(VpnJsBridge(), "AndroidVPN")
            loadUrl("file:///android_asset/index.html")
        }
        setContentView(webView)
    }

    override fun onStart() {
        super.onStart()
        if (!receiverRegistered) {
            ContextCompat.registerReceiver(
                this,
                vpnStateReceiver,
                IntentFilter(VioletVpnService.ACTION_VPN_STATE_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            receiverRegistered = true
        }
    }

    override fun onStop() {
        if (receiverRegistered) {
            try {
                unregisterReceiver(vpnStateReceiver)
            } catch (_: Exception) {
            }
            receiverRegistered = false
        }
        super.onStop()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun startVpnService(configJson: String? = null) {
        val intent = Intent(this, VioletVpnService::class.java).apply {
            action = VioletVpnService.ACTION_CONNECT
            if (!configJson.isNullOrBlank()) {
                putExtra(VioletVpnService.EXTRA_CONFIG, configJson)
            }
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, VioletVpnService::class.java).apply {
            action = VioletVpnService.ACTION_DISCONNECT
        }
        startService(intent)
    }

    private fun notifyWebViewState(state: String, message: String, libboxActive: Boolean) {
        val payload = JSONObject()
            .put("state", state)
            .put("message", message)
            .put("libboxActive", libboxActive)
            .toString()
        val js = "if (typeof window.onVpnStateChanged === 'function') { window.onVpnStateChanged($payload); }"
        webView.post {
            webView.evaluateJavascript(js, null)
        }
    }

    /**
     * JavaScript bridge exposed to index.html as window.AndroidVPN.
     */
    inner class VpnJsBridge {

        @JavascriptInterface
        fun connect() {
            connectWithConfig("")
        }

        @JavascriptInterface
        fun connectWithConfig(configJson: String) {
            runOnUiThread {
                pendingConfigJson = configJson
                val prepareIntent = VpnService.prepare(this@MainActivity)
                if (prepareIntent != null) {
                    vpnPermissionLauncher.launch(prepareIntent)
                } else {
                    startVpnService(configJson)
                }
            }
        }

        @JavascriptInterface
        fun disconnect() {
            runOnUiThread {
                stopVpnService()
            }
        }

        @JavascriptInterface
        fun isLibboxAvailable(): Boolean = LibboxBridge.isAvailable()

        @JavascriptInterface
        fun getVpnState(): String = VioletVpnService.currentState
    }
}
