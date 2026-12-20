package com.violetvpn.app

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Foreground VpnService for Violet VPN.
 *
 * Manages the persistent notification, TUN interface setup, socket protection,
 * default physical network monitoring, sing-box configuration generation, and
 * libbox packet tunneling lifecycle.
 */
class VioletVpnService : VpnService() {

    companion object {
        private const val TAG = "VioletVpnService"

        const val ACTION_CONNECT = "com.violetvpn.app.CONNECT"
        const val ACTION_DISCONNECT = "com.violetvpn.app.DISCONNECT"
        const val ACTION_VPN_STATE_CHANGED = "com.violetvpn.app.VPN_STATE_CHANGED"

        const val EXTRA_CONFIG = "com.violetvpn.app.EXTRA_CONFIG"
        const val EXTRA_STATE = "com.violetvpn.app.EXTRA_STATE"
        const val EXTRA_MESSAGE = "com.violetvpn.app.EXTRA_MESSAGE"
        const val EXTRA_LIBBOX_ACTIVE = "com.violetvpn.app.EXTRA_LIBBOX_ACTIVE"

        const val STATE_DISCONNECTED = "DISCONNECTED"
        const val STATE_CONNECTING = "CONNECTING"
        const val STATE_CONNECTED = "CONNECTED"
        const val STATE_TUN_READY_NO_LIBBOX = "TUN_READY_NO_LIBBOX"
        const val STATE_ERROR = "ERROR"

        private val FREE_SUBSCRIPTION_URLS = listOf(
            "https://raw.githubusercontent.com/Pro2CI/violet-vpn/main/free_nodes.txt"
        )

        @Volatile
        var currentState: String = STATE_DISCONNECTED
            private set

        @Volatile
        var currentMessage: String = ""
            private set
    }

    private val tunnelLock = Any()
    private val executor = Executors.newSingleThreadExecutor()
    private val isShuttingDown = AtomicBoolean(false)

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var connectionToken: Int = 0

    private lateinit var networkMonitor: DefaultNetworkMonitor
    private lateinit var libboxBridge: LibboxBridge

    override fun onCreate() {
        super.onCreate()
        VpnNotificationHelper.ensureChannel(this)
        networkMonitor = DefaultNetworkMonitor(this) { ifaceName, ifaceIndex ->
            libboxBridge.notifyDefaultInterfaceChanged(ifaceName, ifaceIndex)
        }
        libboxBridge = LibboxBridge(
            service = this,
            networkMonitor = networkMonitor,
            onTunOpened = { pfd ->
                synchronized(tunnelLock) {
                    closeVpnInterfaceLocked()
                    vpnInterface = pfd
                }
            },
            onLog = { message ->
                Log.d(TAG, "[libbox] $message")
            }
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpnAndService()
                return START_NOT_STICKY
            }
            else -> {
                isShuttingDown.set(false)
                promoteToForeground(getString(R.string.vpn_status_connecting))
                broadcastState(
                    state = STATE_CONNECTING,
                    message = getString(R.string.vpn_status_connecting),
                    libboxActive = false
                )

                val configJson = intent?.getStringExtra(EXTRA_CONFIG)
                val token = synchronized(tunnelLock) { ++connectionToken }
                executor.execute {
                    startVpn(configJson, token)
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked by system")
        stopVpnAndService()
        super.onRevoke()
    }

    override fun onDestroy() {
        isShuttingDown.set(true)
        synchronized(tunnelLock) {
            connectionToken++
            teardownTunnelLocked()
        }
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun promoteToForeground(statusText: String) {
        val notification = VpnNotificationHelper.buildNotification(this, statusText)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            VpnNotificationHelper.NOTIFICATION_ID,
            notification,
            fgsType
        )
    }

    private fun startVpn(configJson: String?, token: Int) {
        if (isStaleOrStopping(token)) return

        try {
            val selection = selectBestNode(configJson, token)
            if (isStaleOrStopping(token)) return

            Log.i(
                TAG,
                "Selected node ${selection.host}:${selection.port} " +
                    "(ping=${if (selection.pingMs == Int.MAX_VALUE) "timeout" else "${selection.pingMs}ms"})"
            )

            synchronized(tunnelLock) {
                if (isStaleOrStopping(token)) return
                teardownTunnelLocked()
            }

            if (selection.outbound != null && LibboxBridge.isAvailable()) {
                val singBoxConfig = VpnConfig.buildSingBoxConfig(
                    proxyOutbound = selection.outbound,
                    routing = selection.routing
                )
                Log.d(TAG, "Starting libbox with config length=${singBoxConfig.length}")
                networkMonitor.start()
                val started = libboxBridge.start(
                    configJson = singBoxConfig,
                    sessionName = selection.sessionName,
                    routing = selection.routing
                )
                if (isStaleOrStopping(token)) {
                    synchronized(tunnelLock) { teardownTunnelLocked() }
                    return
                }
                if (started) {
                    val statusText = getString(R.string.vpn_status_connected, selection.sessionName)
                    VpnNotificationHelper.updateNotification(this, statusText)
                    broadcastState(STATE_CONNECTED, statusText, libboxActive = true)
                    return
                }
            }

            // Safe fallback when libbox.aar is not yet bundled in app/libs/:
            // Establish the local TUN interface without adding 0.0.0.0/0 so device
            // connectivity is never blackholed while awaiting the native core.
            val fallbackPfd = establishStandbyTun(selection)
            synchronized(tunnelLock) {
                if (isStaleOrStopping(token)) {
                    try {
                        fallbackPfd.close()
                    } catch (_: Exception) {
                    }
                    return
                }
                vpnInterface = fallbackPfd
            }
            networkMonitor.start()

            if (selection.outbound != null) {
                val previewConfig = VpnConfig.buildSingBoxConfig(
                    proxyOutbound = selection.outbound,
                    routing = selection.routing
                )
                Log.i(
                    TAG,
                    "TUN interface ready (libbox.aar missing). Prepared sing-box config (${previewConfig.length} chars)"
                )
            } else {
                Log.i(TAG, "TUN interface ready (libbox.aar missing, no subscription node selected)")
            }

            val statusText = getString(R.string.vpn_status_tun_only, selection.sessionName)
            VpnNotificationHelper.updateNotification(this, statusText)
            broadcastState(STATE_TUN_READY_NO_LIBBOX, statusText, libboxActive = false)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN tunnel", e)
            synchronized(tunnelLock) { teardownTunnelLocked() }
            val errMsg = getString(R.string.vpn_status_error, e.message ?: "unknown")
            VpnNotificationHelper.updateNotification(this, errMsg)
            broadcastState(STATE_ERROR, errMsg, libboxActive = false)
        }
    }

    private fun establishStandbyTun(selection: VpnNodeSelection): ParcelFileDescriptor {
        val builder = Builder()
            .setSession(selection.sessionName)
            .setMtu(VpnConfig.TUN_MTU)
            .addAddress(VpnConfig.TUN_IPV4_ADDRESS, VpnConfig.TUN_IPV4_PREFIX)
            .addAddress(VpnConfig.TUN_IPV6_ADDRESS, VpnConfig.TUN_IPV6_PREFIX)
            .addDnsServer(VpnConfig.DEFAULT_DNS_SERVER)
            .setBlocking(false)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "Unable to exclude self package from standby TUN", e)
        }

        return builder.establish()
            ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
    }

    private fun selectBestNode(configJson: String?, token: Int): VpnNodeSelection {
        val routing = VpnConfig.parseRoutingOptions(configJson)
        val rawLinks = fetchFreeSubscriptionLinks()
        val parsedNodes = rawLinks.mapNotNull { VpnConfig.parseLinkToSingBoxOutbound(it) }

        var bestHost = VpnConfig.DEFAULT_DNS_SERVER
        var bestPort = 443
        var bestPing = Int.MAX_VALUE
        var selectedOutbound: JSONObject? = null
        var sessionName = "Violet VPN (Auto)"

        for (outbound in parsedNodes.take(25)) {
            if (isStaleOrStopping(token)) break
            val host = outbound.optString("server")
            val port = outbound.optInt("server_port", 443)
            if (host.isBlank()) continue
            val rtt = measureTcpPing(host, port, 1200)
            if (rtt in 1 until bestPing) {
                bestPing = rtt
                bestHost = host
                bestPort = port
                selectedOutbound = outbound
                sessionName = "${host.take(16)} (${rtt} ms)"
            }
        }

        // Fall back to the node details passed from the WebView if the subscription was unavailable.
        if (selectedOutbound == null && !configJson.isNullOrBlank()) {
            try {
                val root = JSONObject(configJson)
                val node = root.optJSONObject("node")
                if (node != null) {
                    val country = node.optString("country", "Auto")
                    val proto = root.optString("protocol", "VLESS Reality")
                    val rawLink = node.optString("link", node.optString("uri", ""))
                    if (rawLink.isNotBlank()) {
                        selectedOutbound = VpnConfig.parseLinkToSingBoxOutbound(rawLink)
                    }
                    bestHost = node.optString("host", bestHost)
                    bestPort = node.optInt("port", bestPort)
                    sessionName = "$country • $proto"
                }
            } catch (e: Exception) {
                Log.w(TAG, "Unable to parse WebView VPN config payload", e)
            }
        }

        return VpnNodeSelection(
            sessionName = sessionName,
            host = bestHost,
            port = bestPort,
            pingMs = bestPing,
            outbound = selectedOutbound,
            routing = routing
        )
    }

    private fun fetchFreeSubscriptionLinks(): List<String> {
        val result = mutableListOf<String>()
        for (urlStr in FREE_SUBSCRIPTION_URLS) {
            try {
                val connection = URL(urlStr).openConnection().apply {
                    connectTimeout = 4000
                    readTimeout = 4000
                }
                val raw = connection.getInputStream().bufferedReader().use { it.readText() }.trim()
                val decoded = VpnConfig.tryDecodeBase64(raw)
                decoded.lines()
                    .map { it.trim() }
                    .filter {
                        it.startsWith("vless://") ||
                            it.startsWith("ss://") ||
                            it.startsWith("trojan://")
                    }
                    .forEach { result.add(it) }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to fetch subscription: $urlStr", e)
            }
        }
        return result
    }

    private fun measureTcpPing(host: String, port: Int, timeoutMs: Int): Int {
        val start = System.currentTimeMillis()
        return try {
            Socket().use { socket ->
                protect(socket)
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                (System.currentTimeMillis() - start).toInt().coerceAtLeast(1)
            }
        } catch (_: Exception) {
            -1
        }
    }

    private fun isStaleOrStopping(token: Int): Boolean {
        return isShuttingDown.get() || Thread.currentThread().isInterrupted || token != connectionToken
    }

    private fun stopVpnAndService() {
        isShuttingDown.set(true)
        synchronized(tunnelLock) {
            connectionToken++
            teardownTunnelLocked()
        }
        broadcastState(
            state = STATE_DISCONNECTED,
            message = getString(R.string.vpn_status_disconnected),
            libboxActive = false
        )
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun teardownTunnelLocked() {
        libboxBridge.stop()
        networkMonitor.stop()
        closeVpnInterfaceLocked()
    }

    private fun closeVpnInterfaceLocked() {
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
    }

    private fun broadcastState(state: String, message: String, libboxActive: Boolean) {
        currentState = state
        currentMessage = message
        val intent = Intent(ACTION_VPN_STATE_CHANGED).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATE, state)
            putExtra(EXTRA_MESSAGE, message)
            putExtra(EXTRA_LIBBOX_ACTIVE, libboxActive)
        }
        sendBroadcast(intent)
    }
}
