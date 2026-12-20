package com.violetvpn.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.util.Log
import java.net.InetSocketAddress

/**
 * Monitors the active physical default network so libbox can bind outbound
 * traffic to the underlying interface and avoid routing loops.
 */
class DefaultNetworkMonitor(
    context: Context,
    private val onInterfaceChanged: (interfaceName: String, interfaceIndex: Int) -> Unit
) {

    companion object {
        private const val TAG = "DefaultNetworkMonitor"
    }

    private val connectivityManager =
        context.getSystemService(ConnectivityManager::class.java)

    @Volatile
    private var registered = false

    @Volatile
    var currentNetwork: Network? = null
        private set

    @Volatile
    var currentInterfaceName: String = ""
        private set

    @Volatile
    var currentInterfaceIndex: Int = -1
        private set

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            updateNetworkInfo(network)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            updateNetworkInfo(network, linkProperties)
        }

        override fun onLost(network: Network) {
            if (currentNetwork == network) {
                currentNetwork = null
                currentInterfaceName = ""
                currentInterfaceIndex = -1
                onInterfaceChanged("", -1)
            }
        }
    }

    fun start() {
        if (registered || connectivityManager == null) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            connectivityManager.registerNetworkCallback(request, networkCallback)
            registered = true
            connectivityManager.activeNetwork?.let { active ->
                val caps = connectivityManager.getNetworkCapabilities(active)
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false) {
                    updateNetworkInfo(active)
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Unable to register default network callback", e)
        }
    }

    fun stop() {
        if (!registered || connectivityManager == null) return
        try {
            connectivityManager.unregisterNetworkCallback(networkCallback)
        } catch (e: Exception) {
            Log.w(TAG, "Error unregistering default network callback", e)
        } finally {
            registered = false
            currentNetwork = null
            currentInterfaceName = ""
            currentInterfaceIndex = -1
        }
    }

    fun findConnectionOwnerUid(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || connectivityManager == null) {
            return -1
        }
        return try {
            connectivityManager.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort)
            )
        } catch (_: Exception) {
            -1
        }
    }

    private fun updateNetworkInfo(
        network: Network,
        knownProps: LinkProperties? = null
    ) {
        val manager = connectivityManager ?: return
        val caps = manager.getNetworkCapabilities(network)
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return
        }
        val linkProps = knownProps ?: manager.getLinkProperties(network) ?: return
        val ifaceName = linkProps.interfaceName ?: return
        val ifaceIndex = resolveInterfaceIndex(ifaceName)
        if (network != currentNetwork || ifaceName != currentInterfaceName || ifaceIndex != currentInterfaceIndex) {
            currentNetwork = network
            currentInterfaceName = ifaceName
            currentInterfaceIndex = ifaceIndex
            onInterfaceChanged(ifaceName, ifaceIndex)
        }
    }

    private fun resolveInterfaceIndex(interfaceName: String): Int {
        return try {
            java.net.NetworkInterface.getByName(interfaceName)?.index ?: -1
        } catch (_: Exception) {
            -1
        }
    }
}
