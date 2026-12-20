package com.violetvpn.app

import android.content.Context
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.File
import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * Compile-safe bridge to io.nekohasekai.libbox (sing-box Android core).
 *
 * When app/libs/libbox.aar is bundled into the APK, this bridge initializes Libbox,
 * registers a PlatformInterface proxy backed by VpnService.Builder + socket protection
 * + default network monitoring, and runs BoxService packet tunneling.
 *
 * When libbox.aar is not yet bundled, [isAvailable] returns false cleanly so the
 * project still builds and the service avoids blackholing device traffic.
 */
class LibboxBridge(
    private val service: VpnService,
    private val networkMonitor: DefaultNetworkMonitor,
    private val onTunOpened: (ParcelFileDescriptor) -> Unit,
    private val onLog: (String) -> Unit
) {

    companion object {
        private const val TAG = "LibboxBridge"
        private const val LIBBOX_CLASS = "io.nekohasekai.libbox.Libbox"
        private const val SETUP_OPTIONS_CLASS = "io.nekohasekai.libbox.SetupOptions"
        private const val PLATFORM_INTERFACE_CLASS = "io.nekohasekai.libbox.PlatformInterface"

        @Volatile
        private var setupCompleted = false

        private val libboxClass: Class<*>? by lazy {
            try {
                Class.forName(LIBBOX_CLASS)
            } catch (_: ClassNotFoundException) {
                null
            }
        }

        fun isAvailable(): Boolean = libboxClass != null
    }

    private var boxServiceInstance: Any? = null
    private var defaultInterfaceListener: Any? = null

    fun ensureSetup(context: Context) {
        if (setupCompleted) return
        val cls = libboxClass ?: return
        try {
            val baseDir = context.filesDir.absolutePath
            val workDir = File(context.filesDir, "sing-box").apply { mkdirs() }.absolutePath
            val tempDir = context.cacheDir.absolutePath

            val setupOptionsClass = Class.forName(SETUP_OPTIONS_CLASS)
            val options = setupOptionsClass.getDeclaredConstructor().newInstance()
            invokeSetter(options, "setBasePath", baseDir)
            invokeSetter(options, "setWorkingPath", workDir)
            invokeSetter(options, "setTempPath", tempDir)
            invokeSetter(options, "setFixAndroidStack", true)

            val setupMethod = cls.methods.firstOrNull {
                it.name == "setup" && it.parameterCount == 1
            }
            if (setupMethod != null) {
                setupMethod.invoke(null, options)
                setupCompleted = true
                Log.i(TAG, "Libbox.setup() completed")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Libbox.setup() failed", e)
        }
    }

    /**
     * Starts the sing-box BoxService instance with the supplied configuration JSON.
     * Returns true if libbox started successfully, false if libbox.aar is not bundled.
     */
    fun start(
        configJson: String,
        sessionName: String,
        routing: RoutingOptions
    ): Boolean {
        val cls = libboxClass ?: return false
        ensureSetup(service)

        val platformInterfaceClass = Class.forName(PLATFORM_INTERFACE_CLASS)
        val platformProxy = Proxy.newProxyInstance(
            platformInterfaceClass.classLoader,
            arrayOf(platformInterfaceClass)
        ) { _, method, args ->
            handlePlatformCallback(method, args, sessionName, routing)
        }

        val newServiceMethod = cls.methods.firstOrNull {
            it.name == "newService" && it.parameterCount == 2
        } ?: throw IllegalStateException("Libbox.newService(String, PlatformInterface) not found")

        val boxService = newServiceMethod.invoke(null, configJson, platformProxy)
            ?: throw IllegalStateException("Libbox.newService returned null")

        val startMethod = boxService.javaClass.getMethod("start")
        startMethod.invoke(boxService)
        boxServiceInstance = boxService
        Log.i(TAG, "libbox BoxService started")
        return true
    }

    fun notifyDefaultInterfaceChanged(interfaceName: String, interfaceIndex: Int) {
        val listener = defaultInterfaceListener ?: return
        try {
            val method = listener.javaClass.methods.firstOrNull {
                it.name == "updateDefaultInterface" && it.parameterCount >= 2
            } ?: return
            when (method.parameterCount) {
                2 -> method.invoke(listener, interfaceName, interfaceIndex)
                4 -> method.invoke(listener, interfaceName, interfaceIndex, false, false)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to notify default interface change to libbox", e)
        }
    }

    fun stop() {
        val instance = boxServiceInstance ?: return
        boxServiceInstance = null
        defaultInterfaceListener = null
        try {
            instance.javaClass.getMethod("close").invoke(instance)
            Log.i(TAG, "libbox BoxService stopped")
        } catch (e: Exception) {
            Log.w(TAG, "Error closing libbox BoxService", e)
        }
    }

    private fun handlePlatformCallback(
        method: Method,
        args: Array<out Any?>?,
        sessionName: String,
        routing: RoutingOptions
    ): Any? {
        return when (method.name) {
            "openTun" -> openTunFromOptions(args?.firstOrNull(), sessionName, routing)
            "autoDetectInterfaceControl" -> {
                val fd = (args?.firstOrNull() as? Number)?.toInt() ?: -1
                if (fd >= 0) {
                    val protected = service.protect(fd)
                    if (!protected) {
                        Log.w(TAG, "VpnService.protect($fd) returned false")
                    }
                }
                null
            }
            "usePlatformAutoDetectInterfaceControl" -> true
            "useProcFS" -> Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
            "findConnectionOwner" -> {
                if (args != null && args.size >= 5) {
                    val protocol = (args[0] as? Number)?.toInt() ?: 0
                    val srcAddr = args[1] as? String ?: ""
                    val srcPort = (args[2] as? Number)?.toInt() ?: 0
                    val dstAddr = args[3] as? String ?: ""
                    val dstPort = (args[4] as? Number)?.toInt() ?: 0
                    networkMonitor.findConnectionOwnerUid(
                        protocol,
                        srcAddr,
                        srcPort,
                        dstAddr,
                        dstPort
                    )
                } else {
                    -1
                }
            }
            "packageNameByUid" -> {
                val uid = (args?.firstOrNull() as? Number)?.toInt() ?: -1
                service.packageManager.getNameForUid(uid) ?: ""
            }
            "uidByPackageName" -> {
                val pkg = args?.firstOrNull() as? String ?: return -1
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        service.packageManager.getPackageUid(
                            pkg,
                            PackageManager.PackageInfoFlags.of(0)
                        )
                    } else {
                        @Suppress("DEPRECATION")
                        service.packageManager.getPackageUid(pkg, 0)
                    }
                } catch (_: Exception) {
                    -1
                }
            }
            "startDefaultInterfaceMonitor" -> {
                defaultInterfaceListener = args?.firstOrNull()
                networkMonitor.start()
                if (networkMonitor.currentInterfaceName.isNotEmpty()) {
                    notifyDefaultInterfaceChanged(
                        networkMonitor.currentInterfaceName,
                        networkMonitor.currentInterfaceIndex
                    )
                }
                null
            }
            "closeDefaultInterfaceMonitor" -> {
                defaultInterfaceListener = null
                networkMonitor.stop()
                null
            }
            "writeLog" -> {
                val message = args?.firstOrNull() as? String
                if (!message.isNullOrBlank()) {
                    onLog(message)
                }
                null
            }
            "underNetworkExtension" -> false
            "includeAllNetworks" -> false
            "clearDNSCache" -> null
            "readWIFIState" -> null
            "sendNotification" -> null
            "getInterfaces" -> null
            "localDNSTransport" -> null
            "systemCertificates" -> null
            "toString" -> "VioletPlatformInterface"
            "hashCode" -> System.identityHashCode(this)
            "equals" -> false
            else -> defaultReturnValue(method.returnType)
        }
    }

    private fun openTunFromOptions(
        tunOptions: Any?,
        sessionName: String,
        routing: RoutingOptions
    ): Int {
        val builder = service.Builder()
            .setSession(sessionName)
            .setMtu(readInt(tunOptions, "getMTU", VpnConfig.TUN_MTU))
            .setBlocking(false)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val inet4Addresses = readStringIterator(tunOptions, "getInet4Address")
        if (inet4Addresses.isNotEmpty()) {
            inet4Addresses.forEach { prefix ->
                addAddressSafely(builder, prefix)
            }
        } else {
            builder.addAddress(VpnConfig.TUN_IPV4_ADDRESS, VpnConfig.TUN_IPV4_PREFIX)
        }

        val inet6Addresses = readStringIterator(tunOptions, "getInet6Address")
        if (inet6Addresses.isNotEmpty()) {
            inet6Addresses.forEach { prefix ->
                addAddressSafely(builder, prefix)
            }
        } else {
            builder.addAddress(VpnConfig.TUN_IPV6_ADDRESS, VpnConfig.TUN_IPV6_PREFIX)
        }

        val autoRoute = readBoolean(tunOptions, "getAutoRoute", true)
        if (autoRoute) {
            val dnsServer = readString(tunOptions, "getDNSServerAddress", VpnConfig.DEFAULT_DNS_SERVER)
            if (dnsServer.isNotBlank()) {
                builder.addDnsServer(dnsServer)
            }

            val inet4Routes = readStringIterator(tunOptions, "getInet4RouteAddress")
            if (inet4Routes.isNotEmpty()) {
                inet4Routes.forEach { route -> addRouteSafely(builder, route) }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            val inet6Routes = readStringIterator(tunOptions, "getInet6RouteAddress")
            if (inet6Routes.isNotEmpty()) {
                inet6Routes.forEach { route -> addRouteSafely(builder, route) }
            } else {
                builder.addRoute("::", 0)
            }
        }

        // Prevent the app's own outbound connections from looping back into the VPN tunnel.
        try {
            builder.addDisallowedApplication(service.packageName)
        } catch (e: Exception) {
            Log.w(TAG, "Unable to exclude self package from VPN", e)
        }

        val excludedPackages = readStringIterator(tunOptions, "getExcludePackage")
            .filterIsInstance<String>()
        excludedPackages.forEach { pkg ->
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: Exception) {
            }
        }

        val includedPackages = readStringIterator(tunOptions, "getIncludePackage")
            .filterIsInstance<String>()
        includedPackages.forEach { pkg ->
            try {
                builder.addAllowedApplication(pkg)
            } catch (_: Exception) {
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
        onTunOpened(pfd)
        return pfd.fd
    }

    private fun addAddressSafely(builder: VpnService.Builder, cidrOrObj: Any) {
        try {
            val (address, prefix) = extractAddressAndPrefix(cidrOrObj) ?: return
            builder.addAddress(address, prefix)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to add TUN address: $cidrOrObj", e)
        }
    }

    private fun addRouteSafely(builder: VpnService.Builder, cidrOrObj: Any) {
        try {
            val (address, prefix) = extractAddressAndPrefix(cidrOrObj) ?: return
            builder.addRoute(address, prefix)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to add TUN route: $cidrOrObj", e)
        }
    }

    private fun extractAddressAndPrefix(item: Any): Pair<String, Int>? {
        return when (item) {
            is String -> {
                val parts = item.split("/")
                if (parts.size == 2) {
                    val prefix = parts[1].toIntOrNull() ?: return null
                    parts[0] to prefix
                } else {
                    null
                }
            }
            else -> {
                val addr = item.javaClass.methods
                    .firstOrNull { it.name == "address" && it.parameterCount == 0 }
                    ?.invoke(item) as? String ?: return null
                val prefix = (item.javaClass.methods
                    .firstOrNull { it.name == "prefix" && it.parameterCount == 0 }
                    ?.invoke(item) as? Number)?.toInt() ?: return null
                addr to prefix
            }
        }
    }

    private fun invokeSetter(target: Any, name: String, value: Any) {
        val method = target.javaClass.methods.firstOrNull {
            it.name == name && it.parameterCount == 1
        } ?: return
        method.invoke(target, value)
    }

    private fun readInt(target: Any?, methodName: String, fallback: Int): Int {
        if (target == null) return fallback
        return try {
            val result = target.javaClass.methods
                .firstOrNull { it.name == methodName && it.parameterCount == 0 }
                ?.invoke(target)
            (result as? Number)?.toInt() ?: fallback
        } catch (_: Exception) {
            fallback
        }
    }

    private fun readBoolean(target: Any?, methodName: String, fallback: Boolean): Boolean {
        if (target == null) return fallback
        return try {
            val result = target.javaClass.methods
                .firstOrNull { it.name == methodName && it.parameterCount == 0 }
                ?.invoke(target)
            result as? Boolean ?: fallback
        } catch (_: Exception) {
            fallback
        }
    }

    private fun readString(target: Any?, methodName: String, fallback: String): String {
        if (target == null) return fallback
        return try {
            val result = target.javaClass.methods
                .firstOrNull { it.name == methodName && it.parameterCount == 0 }
                ?.invoke(target)
            (result as? String)?.takeIf { it.isNotBlank() } ?: fallback
        } catch (_: Exception) {
            fallback
        }
    }

    private fun readStringIterator(target: Any?, methodName: String): List<Any> {
        if (target == null) return emptyList()
        return try {
            val iterator = target.javaClass.methods
                .firstOrNull { it.name == methodName && it.parameterCount == 0 }
                ?.invoke(target) ?: return emptyList()
            val hasNextMethod = iterator.javaClass.methods.firstOrNull {
                it.name == "hasNext" && it.parameterCount == 0
            } ?: return emptyList()
            val nextMethod = iterator.javaClass.methods.firstOrNull {
                it.name == "next" && it.parameterCount == 0
            } ?: return emptyList()

            val items = mutableListOf<Any>()
            while (hasNextMethod.invoke(iterator) as? Boolean == true) {
                nextMethod.invoke(iterator)?.let { items.add(it) }
            }
            items
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun defaultReturnValue(returnType: Class<*>): Any? {
        return when (returnType) {
            java.lang.Boolean.TYPE -> false
            java.lang.Integer.TYPE -> 0
            java.lang.Long.TYPE -> 0L
            java.lang.Double.TYPE -> 0.0
            java.lang.Float.TYPE -> 0f
            java.lang.Short.TYPE -> 0.toShort()
            java.lang.Byte.TYPE -> 0.toByte()
            java.lang.Character.TYPE -> '\u0000'
            else -> null
        }
    }
}
