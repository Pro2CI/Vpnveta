package com.violetvpn.app

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

data class RoutingOptions(
    val banksDirect: Boolean = true,
    val killSwitch: Boolean = true,
    val whitelistBypass: Boolean = false,
    val gamingLowPing: Boolean = false
)

data class VpnNodeSelection(
    val sessionName: String,
    val host: String,
    val port: Int,
    val pingMs: Int,
    val outbound: JSONObject?,
    val routing: RoutingOptions
)

/**
 * Parses subscription URIs (vless://, trojan://, ss://), WebView JSON payloads,
 * and constructs sing-box configurations suitable for libbox.
 */
object VpnConfig {

    const val TUN_INTERFACE_NAME = "tun0"
    const val TUN_IPV4_ADDRESS = "10.10.0.2"
    const val TUN_IPV4_PREFIX = 30
    const val TUN_IPV4_CIDR = "$TUN_IPV4_ADDRESS/$TUN_IPV4_PREFIX"
    const val TUN_IPV6_ADDRESS = "fdfe:dcba:9876::1"
    const val TUN_IPV6_PREFIX = 126
    const val TUN_IPV6_CIDR = "$TUN_IPV6_ADDRESS/$TUN_IPV6_PREFIX"
    const val TUN_MTU = 9000
    const val DEFAULT_DNS_SERVER = "1.1.1.1"
    const val DIRECT_DNS_SERVER = "77.88.8.8"

    fun parseRoutingOptions(configJson: String?): RoutingOptions {
        if (configJson.isNullOrBlank()) return RoutingOptions()
        return try {
            val routingObj = JSONObject(configJson).optJSONObject("routing")
                ?: return RoutingOptions()
            RoutingOptions(
                banksDirect = routingObj.optBoolean("banksDirect", true),
                killSwitch = routingObj.optBoolean("killSwitch", true),
                whitelistBypass = routingObj.optBoolean("whitelistBypass", false),
                gamingLowPing = routingObj.optBoolean("gamingLowPing", false)
            )
        } catch (_: Exception) {
            RoutingOptions()
        }
    }

    fun tryDecodeBase64(input: String): String {
        if (input.contains("://")) return input
        return try {
            val normalized = input.replace("\n", "").replace("\r", "").trim()
            String(Base64.decode(normalized, Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Exception) {
            input
        }
    }

    fun parseLinkToSingBoxOutbound(link: String): JSONObject? {
        return try {
            when {
                link.startsWith("vless://") -> parseVless(link)
                link.startsWith("trojan://") -> parseTrojan(link)
                link.startsWith("ss://") -> parseShadowsocks(link)
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseVless(link: String): JSONObject? {
        val uri = URI(link.substringBefore("#"))
        val uuid = uri.userInfo ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQueryParams(uri.rawQuery)
        val sni = params["sni"] ?: host
        val pbk = params["pbk"]
        val sid = params["sid"] ?: ""
        val fp = params["fp"] ?: "chrome"
        val flow = params["flow"]
        val type = params["type"] ?: "tcp"
        val security = params["security"] ?: if (!pbk.isNullOrBlank()) "reality" else "tls"

        val outbound = JSONObject()
            .put("type", "vless")
            .put("tag", "proxy")
            .put("server", host)
            .put("server_port", port)
            .put("uuid", uuid)
            .put("packet_encoding", "xudp")

        if (security != "none") {
            val tls = JSONObject()
                .put("enabled", true)
                .put("server_name", sni)
                .put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))

            if (!pbk.isNullOrBlank()) {
                tls.put(
                    "reality",
                    JSONObject()
                        .put("enabled", true)
                        .put("public_key", pbk)
                        .put("short_id", sid)
                )
            }
            outbound.put("tls", tls)
        }

        if (!flow.isNullOrBlank()) {
            outbound.put("flow", flow)
        }

        applyTransport(outbound, type, params, sni)
        return outbound
    }

    private fun parseTrojan(link: String): JSONObject? {
        val uri = URI(link.substringBefore("#"))
        val password = uri.userInfo ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQueryParams(uri.rawQuery)
        val sni = params["sni"] ?: host
        val type = params["type"] ?: "tcp"

        val outbound = JSONObject()
            .put("type", "trojan")
            .put("tag", "proxy")
            .put("server", host)
            .put("server_port", port)
            .put("password", password)
            .put(
                "tls",
                JSONObject()
                    .put("enabled", true)
                    .put("server_name", sni)
            )

        applyTransport(outbound, type, params, sni)
        return outbound
    }

    private fun parseShadowsocks(link: String): JSONObject? {
        val withoutScheme = link.removePrefix("ss://").substringBefore("#")
        val (credentialsPart, serverPart) = if (withoutScheme.contains("@")) {
            val idx = withoutScheme.lastIndexOf('@')
            withoutScheme.substring(0, idx) to withoutScheme.substring(idx + 1)
        } else {
            val decoded = tryDecodeBase64(withoutScheme)
            val idx = decoded.lastIndexOf('@')
            if (idx <= 0) return null
            decoded.substring(0, idx) to decoded.substring(idx + 1)
        }

        val creds = if (credentialsPart.contains(":")) {
            credentialsPart
        } else {
            tryDecodeBase64(credentialsPart)
        }
        val colonIdx = creds.indexOf(':')
        if (colonIdx <= 0) return null
        val method = creds.substring(0, colonIdx)
        val password = creds.substring(colonIdx + 1)

        val hostPort = serverPart.substringBefore("?").substringBefore("/")
        val portSep = hostPort.lastIndexOf(':')
        if (portSep <= 0) return null
        val host = hostPort.substring(0, portSep).trim('[', ']')
        val port = hostPort.substring(portSep + 1).toIntOrNull() ?: return null

        return JSONObject()
            .put("type", "shadowsocks")
            .put("tag", "proxy")
            .put("server", host)
            .put("server_port", port)
            .put("method", method)
            .put("password", password)
    }

    private fun applyTransport(
        outbound: JSONObject,
        type: String,
        params: Map<String, String>,
        defaultHost: String
    ) {
        when (type.lowercase()) {
            "ws" -> {
                val path = params["path"] ?: "/"
                val wsHost = params["host"] ?: defaultHost
                outbound.put(
                    "transport",
                    JSONObject()
                        .put("type", "ws")
                        .put("path", path)
                        .put("headers", JSONObject().put("Host", wsHost))
                )
            }
            "grpc" -> {
                val serviceName = params["serviceName"] ?: ""
                outbound.put(
                    "transport",
                    JSONObject()
                        .put("type", "grpc")
                        .put("service_name", serviceName)
                )
            }
        }
    }

    private fun parseQueryParams(query: String?): Map<String, String> {
        if (query.isNullOrBlank()) return emptyMap()
        return query.split("&").mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val key = pair.substring(0, idx)
                val value = try {
                    URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                } catch (_: Exception) {
                    pair.substring(idx + 1)
                }
                key to value
            } else {
                null
            }
        }.toMap()
    }

    /**
     * Builds a complete sing-box configuration JSON for libbox with TUN inbound,
     * DNS routing, direct bypass rules, and optional strict routing.
     */
    fun buildSingBoxConfig(
        proxyOutbound: JSONObject,
        routing: RoutingOptions
    ): String {
        val logConfig = JSONObject()
            .put("level", "info")
            .put("timestamp", true)

        val dnsServers = JSONArray()
            .put(
                JSONObject()
                    .put("tag", "dns-remote")
                    .put("address", "https://$DEFAULT_DNS_SERVER/dns-query")
                    .put("detour", "proxy")
            )
            .put(
                JSONObject()
                    .put("tag", "dns-direct")
                    .put("address", DIRECT_DNS_SERVER)
                    .put("detour", "direct")
            )

        val dnsRules = JSONArray()
        if (routing.banksDirect || routing.whitelistBypass) {
            dnsRules.put(
                JSONObject()
                    .put("domain_suffix", JSONArray().put(".ru").put(".su").put(".xn--p1ai"))
                    .put("server", "dns-direct")
            )
        }

        val dnsConfig = JSONObject()
            .put("servers", dnsServers)
            .put("rules", dnsRules)
            .put("final", "dns-remote")
            .put("strategy", if (routing.gamingLowPing) "ipv4_only" else "prefer_ipv4")

        val tunInbound = JSONObject()
            .put("type", "tun")
            .put("tag", "tun-in")
            .put("interface_name", TUN_INTERFACE_NAME)
            .put("address", JSONArray().put(TUN_IPV4_CIDR).put(TUN_IPV6_CIDR))
            .put("mtu", TUN_MTU)
            .put("auto_route", true)
            .put("strict_route", routing.killSwitch)
            .put("stack", if (routing.gamingLowPing) "system" else "gvisor")
            .put("sniff", true)

        val outbounds = JSONArray()
            .put(proxyOutbound)
            .put(JSONObject().put("type", "direct").put("tag", "direct"))
            .put(JSONObject().put("type", "block").put("tag", "block"))
            .put(JSONObject().put("type", "dns").put("tag", "dns-out"))

        val routeRules = JSONArray()
            .put(JSONObject().put("protocol", "dns").put("outbound", "dns-out"))
            .put(JSONObject().put("ip_is_private", true).put("outbound", "direct"))

        if (routing.banksDirect || routing.whitelistBypass) {
            routeRules.put(
                JSONObject()
                    .put("domain_suffix", JSONArray().put(".ru").put(".su").put(".xn--p1ai"))
                    .put("outbound", "direct")
            )
        }

        val routeConfig = JSONObject()
            .put("auto_detect_interface", true)
            .put("rules", routeRules)
            .put("final", "proxy")

        return JSONObject()
            .put("log", logConfig)
            .put("dns", dnsConfig)
            .put("inbounds", JSONArray().put(tunInbound))
            .put("outbounds", outbounds)
            .put("route", routeConfig)
            .toString()
    }
}
