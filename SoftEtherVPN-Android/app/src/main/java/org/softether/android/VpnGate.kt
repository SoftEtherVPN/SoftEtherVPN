package org.softether.android

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

// A public VPN Gate relay server that accepts the SoftEther protocol over TCP.
data class GateServer(
    val country: String,
    val host: String,
    val ip: String,
    val port: Int,
    val mbps: Double,
    val ping: Int?,
    val sessions: Int,
    val uptimeMinutes: Long,
)

// The website table is used because it states each server's SoftEther (SSL-VPN) TCP port,
// which the CSV API does not.
object VpnGate {
    // The official site first, then VPN Gate mirrors (from its sites.aspx page) for when the
    // name does not resolve or the site is blocked. Mirrors are plain HTTP and may go away.
    private val SOURCES = listOf(
        "https://www.vpngate.net/en/",
        "http://119.194.239.138:60710/en/",
        "http://180.145.119.77:7396/en/",
        "http://149.54.231.94:59423/en/",
        "http://125.197.36.232:47201/en/",
    )
    const val HUB = "VPNGATE"
    const val LOGIN = "vpn" // VPN Gate's published user name and password

    private val name = Regex(""">([\w-]+\.opengw\.net)</span></b><br><span[^>]*>([\d.]+)<""")
    private val country = Regex("""flags/\w+\.png' width='32' height='32' /><br>([^<]+)<""")
    private val tcp = Regex("""howto_softether.*?TCP: (\d+)""", RegexOption.DOT_MATCHES_ALL)
    private val speed = Regex(""">([\d.,]+) Mbps""")
    private val ping = Regex("""Ping: <b>(\d+) ms""")
    private val sessions = Regex(""">([\d,]+) sessions""")

    // written under the session count, e.g. "68 days", "5 hours", "12 mins"
    private val uptime = Regex("""sessions</span></b><BR><span[^>]*>([\d,]+) (day|hour|min)""")

    private fun minutes(row: String): Long {
        val (value, unit) = uptime.find(row)?.destructured ?: return 0L
        val n = value.replace(",", "").toLongOrNull() ?: return 0L
        return when (unit) {
            "day" -> n * 24 * 60
            "hour" -> n * 60
            else -> n
        }
    }

    fun parse(html: String): List<GateServer> =
        html.split("<tr>").mapNotNull { row ->
            // the outer layout rows contain whole tables: more than one server name
            val n = name.findAll(row).toList().singleOrNull() ?: return@mapNotNull null
            val port = tcp.find(row)?.groupValues?.get(1)?.toIntOrNull() ?: return@mapNotNull null
            GateServer(
                country = country.find(row)?.groupValues?.get(1)?.trim() ?: "Unknown",
                host = n.groupValues[1],
                ip = n.groupValues[2],
                port = port,
                mbps = speed.find(row)?.groupValues?.get(1)?.replace(",", "")?.toDoubleOrNull() ?: 0.0,
                ping = ping.find(row)?.groupValues?.get(1)?.toIntOrNull(),
                sessions = sessions.find(row)?.groupValues?.get(1)?.replace(",", "")?.toIntOrNull() ?: 0,
                uptimeMinutes = minutes(row),
            )
        }.distinctBy { it.ip to it.port }

    private fun cache(context: Context) = File(context.filesDir, "vpngate.html")

    fun cached(context: Context): List<GateServer> =
        cache(context).takeIf { it.exists() }?.let { parse(it.readText()) } ?: emptyList()

    // Blocking; call off the main thread. The last good page is kept for when every source fails.
    fun download(context: Context): List<GateServer> {
        var error: Exception? = null
        for (source in SOURCES) {
            try {
                val html = fetch(source)
                val list = parse(html)
                check(list.isNotEmpty()) { "no servers found on the page" }
                cache(context).writeText(html)
                return list
            } catch (e: Exception) {
                if (error == null) error = e
            }
        }
        throw error!!
    }

    private fun fetch(source: String): String {
        val c = URL(source).openConnection() as HttpURLConnection
        c.connectTimeout = 10000
        c.readTimeout = 30000
        return try {
            c.inputStream.bufferedReader().readText()
        } finally {
            c.disconnect()
        }
    }
}
