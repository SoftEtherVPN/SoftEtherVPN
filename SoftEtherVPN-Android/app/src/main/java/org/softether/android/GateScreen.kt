package org.softether.android

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.TextButton
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val SORTS = listOf("Speed", "Ping", "Sessions", "Uptime")
private const val ALL = "All countries"

// the direction a sort starts with when it is picked
private fun startsAscending(sort: String) = sort == "Ping" || sort == "Uptime"

private fun orderLabel(sort: String, ascending: Boolean) = when (sort) {
    "Speed" -> if (ascending) "Slowest first" else "Fastest first"
    "Ping" -> if (ascending) "Lowest first" else "Highest first"
    "Sessions" -> if (ascending) "Fewest first" else "Most first"
    else -> if (ascending) "Newest first" else "Longest running first"
}

private fun uptimeText(minutes: Long): String = when {
    minutes >= 24 * 60 -> "${minutes / (24 * 60)} days"
    minutes >= 60 -> "${minutes / 60} hours"
    else -> "$minutes mins"
}

@Composable
private fun Choice(text: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(text, Modifier.padding(start = 12.dp))
    }
}

// Changes apply to the list at once; "Done" only closes the dialog.
@Composable
private fun FilterDialog(
    countries: List<Pair<String, Int>>,
    total: Int,
    country: String,
    onCountry: (String) -> Unit,
    sort: String,
    onSort: (String) -> Unit,
    ascending: Boolean,
    onAscending: (Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Filter and sort") },
        text = {
            LazyColumn {
                item { Text("Sort by", style = MaterialTheme.typography.titleSmall) }
                items(SORTS) { s -> Choice(s, sort == s) { onSort(s) } }
                item { HorizontalDivider() }
                item { Text("Order", Modifier.padding(top = 12.dp), style = MaterialTheme.typography.titleSmall) }
                // high values first, then low values first
                items(listOf(false, true)) { a -> Choice(orderLabel(sort, a), ascending == a) { onAscending(a) } }
                item { HorizontalDivider() }
                item { Text("Country", Modifier.padding(top = 12.dp), style = MaterialTheme.typography.titleSmall) }
                item { Choice("$ALL ($total)", country == ALL) { onCountry(ALL) } }
                items(countries) { (name, n) -> Choice("$name ($n)", country == name) { onCountry(name) } }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
        dismissButton = {
            TextButton(onClick = {
                onSort(SORTS.first())
                onCountry(ALL)
            }) { Text("Reset") }
        },
    )
}

@Composable
fun GateList(modifier: Modifier, onPick: (GateServer) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var servers by remember { mutableStateOf(emptyList<GateServer>()) }
    var message by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    // the filter choices are saved, so they survive closing the app
    val prefs = remember { context.getSharedPreferences("gate", Context.MODE_PRIVATE) }
    var sort by remember {
        mutableStateOf(prefs.getString("sort", null)?.takeIf { it in SORTS } ?: SORTS.first())
    }

    suspend fun refresh() {
        if (loading) return
        loading = true
        message = "Loading server list…"
        try {
            servers = withContext(Dispatchers.IO) { VpnGate.download(context) }
            message = "${servers.size} servers. Tap one to connect."
        } catch (e: Exception) {
            message = "Could not refresh: ${e.message}"
        }
        loading = false
    }

    LaunchedEffect(Unit) {
        servers = withContext(Dispatchers.IO) { VpnGate.cached(context) }
        refresh()
    }

    var ascending by remember { mutableStateOf(prefs.getBoolean("ascending", startsAscending(sort))) }
    var country by remember { mutableStateOf(prefs.getString("country", null) ?: ALL) }
    var showFilter by rememberSaveable { mutableStateOf(false) }

    val countries = remember(servers) {
        servers.groupingBy { it.country }.eachCount().toList().sortedBy { it.first }
    }
    // a country that dropped out of a refreshed list must not leave the screen empty
    val active = if (countries.any { it.first == country }) country else ALL

    val shown = remember(servers, sort, ascending, active) {
        val list = if (active == ALL) servers else servers.filter { it.country == active }
        val value: (GateServer) -> Double? = when (sort) {
            "Ping" -> { s -> s.ping?.toDouble() }
            "Sessions" -> { s -> s.sessions.toDouble() }
            "Uptime" -> { s -> s.uptimeMinutes.toDouble() }
            else -> { s -> s.mbps }
        }
        // servers without a value (unknown ping) stay at the bottom in both directions
        val (known, unknown) = list.partition { value(it) != null }
        val sortedUp = known.sortedBy { value(it) }
        (if (ascending) sortedUp else sortedUp.asReversed()) + unknown
    }

    // the keyed list would otherwise follow the old top item through a re-sort
    val listState = rememberLazyListState()
    LaunchedEffect(sort, ascending, active) { listState.scrollToItem(0) }

    if (showFilter) {
        FilterDialog(
            countries, servers.size, active,
            onCountry = {
                country = it
                prefs.edit().putString("country", it).apply()
            },
            sort = sort,
            onSort = {
                sort = it
                ascending = startsAscending(it)
                prefs.edit().putString("sort", it).putBoolean("ascending", ascending).apply()
            },
            ascending = ascending,
            onAscending = {
                ascending = it
                prefs.edit().putBoolean("ascending", it).apply()
            },
        ) { showFilter = false }
    }

    Column(modifier) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            OutlinedButton(enabled = !loading, onClick = { scope.launch { refresh() } }) { Text("Refresh") }
            Spacer(Modifier.weight(1f))
            IconButton(onClick = { showFilter = true }) {
                Icon(painterResource(R.drawable.ic_filter), contentDescription = "Filter and sort")
            }
        }
        Text(message, style = MaterialTheme.typography.bodySmall)
        Text("$active · ${sort.lowercase()}: ${orderLabel(sort, ascending).lowercase()} · ${shown.size} shown", style = MaterialTheme.typography.bodySmall)
        LazyColumn(state = listState) {
            items(shown, key = { "${it.ip}:${it.port}" }) { s ->
                Column(Modifier.fillMaxWidth().clickable { onPick(s) }.padding(vertical = 10.dp)) {
                    Text("${s.country} · ${s.ip}:${s.port}", style = MaterialTheme.typography.titleMedium)
                    // ping is what VPN Gate measured from its own side, not from this phone
                    Text(
                        "%.0f Mbps · ping %s · %d sessions · up %s".format(
                            s.mbps, s.ping?.let { "$it ms" } ?: "?", s.sessions, uptimeText(s.uptimeMinutes),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                HorizontalDivider()
            }
        }
    }
}
