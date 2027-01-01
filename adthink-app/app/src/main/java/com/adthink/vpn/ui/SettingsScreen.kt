package com.adthink.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.AppStore
import com.adthink.vpn.DiagLog
import com.adthink.vpn.EngineBridge
import com.adthink.vpn.QosProfiles
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun SettingsScreen(store: AppStore, revision: Int, onChange: () -> Unit) {
    val qos = remember(revision) { store.qos() }
    var timeout by remember(revision) { mutableFloatStateOf(qos.timeoutMs.toFloat()) }
    var cacheEntries by remember(revision) { mutableFloatStateOf(qos.cacheEntries.toFloat()) }
    var minTtl by remember(revision) { mutableFloatStateOf(qos.minTtlSec.toFloat()) }
    var maxTtl by remember(revision) { mutableFloatStateOf(qos.maxTtlSec.toFloat()) }
    var bootstrap by remember(revision) { mutableStateOf(qos.bootstrap) }
    val engineVersion = remember { EngineBridge.version() }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val logScroll = rememberScrollState()
    var logText by remember { mutableStateOf("") }
    var logCount by remember { mutableIntStateOf(0) }
    var copied by remember { mutableStateOf(false) }

    val refreshLogs: () -> Unit = {
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                DiagLog.dump(context.applicationContext, EngineBridge.diagLog())
            }
            logText = text
            logCount = DiagLog.count()
        }
    }
    val copyLogs: () -> Unit = {
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                DiagLog.dump(context.applicationContext, EngineBridge.diagLog())
            }
            logText = text
            logCount = DiagLog.count()
            runCatching {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Adthink error logs", text))
            }
            copied = true
        }
    }
    LaunchedEffect(Unit) { refreshLogs() }
    LaunchedEffect(copied) {
        if (copied) {
            delay(4000)
            copied = false
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp, bottom = 24.dp)
    ) {
        ScreenHeader("Network & QoS", "Tune how Adthink talks to your DNS servers. This beta build has experimental QoS.")

        SectionLabel("QoS profile")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            QosProfiles.all.forEach { spec ->
                val selected = qos.profile == spec.id
                ACard(onClick = {
                    store.setQos(qos.copy(profile = spec.id, timeoutMs = spec.timeoutMs, preferIpv6 = spec.preferIpv6))
                    onChange()
                }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = selected,
                            onClick = null,
                            colors = RadioButtonDefaults.colors(selectedColor = AC.Emerald, unselectedColor = AC.Muted),
                        )
                        Spacer(Modifier.width(4.dp))
                        Column(Modifier.weight(1f)) {
                            Text(spec.label, color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(spec.desc, color = AC.Muted, fontSize = 12.sp)
                        }
                        Text(
                            "${spec.timeoutMs} ms",
                            color = AC.Muted,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("DNS cache & TTL")
        ACard {
            SwitchRow(
                title = "DNS cache",
                subtitle = "Reuse recent answers. Repeat lookups are faster and use fewer queries.",
                checked = qos.cacheEnabled,
            ) { v ->
                store.setQos(qos.copy(cacheEnabled = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Cache entries",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "${cacheEntries.toInt()}",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "How many DNS answers Adthink keeps in memory.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = cacheEntries,
                    onValueChange = { cacheEntries = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(cacheEntries = cacheEntries.toInt()))
                        onChange()
                    },
                    valueRange = 200f..5000f,
                    steps = 23,
                    enabled = qos.cacheEnabled,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Minimum TTL",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (minTtl.toInt() == 0) "Server value" else "${minTtl.toInt()} s",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "Keep answers at least this long. 0 keeps the server value.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = minTtl,
                    onValueChange = { minTtl = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(minTtlSec = minTtl.toInt()))
                        onChange()
                    },
                    valueRange = 0f..600f,
                    steps = 19,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Maximum TTL",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (maxTtl.toInt() == 0) "No cap" else "${maxTtl.toInt()} s",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "Refresh answers after this time at most. 0 means no cap.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = maxTtl,
                    onValueChange = { maxTtl = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(maxTtlSec = maxTtl.toInt()))
                        onChange()
                    },
                    valueRange = 0f..7200f,
                    steps = 23,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Tuning")
        ACard {
            SwitchRow(
                title = "Prefer IPv6",
                subtitle = "Ask for IPv6 addresses first when both are available",
                checked = qos.preferIpv6,
            ) { v ->
                store.setQos(qos.copy(preferIpv6 = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            SwitchRow(
                title = "Allow insecure TLS",
                subtitle = "Skip certificate checks for DNS servers (not recommended)",
                checked = qos.insecure,
            ) { v ->
                store.setQos(qos.copy(insecure = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Query timeout",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "${timeout.toInt()} ms",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "How long Adthink waits for a DNS answer before it tries the next server.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = timeout,
                    onValueChange = { timeout = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(timeoutMs = timeout.toInt()))
                        onChange()
                    },
                    valueRange = 1000f..15000f,
                    steps = 27,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Text(
                    "Bootstrap DNS servers",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    "Plain DNS servers (IP addresses) that turn DNS server names into IPs. Comma separated. Leave empty to use 1.1.1.1, 8.8.8.8, 9.9.9.9.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = bootstrap,
                    onValueChange = { bootstrap = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text("1.1.1.1, 8.8.8.8, 9.9.9.9", color = AC.Muted) },
                    colors = adFieldColors(),
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = {
                        store.setQos(qos.copy(bootstrap = bootstrap.trim()))
                        onChange()
                    }) {
                        Text("Apply bootstrap", color = AC.Emerald, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Engine")
        ACard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "DNS engine",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Pill("AdGuard dnsproxy", AC.Emerald)
            }
            Spacer(Modifier.height(6.dp))
            Text(engineVersion, color = AC.Text, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            Spacer(Modifier.height(8.dp))
            Text(
                "Protocols: DoH (https://), DoH3 (h3://), DoQ (quic://), DoT (tls://), DNSCrypt (sdns://), plain DNS (udp:// / tcp://). Ports are optional; Adthink uses each protocol's default.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Mode: DNS-only VPN by default. Only DNS goes through the local tunnel; other device traffic is not routed through Adthink. With Always-on VPN and 'Block connections without VPN' (lockdown), Adthink switches to a full tunnel: all IPv4 and IPv6 TCP/UDP traffic goes through the engine so apps keep internet.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Error logs")
        ACard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Device logs",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Pill("$logCount lines", AC.Blue)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "VPN, network change and engine errors with timestamps. Tap Copy logs, then paste the text in the chat to send it back.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
            Spacer(Modifier.height(10.dp))
            Box(
                Modifier
                    .fillMaxWidth()
                    .heightIn(max = 240.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(AC.Surface2)
                    .border(1.dp, AC.Stroke, RoundedCornerShape(12.dp))
                    .verticalScroll(logScroll)
                    .padding(10.dp)
            ) {
                SelectionContainer {
                    Text(
                        logText.ifEmpty { "Loading…" },
                        color = AC.Text,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        lineHeight = 14.sp,
                    )
                }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = copyLogs) {
                    Text(
                        if (copied) "Copied" else "Copy logs",
                        color = AC.Emerald,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                TextButton(onClick = refreshLogs) {
                    Text("Refresh", color = AC.Text)
                }
                Spacer(Modifier.weight(1f))
                TextButton(onClick = {
                    DiagLog.clear()
                    refreshLogs()
                }) {
                    Text("Clear", color = AC.Muted)
                }
            }
            if (copied) {
                Text(
                    "Copied to clipboard. Paste it in the chat.",
                    color = AC.Emerald,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("About")
        ACard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Adthink 1.0.6", color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "Adthink is a DNS VPN and ad blocker. By default only DNS goes through the tunnel; lockdown mode uses a full tunnel. Its DNS protocol engine is written in Rust (libadthink.so).",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
        }
    }
}
