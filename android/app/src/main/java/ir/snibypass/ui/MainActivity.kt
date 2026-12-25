package ir.snibypass.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import ir.snibypass.core.BypassMethod
import ir.snibypass.core.FragmentPlan
import ir.snibypass.core.IpUpdater
import ir.snibypass.data.PoolEntry
import ir.snibypass.service.AppState
import ir.snibypass.service.RelayService
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

// Desktop Tauri palette.
private val Bg = Color(0xFF0B1220)
private val Surface = Color(0xFF111C30)
private val Surface2 = Color(0xFF16253D)
private val Accent = Color(0xFF22D3EE)
private val Green = Color(0xFF34D399)
private val Amber = Color(0xFFFBBF24)
private val Red = Color(0xFFF87171)
private val TextMain = Color(0xFFE2E8F0)
private val TextMuted = Color(0xFF94A3B8)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Accent,
                    background = Bg,
                    surface = Surface,
                    onBackground = TextMain,
                    onSurface = TextMain,
                ),
            ) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    AppRoot()
                }
            }
        }
    }
}

@Composable
private fun AppRoot() {
    val context = LocalContext.current
    val store = remember { AppState.settings(context) }
    val engine = remember { AppState.engine(context) }
    val settings by store.settings.collectAsState()
    val stats by engine.stats.collectAsState()
    val logs by engine.logs.collectAsState()
    var tab by remember { mutableIntStateOf(0) }

    val notificationPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* relay works without it; notification just may not show */ }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                context, Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    // Refresh throughput/uptime once a second while running.
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(stats.running) {
        while (stats.running) {
            delay(1000)
            tick++
        }
    }

    Scaffold(containerColor = Bg) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .background(Bg),
        ) {
            Header(running = stats.running)
            TabRow(selectedTabIndex = tab, containerColor = Bg, contentColor = Accent) {
                listOf("داشبورد", "مخزن IP", "تنظیمات", "لاگ").forEachIndexed { i, title ->
                    Tab(
                        selected = tab == i,
                        onClick = { tab = i },
                        text = { Text(title, color = if (tab == i) Accent else TextMuted) },
                    )
                }
            }
            when (tab) {
                0 -> DashboardTab(
                    onlySamples = settings.onlySamples,
                    running = stats.running,
                    method = settings.method,
                    listenLabel = "127.0.0.1:${settings.listenPort}",
                    activeTarget = stats.activeTarget,
                    activeLatencyMs = stats.activeLatencyMs,
                    connections = stats.connections,
                    totalConnections = stats.totalConnections,
                    bytesUp = stats.bytesUp,
                    bytesDown = stats.bytesDown,
                    fragmentedHellos = stats.fragmentedHellos,
                    lastSni = stats.lastSni,
                    uptimeSec = if (stats.running && stats.startedAtMs > 0) {
                        (System.currentTimeMillis() - stats.startedAtMs) / 1000 + tick * 0
                    } else {
                        0
                    },
                    errorFa = stats.errorFa,
                    lastResultFa = stats.lastResultFa,
                    successfulHandshakes = stats.successfulHandshakes,
                    zeroDownstreamAttempts = stats.zeroDownstreamAttempts,
                    onMethod = { m -> store.update { it.copy(method = m) } },
                    onToggle = {
                        if (stats.running) {
                            RelayService.stop(context)
                        } else {
                            RelayService.start(context)
                        }
                    },
                    onGoPool = { tab = 1 },
                )

                1 -> PoolTab(
                    pool = settings.pool,
                    onlySamples = settings.onlySamples,
                    updateSourcesText = settings.updateSourcesText,
                    lastUpdateMs = settings.lastUpdateMs,
                    onUpdateFromLink = { sourcesText ->
                        store.update { it.copy(updateSourcesText = sourcesText) }
                        val outcome = IpUpdater.updateFromLinks(
                            sources = sourcesText.lines()
                                .map { line -> line.trim() }
                                .filter { line -> line.isNotEmpty() },
                            probe = { candidates ->
                                engine.probePool(
                                    candidates,
                                    store.settings.value.connectTimeoutMs,
                                )
                            },
                            progress = { line -> engine.log("info", line) },
                        )
                        if (outcome.ok) {
                            store.applyLinkUpdate(outcome.entries)
                            engine.log("info", outcome.messageFa)
                        } else {
                            engine.log("error", outcome.messageFa)
                        }
                        outcome.messageFa
                    },
                    onAdd = { entry -> store.addPoolEntry(entry) },
                    onRemove = { entry -> store.removePoolEntry(entry) },
                    onProbe = {
                        val results = engine.probePool(
                            store.settings.value.pool,
                            store.settings.value.connectTimeoutMs,
                        )
                        store.applyProbeResults(results)
                        val ok = results.values.count { it.first }
                        engine.log("info", "health probe: $ok/${results.size} reachable")
                        "اسکن تمام شد: $ok از ${results.size} IP در دسترس است." +
                            if (ok == 0) {
                                " اگر VPN کلاینت V2Ray روشن است، اسکن از داخل تونل " +
                                    "انجام می‌شود و نتیجه اشتباه است؛ SNiBypass را از " +
                                    "VPN آن مستثنا کن."
                            } else {
                                ""
                            }
                    },
                )

                2 -> SettingsTab(
                    fragmentSize = settings.fragmentSize,
                    delayMs = settings.delayMs,
                    pattngSizesText = settings.pattngSizesText,
                    connectTimeoutMs = settings.connectTimeoutMs,
                    connectRetries = settings.connectRetries,
                    listenPort = settings.listenPort,
                    onSave = { frag, delayValue, sizes, timeout, retries, port ->
                        store.update {
                            it.copy(
                                fragmentSize = frag,
                                delayMs = delayValue,
                                pattngSizesText = sizes,
                                connectTimeoutMs = timeout,
                                connectRetries = retries,
                                listenPort = port,
                            )
                        }
                    },
                )

                else -> LogTab(logs.map { Triple(it.atMs, it.level, it.message) })
            }
        }
    }
}

@Composable
private fun Header(running: Boolean) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column {
            Text(
                "SNiBypass",
                color = Accent,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold,
            )
            Text(
                "نسخه اندروید بدون روت — تکه‌تکه‌کردن ClientHello",
                color = TextMuted,
                fontSize = 12.sp,
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .background(if (running) Green else Red, CircleShape),
            )
            Spacer(Modifier.size(6.dp))
            Text(
                if (running) "در حال اجرا" else "متوقف",
                color = if (running) Green else Red,
                fontWeight = FontWeight.Bold,
            )
        }
    }
}

@Composable
private fun WarningBanner(text: String, onClick: (() -> Unit)? = null) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF2A2110)),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 6.dp),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(text, color = Amber, fontSize = 14.sp, lineHeight = 22.sp)
            if (onClick != null) {
                TextButton(onClick = onClick) {
                    Text("رفتن به مخزن IP", color = Accent)
                }
            }
        }
    }
}

@Composable
private fun DashboardTab(
    onlySamples: Boolean,
    running: Boolean,
    method: BypassMethod,
    listenLabel: String,
    activeTarget: String?,
    activeLatencyMs: Long?,
    connections: Int,
    totalConnections: Long,
    bytesUp: Long,
    bytesDown: Long,
    fragmentedHellos: Long,
    lastSni: String?,
    uptimeSec: Long,
    errorFa: String?,
    lastResultFa: String?,
    successfulHandshakes: Long,
    zeroDownstreamAttempts: Long,
    onMethod: (BypassMethod) -> Unit,
    onToggle: () -> Unit,
    onGoPool: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 16.dp),
    ) {
        if (onlySamples) {
            WarningBanner(
                "⚠ هنوز IPها از لینک به‌روزرسانی نشده‌اند و IPهای فعلی نمونه‌اند. " +
                    "در تب «مخزن IP» دکمه «به‌روزرسانی IPها از لینک» را بزن؛ " +
                    "مثل نسخه ویندوز خودکار گرفته و تست می‌شوند.",
                onClick = onGoPool,
            )
        }
        if (zeroDownstreamAttempts > 0 && successfulHandshakes == 0L) {
            WarningBanner(
                "⚠ تا حالا $zeroDownstreamAttempts بار اتصال TCP برقرار شد ولی " +
                    "سرور هیچ بایتی برنگرداند و هندشیک TLS مرد. برای همین پینگ/" +
                    "تست سرعت ممکن است عدد نشان بدهد ولی کانفیگ وصل نشود. " +
                    "IPها را از لینک به‌روز کن و SNiBypass را از VPN کلاینت " +
                    "V2Ray مستثنا کن (per-app proxy).",
                onClick = onGoPool,
            )
        }
        if (lastResultFa != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Surface2),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
            ) {
                Text(
                    lastResultFa,
                    color = TextMain,
                    modifier = Modifier.padding(12.dp),
                    fontSize = 13.sp,
                    lineHeight = 20.sp,
                )
            }
        }
        if (errorFa != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF3B1220)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
            ) {
                Text(
                    errorFa,
                    color = Red,
                    modifier = Modifier.padding(12.dp),
                    fontSize = 14.sp,
                )
            }
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = Surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Column(Modifier.padding(16.dp)) {
                Button(
                    onClick = onToggle,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (running) Red else Accent,
                        contentColor = Color.Black,
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp),
                ) {
                    Text(
                        if (running) "■ توقف" else "▶ شروع",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                Spacer(Modifier.height(14.dp))
                Text("روش دور زدن DPI", color = TextMuted, fontSize = 13.sp)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BypassMethod.entries.forEach { m ->
                        FilterChip(
                            selected = method == m,
                            onClick = { onMethod(m) },
                            label = { Text(m.faLabel, fontSize = 12.sp) },
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    when (method) {
                        BypassMethod.PATTNG ->
                            "دستور PattNG: برش‌های [0,104,1] و بعد [114,1] روی ClientHello."
                        BypassMethod.FRAGMENT ->
                            "ClientHello در چند رکورد TLS بریده می‌شود تا SNI کامل در یک رکورد نباشد."
                        BypassMethod.SEGMENT ->
                            "فقط برش TCP با اندازه تنظیم‌شده؛ بایت‌های رکورد دست نمی‌خورند."
                        BypassMethod.OFF ->
                            "رله ساده بدون برش؛ برای تست و مقایسه."
                    },
                    color = TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 19.sp,
                )
                Spacer(Modifier.height(14.dp))
                InfoRow("آدرس شنود", listenLabel)
                InfoRow(
                    "IP فعال",
                    activeTarget?.let {
                        it + (activeLatencyMs?.let { ms -> "  ($ms ms)" } ?: "")
                    } ?: "—",
                )
                InfoRow("آخرین SNI دیده‌شده", lastSni ?: "—")
                InfoRow("ClientHello تکه‌تکه‌شده", fragmentedHellos.toString())
                InfoRow("هندشیک موفق (سرور پاسخ داد)", successfulHandshakes.toString())
                InfoRow("تلاش بدون پاسخ سرور", zeroDownstreamAttempts.toString())
            }
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = Surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
        ) {
            Column(Modifier.padding(16.dp)) {
                Text("آمار زنده", color = TextMuted, fontSize = 13.sp)
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween) {
                    StatBox("دانلود", formatBytes(bytesDown), Accent)
                    StatBox("آپلود", formatBytes(bytesUp), Green)
                }
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween) {
                    StatBox("اتصال فعال / کل", "$connections / $totalConnections", TextMain)
                    StatBox("مدت اجرا", "${uptimeSec}s", TextMain)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        WarningBanner(
            "مهم: اگر کلاینت V2Ray در حالت VPN است، در تنظیمات per-app proxy آن " +
                "برنامه SNiBypass را مستثنا (bypass) کن؛ وگرنه اتصال این برنامه هم " +
                "داخل تونل می‌افتد و کانفیگ وصل نمی‌شود. یا کلاینت را در حالت " +
                "proxy-only بگذار.",
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "در کلاینت V2Ray/Xray فقط آدرس را 127.0.0.1 و پورت را " +
                "${listenLabel.substringAfter(':')} کن؛ serverName و بقیه تنظیمات TLS دست نخورد. " +
                "برای نتیجه بهتر در کانفیگ، fingerprint را unsafe و ALPN را http/1.1 بگذار.",
            color = TextMuted,
            fontSize = 12.sp,
            lineHeight = 20.sp,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, color = TextMuted, fontSize = 14.sp)
        Text(value, color = TextMain, fontSize = 14.sp, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun StatBox(label: String, value: String, color: Color) {
    Column {
        Text(label, color = TextMuted, fontSize = 12.sp)
        Text(value, color = color, fontSize = 22.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun PoolTab(
    pool: List<PoolEntry>,
    onlySamples: Boolean,
    updateSourcesText: String,
    lastUpdateMs: Long,
    onUpdateFromLink: suspend (String) -> String,
    onAdd: (PoolEntry) -> Unit,
    onRemove: (PoolEntry) -> Unit,
    onProbe: suspend () -> String,
) {
    var input by remember { mutableStateOf("") }
    var inputError by remember { mutableStateOf<String?>(null) }
    var probing by remember { mutableStateOf(false) }
    var probeMessage by remember { mutableStateOf<String?>(null) }
    var addMessage by remember { mutableStateOf<String?>(null) }
    var sourcesText by remember(updateSourcesText) { mutableStateOf(updateSourcesText) }
    var updating by remember { mutableStateOf(false) }
    var updateMessage by remember { mutableStateOf<String?>(null) }
    val probeScope = rememberCoroutineScope()
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
    ) {
        if (onlySamples) {
            WarningBanner(
                "این‌ها IP نمونه‌اند. لازم نیست دستی IP وارد کنی؛ دکمه " +
                    "«به‌روزرسانی IPها از لینک» را بزن تا مثل نسخه ویندوز " +
                    "خودکار گرفته، تست و سریع‌ترین‌ها ذخیره شوند.",
            )
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = Surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Column(
                Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    "به‌روزرسانی IPها از لینک",
                    color = TextMain,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    "مثل نسخه ویندوز: لیست IP از لینک گرفته می‌شود، IPهای " +
                        "کلادفلر و نامعتبر حذف، بقیه اسکن و سریع‌ترین‌ها " +
                        "در مخزن ذخیره می‌شوند. IP دستی تو پاک نمی‌شود.",
                    color = TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 19.sp,
                )
                OutlinedTextField(
                    value = sourcesText,
                    onValueChange = { sourcesText = it },
                    label = { Text("لینک‌های به‌روزرسانی (هر خط یک لینک)") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 1,
                    maxLines = 4,
                )
                Button(
                    onClick = {
                        if (!updating) {
                            updating = true
                            updateMessage = "در حال به‌روزرسانی IPها از لینک…"
                            probeScope.launch {
                                updateMessage = try {
                                    onUpdateFromLink(sourcesText)
                                } catch (e: Exception) {
                                    "به‌روزرسانی ناموفق بود: ${e.message}"
                                }
                                updating = false
                            }
                        }
                    },
                    enabled = !updating,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Accent, contentColor = Color.Black,
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                ) {
                    Text(
                        if (updating) "در حال به‌روزرسانی…" else "⟳ به‌روزرسانی IPها از لینک",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                if (lastUpdateMs > 0) {
                    val fmt = SimpleDateFormat("yyyy/MM/dd HH:mm", Locale.US)
                    Text(
                        "آخرین به‌روزرسانی موفق: ${fmt.format(Date(lastUpdateMs))}",
                        color = TextMuted,
                        fontSize = 12.sp,
                    )
                }
                updateMessage?.let {
                    Text(
                        it,
                        color = if (updating) Amber else Green,
                        fontSize = 13.sp,
                        lineHeight = 20.sp,
                    )
                }
            }
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = Surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Column(
                Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    "افزودن دستی IP (اختیاری)",
                    color = TextMain,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    "فقط اگر IP خاصی داری؛ وگرنه به‌روزرسانی از لینک کافی است. " +
                        "IP دستی اول مخزن می‌شود و با به‌روزرسانی لینک پاک نمی‌شود.",
                    color = TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 19.sp,
                )
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it; inputError = null; addMessage = null },
                    label = { Text("IP:پورت") },
                    placeholder = { Text("1.2.3.4:443") },
                    singleLine = true,
                    isError = inputError != null,
                    supportingText = { inputError?.let { Text(it, color = Red) } },
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val entry = PoolEntry.parse(input)
                        if (entry == null) {
                            inputError = "قالب درست نیست؛ مثل 1.2.3.4:443 وارد کن."
                            addMessage = null
                        } else {
                            onAdd(entry)
                            input = ""
                            inputError = null
                            addMessage = "IP ${entry.label} اضافه شد و اصلی مخزن است."
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Accent, contentColor = Color.Black,
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                ) {
                    Text(
                        "＋ افزودن دستی IP",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                addMessage?.let { Text(it, color = Green, fontSize = 13.sp, lineHeight = 20.sp) }
            }
        }
        Row(
            modifier = Modifier.padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = {
                    if (!probing) {
                        probing = true
                        probeMessage = "در حال اسکن IPها…"
                        probeScope.launch {
                            probeMessage = try {
                                onProbe()
                            } catch (e: Exception) {
                                "اسکن ناموفق بود: ${e.message}"
                            }
                            probing = false
                        }
                    }
                },
                enabled = !probing && pool.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Accent, contentColor = Color.Black,
                ),
            ) { Text(if (probing) "در حال اسکن…" else "اسکن همه IPها") }
            if (pool.any { it.sample }) {
                OutlinedButton(
                    onClick = { pool.filter { it.sample }.forEach(onRemove) },
                ) { Text("حذف نمونه‌ها") }
            }
        }
        probeMessage?.let {
            Text(
                it,
                color = if (probing) Amber else TextMuted,
                fontSize = 13.sp,
                lineHeight = 20.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
            )
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .height(380.dp)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(pool, key = { it.label }) { entry ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = Surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column {
                            Text(
                                entry.label,
                                color = TextMain,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 15.sp,
                            )
                            Text(
                                buildString {
                                    append(entry.source.faLabel)
                                    append(" · ")
                                    if (entry.sample) append("هنوز از لینک به‌روز نشده · ")
                                    append(
                                        when (entry.healthy) {
                                            true -> "سالم · ${entry.latencyMs ?: "—"} ms"
                                            false -> "در دسترس نیست"
                                            null -> "اسکن نشده"
                                        },
                                    )
                                },
                                color = when {
                                    entry.healthy == true -> Green
                                    entry.healthy == false -> Red
                                    entry.sample -> Amber
                                    else -> TextMuted
                                },
                                fontSize = 12.sp,
                            )
                        }
                        TextButton(onClick = { onRemove(entry) }) {
                            Text("حذف", color = Red)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsTab(
    fragmentSize: Int,
    delayMs: Long,
    pattngSizesText: String,
    connectTimeoutMs: Int,
    connectRetries: Int,
    listenPort: Int,
    onSave: (Int, Long, String, Int, Int, Int) -> Unit,
) {
    var frag by remember(fragmentSize) { mutableStateOf(fragmentSize.toString()) }
    var delayText by remember(delayMs) { mutableStateOf(delayMs.toString()) }
    var sizes by remember(pattngSizesText) { mutableStateOf(pattngSizesText) }
    var timeout by remember(connectTimeoutMs) { mutableStateOf(connectTimeoutMs.toString()) }
    var retries by remember(connectRetries) { mutableStateOf(connectRetries.toString()) }
    var port by remember(listenPort) { mutableStateOf(listenPort.toString()) }
    var message by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            "اندازه برش‌ها برای روش PattNG (بایت، با کاما جدا کن؛ باقی‌مانده خودکار آخر می‌آید). " +
                "پیش‌فرض دستور PattNG است: ${FragmentPlan.pattngSegmentSizes().joinToString(",")}",
            color = TextMuted, fontSize = 12.sp, lineHeight = 19.sp,
        )
        OutlinedTextField(
            value = sizes,
            onValueChange = { sizes = it },
            label = { Text("برش‌های PattNG") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        NumberField(frag, { frag = it }, "اندازه تکه (بایت) — روش‌های fragment/segment")
        NumberField(delayText, { delayText = it }, "تأخیر بین تکه‌ها (میلی‌ثانیه)")
        NumberField(timeout, { timeout = it }, "تایم‌اوت اتصال به IP (میلی‌ثانیه)")
        NumberField(retries, { retries = it }, "تعداد تلاش اتصال")
        NumberField(port, { port = it }, "پورت شنود محلی")
        Button(
            onClick = {
                val fragV = frag.toIntOrNull()
                val delayV = delayText.toLongOrNull()
                val timeoutV = timeout.toIntOrNull()
                val retriesV = retries.toIntOrNull()
                val portV = port.toIntOrNull()
                message = when {
                    FragmentPlan.parseSizes(sizes) == null ->
                        "برش‌های PattNG درست نیست؛ مثل 104,1,9,1"
                    fragV == null || fragV !in 1..4096 -> "اندازه تکه باید ۱ تا ۴۰۹۶ باشد."
                    delayV == null || delayV !in 0..1000 -> "تأخیر باید ۰ تا ۱۰۰۰ باشد."
                    timeoutV == null || timeoutV !in 500..30000 ->
                        "تایم‌اوت باید ۵۰۰ تا ۳۰۰۰۰ باشد."
                    retriesV == null || retriesV !in 1..10 -> "تلاش اتصال باید ۱ تا ۱۰ باشد."
                    portV == null || portV !in 1..65535 -> "پورت درست نیست."
                    else -> {
                        onSave(fragV, delayV, sizes.trim(), timeoutV, retriesV, portV)
                        "ذخیره شد. اگر رله در حال اجراست، یک بار متوقف و شروعش کن."
                    }
                }
            },
            colors = ButtonDefaults.buttonColors(
                containerColor = Accent, contentColor = Color.Black,
            ),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("ذخیره تنظیمات") }
        message?.let { Text(it, color = Amber, fontSize = 13.sp) }
        Spacer(Modifier.height(8.dp))
        Text(
            "نکته صادقانه: روی اندروید بدون روت، تزریق پکت جعلی روش‌های mask/ghost " +
                "نسخه دسکتاپ ممکن نیست؛ اینجا فقط ClientHello واقعی تکه‌تکه می‌شود. " +
                "در کانفیگ کلاینت fingerprint=unsafe و ALPN=http/1.1 کمک می‌کند.",
            color = TextMuted, fontSize = 12.sp, lineHeight = 20.sp,
        )
    }
}

@Composable
private fun NumberField(value: String, onChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = { onChange(it.filter { c -> c.isDigit() }) },
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun LogTab(lines: List<Triple<Long, String, String>>) {
    val format = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    if (lines.isEmpty()) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("هنوز لاگی نیست؛ رله را شروع کن.", color = TextMuted)
        }
        return
    }
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        reverseLayout = true,
    ) {
        items(lines.reversed()) { (at, level, message) ->
            Text(
                "[${format.format(Date(at))}] [$level] $message",
                color = when (level) {
                    "error" -> Red
                    "warn" -> Amber
                    else -> TextMuted
                },
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Surface2, RoundedCornerShape(8.dp))
                    .padding(8.dp),
            )
        }
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 ->
        String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024))
    else -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024 * 1024))
}
