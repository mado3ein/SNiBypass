package ir.snibypass.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import ir.snibypass.R
import ir.snibypass.core.IpUpdater
import ir.snibypass.core.RelayEngine
import ir.snibypass.data.AppSettings
import ir.snibypass.data.SettingsStore
import ir.snibypass.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Process-wide singletons shared by the Activity and the foreground
 * service, so the relay keeps running while the UI is in the background.
 */
object AppState {
    @Volatile
    private var store: SettingsStore? = null

    @Volatile
    private var engine: RelayEngine? = null

    fun settings(context: Context): SettingsStore =
        store ?: synchronized(this) {
            store ?: SettingsStore(context.applicationContext).also { store = it }
        }

    fun engine(context: Context): RelayEngine =
        engine ?: synchronized(this) {
            engine ?: RelayEngine { settings(context).settings.value }
                .also { engine = it }
        }
}

/**
 * Foreground service hosting the relay. No root, no VPN permission:
 * it only keeps the local 127.0.0.1 listener alive in the background.
 */
class RelayService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                AppState.engine(this).stop()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                startForegroundCompat()
                val engine = AppState.engine(this)
                val store = AppState.settings(this)
                scope.launch {
                    // Windows parity: pull fresh IPs from the link on start
                    // when the pool is still samples or the list is stale.
                    val settings = store.settings.value
                    val stale = System.currentTimeMillis() - settings.lastUpdateMs >
                        AppSettings.UPDATE_MAX_AGE_MS
                    if ((settings.onlySamples || stale) &&
                        settings.updateSources.isNotEmpty()
                    ) {
                        engine.log(
                            "info",
                            "auto-updating IPs from link before start " +
                                "(samples=${settings.onlySamples} stale=$stale)",
                        )
                        val outcome = runCatching {
                            IpUpdater.updateFromLinks(
                                sources = settings.updateSources,
                                probe = { candidates ->
                                    engine.probePool(
                                        candidates, settings.connectTimeoutMs,
                                    )
                                },
                                progress = { line -> engine.log("info", line) },
                            )
                        }.getOrElse { e ->
                            engine.log("error", "auto-update failed: ${e.message}")
                            null
                        }
                        if (outcome != null && outcome.ok) {
                            store.applyLinkUpdate(outcome.entries)
                            engine.log("info", outcome.messageFa)
                        } else if (outcome != null) {
                            engine.log("error", outcome.messageFa)
                        }
                    }
                    val error = engine.start()
                    if (error != null) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        AppState.engine(this).stop()
        scope.cancel()
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "رله SNiBypass",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "وقتی رله محلی در حال اجراست نمایش داده می‌شود"
            }
            manager.createNotificationChannel(channel)
        }
        val settings = AppState.settings(this).settings.value
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RelayService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("SNiBypass در حال اجراست")
            .setContentText(
                "رله روی 127.0.0.1:${settings.listenPort} — روش ${settings.method.faLabel}",
            )
            .setContentIntent(openIntent)
            .addAction(0, "توقف", stopIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val ACTION_START = "ir.snibypass.action.START"
        const val ACTION_STOP = "ir.snibypass.action.STOP"
        private const val CHANNEL_ID = "relay"
        private const val NOTIFICATION_ID = 40443

        fun start(context: Context) {
            val intent = Intent(context, RelayService::class.java)
                .setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, RelayService::class.java)
                .setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
