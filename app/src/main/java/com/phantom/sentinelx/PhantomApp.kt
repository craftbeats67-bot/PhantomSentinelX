package com.phantom.sentinelx

import android.app.Application
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.phantom.sentinelx.core.FeedUpdateWorker
import com.phantom.sentinelx.core.Notifier
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.core.WatchdogWorker
import java.util.concurrent.TimeUnit

class PhantomApp : Application() {
    override fun onCreate() {
        super.onCreate()
        ServiceLocator.init(this)
        com.phantom.sentinelx.sound.SoundEngine.init(this)
        Notifier.ensureChannels(this)
        scheduleWorkers()
    }

    private fun scheduleWorkers() {
        val wm = WorkManager.getInstance(this)
        wm.enqueueUniquePeriodicWork(
            "watchdog",
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<WatchdogWorker>(15, TimeUnit.MINUTES).build()
        )
        wm.enqueueUniquePeriodicWork(
            "feeds",
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<FeedUpdateWorker>(24, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
        )
    }
}
