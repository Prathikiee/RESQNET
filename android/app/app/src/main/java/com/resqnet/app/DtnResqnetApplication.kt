package com.resqnet.app

import android.app.Application
import android.util.Log
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Open boundary class enabling test-driven simulation of component construction failures
 * without modifying production dependency wiring or fake security implementations.
 */
open class DtnInitializer {
    open fun createDatabase(context: android.content.Context): DtnDatabase {
        return DtnDatabaseProvider.getInstance(context)
    }

    open fun createQueueManager(database: DtnDatabase): DtnQueueManager {
        return DtnQueueManager(database)
    }

    open fun createIngress(database: DtnDatabase): SecureDtnIngress {
        val replayRecordStore = RoomReplayRecordStore(database, database.dedupDao())
        val replayDetector = DefaultReplayDetector(replayRecordStore)
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val trustEvaluator = DefaultSenderTrustEvaluator()
        val verificationCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = trustEvaluator,
            replayDetector = replayDetector,
        )
        val securityPort = CoordinatorMeshIncomingSecurityPort(verificationCoordinator)
        return SecureDtnIngress(database, securityPort)
    }
}

class DtnResqnetApplication : Application() {

    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    var database: DtnDatabase? = null
        private set

    var dtnQueueManager: DtnQueueManager? = null
        private set

    var secureDtnIngress: SecureDtnIngress? = null
        private set

    @Volatile
    var isInitialized: Boolean = false
        private set

    @Volatile
    var isStartupRecoveryComplete: Boolean = false
        private set

    @Volatile
    internal var startupRecoveryJob: Job? = null
        private set

    internal var dtnInitializer: DtnInitializer = DtnInitializer()

    override fun onCreate() {
        super.onCreate()
        try {
            // 1. Initialize persistent database instance using DtnInitializer boundary
            val db = dtnInitializer.createDatabase(this)

            // 2. Initialize DtnQueueManager
            val queueManager = dtnInitializer.createQueueManager(db)

            // 3. Initialize SecureDtnIngress with security verification wiring
            val ingress = dtnInitializer.createIngress(db)

            // Commit all components atomically once fully constructed (preventing partial initialization state)
            database = db
            dtnQueueManager = queueManager
            secureDtnIngress = ingress
            isInitialized = true

            // 4. Execute startup recovery asynchronously on application scope (non-blocking main thread)
            startupRecoveryJob = applicationScope.launch {
                try {
                    val recovered = queueManager.initializeOnStartup()
                    isStartupRecoveryComplete = true
                    Log.i(TAG, "DTN startup recovery completed successfully: recovered $recovered transmitting messages.")
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    isStartupRecoveryComplete = false
                    Log.e(TAG, "DTN startup recovery failed", e)
                }
            }
        } catch (e: Exception) {
            isInitialized = false
            isStartupRecoveryComplete = false
            database = null
            dtnQueueManager = null
            secureDtnIngress = null
            Log.e(TAG, "Failed to initialize DTN components in DtnResqnetApplication. Components marked uninitialized.", e)
        }
    }

    companion object {
        private const val TAG = "DtnResqnetApplication"
    }
}
