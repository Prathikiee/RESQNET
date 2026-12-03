package com.resqnet.app

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = DtnResqnetApplication::class)
class DtnResqnetApplicationTest {

    @Test
    fun testApplicationInitializationSuccess() {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        assertNotNull(app)
        assertTrue(app.isInitialized)
        assertNotNull(app.database)
        assertNotNull(app.dtnQueueManager)
        assertNotNull(app.secureDtnIngress)
    }

    @Test
    fun testApplicationInitializationFailureHandling() {
        // Create an uninitialized application instance and inject a failing DtnInitializer
        val failingApp = DtnResqnetApplication()
        failingApp.dtnInitializer = object : DtnInitializer() {
            override fun createDatabase(context: android.content.Context): com.resqnet.app.dtn.db.DtnDatabase {
                throw RuntimeException("Simulated database construction failure")
            }
        }

        failingApp.onCreate()

        assertFalse(failingApp.isInitialized)
        assertFalse(failingApp.isStartupRecoveryComplete)
        assertNull(failingApp.database)
        assertNull(failingApp.dtnQueueManager)
        assertNull(failingApp.secureDtnIngress)
    }
}
