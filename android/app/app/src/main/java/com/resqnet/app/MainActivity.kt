package com.resqnet.app

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.location.AndroidLocationProvider
import com.resqnet.app.security.integration.FailClosedSosSubmissionGateway
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.sos.SosViewModel
import com.resqnet.app.ui.theme.ResqnetTheme

class MainActivity : ComponentActivity() {
    private val sosViewModel: SosViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                if (modelClass.isAssignableFrom(SosViewModel::class.java)) {
                    val gateway = (applicationContext as? DtnResqnetApplication)?.sosSubmissionGateway
                        ?: FailClosedSosSubmissionGateway()
                    return SosViewModel(
                        draftFactory = SosDraftFactory(),
                        locationProvider = AndroidLocationProvider(applicationContext),
                        locationDebugLogger = if (BuildConfig.DEBUG) {
                            { message -> Log.d("ResqnetLocation", message) }
                        } else {
                            {}
                        },
                        submissionGateway = gateway,
                    ) as T
                }
                throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = sosViewModel)
            }
        }
    }
}
