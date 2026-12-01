package com.resqnet.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.sos.SosViewModel
import com.resqnet.app.ui.theme.ResqnetTheme

class MainActivity : ComponentActivity() {
    private val sosViewModel: SosViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = sosViewModel)
            }
        }
    }
}
