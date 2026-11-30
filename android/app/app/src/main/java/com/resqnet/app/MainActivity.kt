package com.resqnet.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.theme.ResqnetTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ResqnetTheme {
                SOSHomeScreen()
            }
        }
    }
}
