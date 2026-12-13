package org.tgcalltunnel.client.ui

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val DarkPalette = darkColorScheme(
    primary = Color(0xFF4FC3F7),
    onPrimary = Color(0xFF00344C),
    primaryContainer = Color(0xFF004C6D),
    onPrimaryContainer = Color(0xFFC5E7FF),
    secondary = Color(0xFF81D4FA),
    onSecondary = Color(0xFF003549),
    secondaryContainer = Color(0xFF1A3447),
    onSecondaryContainer = Color(0xFFD0E8F8),
    tertiary = Color(0xFF80CBC4),
    background = Color(0xFF0E151C),
    onBackground = Color(0xFFE1E8EF),
    surface = Color(0xFF15202B),
    onSurface = Color(0xFFE1E8EF),
    surfaceVariant = Color(0xFF1F2E3D),
    onSurfaceVariant = Color(0xFFB5C4D3),
    error = Color(0xFFFFB4AB)
)

private val LightPalette = lightColorScheme(
    primary = Color(0xFF0277BD),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD1ECFF),
    onPrimaryContainer = Color(0xFF001E30),
    secondary = Color(0xFF0288D1),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE3F2FD),
    onSecondaryContainer = Color(0xFF0D283A),
    tertiary = Color(0xFF00796B),
    background = Color(0xFFF5F8FB),
    onBackground = Color(0xFF141C24),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF141C24),
    surfaceVariant = Color(0xFFE6EEF6),
    onSurfaceVariant = Color(0xFF425261),
    error = Color(0xFFBA1A1A)
)

object StatusColors {
    val Connected = Color(0xFF4CAF50)
    val Connecting = Color(0xFFFFB300)
    val FloodWait = Color(0xFFFF9800)
    val Dead = Color(0xFFEF5350)
    val TerminalBg = Color(0xFF0B1117)
    val TerminalText = Color(0xFFD6E2EE)
}

@Composable
fun TgCallTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val scheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkPalette
        else -> LightPalette
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            @Suppress("DEPRECATION")
            window.statusBarColor = Color.Transparent.toArgb()
            @Suppress("DEPRECATION")
            window.navigationBarColor = Color.Transparent.toArgb()
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !darkTheme
                isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }

    MaterialTheme(
        colorScheme = scheme,
        content = content
    )
}
