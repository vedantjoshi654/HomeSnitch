package com.homesnitch.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import java.util.Locale

object HsColors {
    val BgDark = Color(0xFF0B1120)
    val SurfaceDark = Color(0xFF111A2E)
    val SurfaceAlt = Color(0xFF17223B)
    val BorderDark = Color(0xFF233252)
    val Emerald = Color(0xFF10B981)
    val EmeraldDim = Color(0xFF064E3B)
    val Cyan = Color(0xFF06B6D4)
    val Amber = Color(0xFFF59E0B)
    val Rose = Color(0xFFF43F5E)
    val TextPrimary = Color(0xFFF8FAFC)
    val TextMuted = Color(0xFF94A3B8)
}

private val HomeSnitchDarkScheme = darkColorScheme(
    primary = HsColors.Emerald,
    onPrimary = Color(0xFF032318),
    secondary = HsColors.Cyan,
    onSecondary = Color(0xFF04262E),
    tertiary = HsColors.Amber,
    background = HsColors.BgDark,
    onBackground = HsColors.TextPrimary,
    surface = HsColors.SurfaceDark,
    onSurface = HsColors.TextPrimary,
    surfaceVariant = HsColors.SurfaceAlt,
    onSurfaceVariant = HsColors.TextMuted,
    error = HsColors.Rose,
    outline = HsColors.BorderDark,
)

@Composable
fun HomeSnitchTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = HomeSnitchDarkScheme,
        content = content,
    )
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = bytes.toDouble()
    var idx = 0
    while (v >= 1024.0 && idx < units.lastIndex) {
        v /= 1024.0
        idx++
    }
    return if (idx == 0) {
        "$bytes B"
    } else {
        String.format(Locale.US, "%.1f %s", v, units[idx])
    }
}

fun formatRate(bytesPerSec: Long): String {
    if (bytesPerSec <= 0L) return "0 B/s"
    return "${formatBytes(bytesPerSec)}/s"
}

fun formatRelativeSec(epochSec: Long): String {
    if (epochSec <= 0L) return "—"
    val now = System.currentTimeMillis() / 1000L
    val diff = (now - epochSec).coerceAtLeast(0L)
    return when {
        diff < 60L -> "${diff}s ago"
        diff < 3600L -> "${diff / 60L}m ago"
        diff < 86400L -> "${diff / 3600L}h ago"
        else -> "${diff / 86400L}d ago"
    }
}

fun policyClassLabel(cls: String): String = when (cls) {
    "A" -> "Class A · Family"
    "B" -> "Class B · Media"
    "C" -> "Class C · Smart Home / IoT"
    else -> "Class D · Unknown / Guest"
}

fun classBadgeColor(cls: String): Color = when (cls) {
    "A" -> HsColors.Emerald
    "B" -> HsColors.Cyan
    "C" -> HsColors.Amber
    else -> HsColors.Rose
}
