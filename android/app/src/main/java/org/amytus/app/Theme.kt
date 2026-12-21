package org.amytus.app

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Fixed colours that are not part of the Material colour roles. */
internal object Palette {
    val Violet = Color(0xFF8B5CF6)
    val VioletDeep = Color(0xFF5B34C9)
    val Good = Color(0xFF34D399)
    val Warn = Color(0xFFE0655A)

    /** Bubble of an own message / of a received one. */
    val BubbleMine = Color(0xFF2B2250)
    val BubbleTheirs = Color(0xFF1A2029)

    /** Avatar backgrounds, picked by contact id. */
    val Avatars = listOf(
        Color(0xFF6D4FD6),
        Color(0xFF2F7D6B),
        Color(0xFF9A5B2E),
        Color(0xFF2E6B9A),
        Color(0xFF8A3F6E),
        Color(0xFF5C6B2E),
    )
}

private val AmytusColors = darkColorScheme(
    primary = Palette.Violet,
    onPrimary = Color.White,
    primaryContainer = Palette.BubbleMine,
    onPrimaryContainer = Color(0xFFE9DDFF),
    secondary = Palette.Violet,
    onSecondary = Color.White,
    background = Color(0xFF0E1116),
    onBackground = Color(0xFFE6E8EC),
    surface = Color(0xFF0E1116),
    onSurface = Color(0xFFE6E8EC),
    surfaceVariant = Color(0xFF161B22),
    onSurfaceVariant = Color(0xFF9BA3AF),
    outline = Color(0xFF3A4350),
    outlineVariant = Color(0xFF232A34),
    error = Palette.Warn,
    onError = Color.White,
)

private val AmytusTypography = Typography(
    headlineLarge = TextStyle(fontSize = 30.sp, fontWeight = FontWeight.Bold, lineHeight = 36.sp),
    titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.SemiBold, lineHeight = 26.sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, lineHeight = 22.sp),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.SemiBold, lineHeight = 20.sp),
    labelSmall = TextStyle(fontSize = 11.sp, lineHeight = 14.sp),
)

/** Dark-only theme: one look everywhere, whatever the system setting. */
@Composable
internal fun AmytusTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AmytusColors,
        typography = AmytusTypography,
        content = content,
    )
}
