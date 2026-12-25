package com.offline.passgen.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.offline.passgen.generator.StrengthLevel

@Composable
fun ColorCodedPasswordText(
    password: String,
    visible: Boolean,
    modifier: Modifier = Modifier,
    fontSize: TextUnit = 21.sp,
) {
    val letterColor = MaterialTheme.colorScheme.onSurface
    val digitColor = MaterialTheme.colorScheme.primary
    val symbolColor = MaterialTheme.colorScheme.tertiary

    if (!visible) {
        Text(
            text = "•".repeat(password.length.coerceAtMost(24)),
            modifier = modifier,
            fontFamily = FontFamily.Monospace,
            fontSize = fontSize,
            letterSpacing = 2.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        return
    }

    val annotated = buildAnnotatedString {
        password.forEach { ch ->
            val color = when {
                ch.isDigit() -> digitColor
                ch.isLetter() -> letterColor
                else -> symbolColor
            }
            withStyle(SpanStyle(color = color, fontWeight = FontWeight.SemiBold)) {
                append(ch)
            }
        }
    }

    Text(
        text = annotated,
        modifier = modifier,
        fontFamily = FontFamily.Monospace,
        fontSize = fontSize,
        lineHeight = (fontSize.value + 8f).sp,
    )
}

@Composable
fun ClipboardCountdownBanner(
    remainingSeconds: Int?,
    onClearNow: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AnimatedVisibility(visible = remainingSeconds != null, modifier = modifier) {
        Surface(
            color = MaterialTheme.colorScheme.tertiaryContainer,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 6.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Filled.CleaningServices,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = "剪贴板 ${remainingSeconds ?: 0} 秒后清空",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
                FilledTonalButton(onClick = onClearNow) {
                    Text("立即清空")
                }
            }
        }
    }
}

@Composable
fun strengthColor(level: StrengthLevel): Color = when (level) {
    StrengthLevel.WEAK -> MaterialTheme.colorScheme.error
    StrengthLevel.FAIR -> MaterialTheme.colorScheme.tertiary
    StrengthLevel.GOOD -> MaterialTheme.colorScheme.primary
    StrengthLevel.STRONG -> MaterialTheme.colorScheme.secondary
    StrengthLevel.VERY_STRONG -> MaterialTheme.colorScheme.secondary
}
