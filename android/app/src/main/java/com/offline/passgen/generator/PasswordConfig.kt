package com.offline.passgen.generator

data class PasswordConfig(
    val length: Int = DEFAULT_LENGTH,
    val includeUppercase: Boolean = true,
    val includeLowercase: Boolean = true,
    val includeDigits: Boolean = true,
    val includeSymbols: Boolean = true,
    val excludeAmbiguous: Boolean = false,
) {
    fun hasAnyCharset(): Boolean =
        includeUppercase || includeLowercase || includeDigits || includeSymbols

    fun charsetSummary(): String {
        val parts = buildList {
            if (includeUppercase) add("大写")
            if (includeLowercase) add("小写")
            if (includeDigits) add("数字")
            if (includeSymbols) add("符号")
        }
        val base = parts.joinToString("·")
        return if (excludeAmbiguous) "$base (无易混淆字符)" else base
    }

    companion object {
        const val MIN_LENGTH = 8
        const val MAX_LENGTH = 64
        const val DEFAULT_LENGTH = 20
    }
}

enum class StrengthLevel(val labelZh: String, val score: Float) {
    WEAK("偏弱", 0.2f),
    FAIR("一般", 0.4f),
    GOOD("较强", 0.65f),
    STRONG("强", 0.85f),
    VERY_STRONG("极强", 1.0f),
}

data class PasswordStrength(
    val entropyBits: Double,
    val level: StrengthLevel,
)
