package com.offline.passgen.generator

import java.security.SecureRandom
import kotlin.math.ln

/**
 * Cryptographically secure offline password generator backed by [SecureRandom].
 */
class PasswordGenerator(
    private val secureRandom: SecureRandom = SecureRandom(),
) {
    fun generate(config: PasswordConfig): String {
        require(config.length in PasswordConfig.MIN_LENGTH..PasswordConfig.MAX_LENGTH) {
            "密码长度必须在 ${PasswordConfig.MIN_LENGTH} 到 ${PasswordConfig.MAX_LENGTH} 位之间"
        }
        require(config.hasAnyCharset()) {
            "至少需要选择一种字符类型"
        }

        val activePools = buildActivePools(config)
        val combinedPool = activePools.joinToString(separator = "")
        val result = CharArray(config.length)

        // Guarantee at least one character from each enabled character class.
        var index = 0
        for (pool in activePools) {
            if (index < config.length) {
                result[index++] = pool[secureRandom.nextInt(pool.length)]
            }
        }

        // Fill remaining positions uniformly from the combined character pool.
        while (index < config.length) {
            result[index++] = combinedPool[secureRandom.nextInt(combinedPool.length)]
        }

        // Unbiased Fisher-Yates shuffle using CSPRNG.
        for (i in result.lastIndex downTo 1) {
            val swapIndex = secureRandom.nextInt(i + 1)
            val tmp = result[i]
            result[i] = result[swapIndex]
            result[swapIndex] = tmp
        }

        val generated = String(result)
        result.fill('\u0000')
        return generated
    }

    fun evaluateStrength(password: String, config: PasswordConfig? = null): PasswordStrength {
        if (password.isEmpty()) {
            return PasswordStrength(entropyBits = 0.0, level = StrengthLevel.WEAK)
        }

        val poolSize = if (config != null && config.hasAnyCharset()) {
            buildActivePools(config).sumOf { it.length }
        } else {
            estimatePoolSizeFromContent(password)
        }

        val entropyBits = if (poolSize > 1) {
            password.length * (ln(poolSize.toDouble()) / ln(2.0))
        } else {
            0.0
        }

        val level = when {
            entropyBits < 45.0 -> StrengthLevel.WEAK
            entropyBits < 65.0 -> StrengthLevel.FAIR
            entropyBits < 85.0 -> StrengthLevel.GOOD
            entropyBits < 110.0 -> StrengthLevel.STRONG
            else -> StrengthLevel.VERY_STRONG
        }

        return PasswordStrength(entropyBits = entropyBits, level = level)
    }

    private fun buildActivePools(config: PasswordConfig): List<String> = buildList {
        if (config.includeUppercase) {
            add(if (config.excludeAmbiguous) UPPERCASE_CLEAR else UPPERCASE)
        }
        if (config.includeLowercase) {
            add(if (config.excludeAmbiguous) LOWERCASE_CLEAR else LOWERCASE)
        }
        if (config.includeDigits) {
            add(if (config.excludeAmbiguous) DIGITS_CLEAR else DIGITS)
        }
        if (config.includeSymbols) {
            add(SYMBOLS)
        }
    }

    private fun estimatePoolSizeFromContent(password: String): Int {
        var size = 0
        if (password.any { it in 'A'..'Z' }) size += UPPERCASE.length
        if (password.any { it in 'a'..'z' }) size += LOWERCASE.length
        if (password.any { it in '0'..'9' }) size += DIGITS.length
        if (password.any { it !in 'A'..'Z' && it !in 'a'..'z' && it !in '0'..'9' }) size += SYMBOLS.length
        return size
    }

    companion object {
        const val UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        const val LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
        const val DIGITS = "0123456789"
        const val SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

        const val UPPERCASE_CLEAR = "ABCDEFGHJKLMNPQRSTUVWXYZ" // excludes I, O
        const val LOWERCASE_CLEAR = "abcdefghijkmnpqrstuvwxyz" // excludes l, o
        const val DIGITS_CLEAR = "23456789"                      // excludes 0, 1
        const val AMBIGUOUS_CHARS = "0Oo1lI"
    }
}
