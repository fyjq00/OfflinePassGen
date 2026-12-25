package com.offline.passgen

import com.offline.passgen.generator.PasswordConfig
import com.offline.passgen.generator.PasswordGenerator
import com.offline.passgen.generator.StrengthLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordGeneratorTest {

    private val generator = PasswordGenerator()

    @Test
    fun `generates exact requested length across min default and max`() {
        listOf(PasswordConfig.MIN_LENGTH, PasswordConfig.DEFAULT_LENGTH, PasswordConfig.MAX_LENGTH).forEach { len ->
            val password = generator.generate(PasswordConfig(length = len))
            assertEquals(len, password.length)
        }
    }

    @Test
    fun `guarantees at least one character from every enabled class`() {
        val config = PasswordConfig(
            length = 8,
            includeUppercase = true,
            includeLowercase = true,
            includeDigits = true,
            includeSymbols = true,
        )
        repeat(100) {
            val pwd = generator.generate(config)
            assertTrue("Missing uppercase in $pwd", pwd.any { it in PasswordGenerator.UPPERCASE })
            assertTrue("Missing lowercase in $pwd", pwd.any { it in PasswordGenerator.LOWERCASE })
            assertTrue("Missing digit in $pwd", pwd.any { it in PasswordGenerator.DIGITS })
            assertTrue("Missing symbol in $pwd", pwd.any { it in PasswordGenerator.SYMBOLS })
        }
    }

    @Test
    fun `excludes ambiguous characters when option enabled`() {
        val config = PasswordConfig(
            length = 64,
            includeUppercase = true,
            includeLowercase = true,
            includeDigits = true,
            includeSymbols = false,
            excludeAmbiguous = true,
        )
        repeat(50) {
            val pwd = generator.generate(config)
            assertFalse(
                "Found ambiguous character in $pwd",
                pwd.any { it in PasswordGenerator.AMBIGUOUS_CHARS },
            )
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun `rejects empty character set`() {
        generator.generate(
            PasswordConfig(
                length = 16,
                includeUppercase = false,
                includeLowercase = false,
                includeDigits = false,
                includeSymbols = false,
            ),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun `rejects length below minimum`() {
        generator.generate(PasswordConfig(length = 4))
    }

    @Test
    fun `evaluates entropy and strength levels accurately`() {
        val weakConfig = PasswordConfig(
            length = 8,
            includeUppercase = false,
            includeLowercase = false,
            includeDigits = true,
            includeSymbols = false,
        )
        val weakStrength = generator.evaluateStrength("12345678", weakConfig)
        assertEquals(StrengthLevel.WEAK, weakStrength.level)

        val strongConfig = PasswordConfig(length = 24)
        val strongPwd = generator.generate(strongConfig)
        val strongStrength = generator.evaluateStrength(strongPwd, strongConfig)
        assertEquals(StrengthLevel.VERY_STRONG, strongStrength.level)
        assertTrue(strongStrength.entropyBits > 140.0)
    }

    @Test
    fun `consecutive generations produce distinct passwords`() {
        val config = PasswordConfig(length = 20)
        val first = generator.generate(config)
        val second = generator.generate(config)
        assertNotEquals(first, second)
    }
}
