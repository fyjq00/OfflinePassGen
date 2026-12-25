package main

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"strings"
)

const (
	poolUpper      = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	poolLower      = "abcdefghijklmnopqrstuvwxyz"
	poolDigits     = "0123456789"
	poolSymbols    = "!@#$%^&*()-_=+[]{}|;:,.<>?"
	poolUpperClear = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	poolLowerClear = "abcdefghijkmnpqrstuvwxyz"
	poolDigitsClr  = "23456789"
)

type PasswordConfig struct {
	Length           int  `json:"length"`
	IncludeUppercase bool `json:"includeUppercase"`
	IncludeLowercase bool `json:"includeLowercase"`
	IncludeDigits    bool `json:"includeDigits"`
	IncludeSymbols   bool `json:"includeSymbols"`
	ExcludeAmbiguous bool `json:"excludeAmbiguous"`
}

type PasswordStrength struct {
	EntropyBits float64 `json:"entropyBits"`
	Level       string  `json:"level"`
	LabelZh     string  `json:"labelZh"`
	Score       float64 `json:"score"`
}

func (c PasswordConfig) CharsetSummary() string {
	var parts []string
	if c.IncludeUppercase {
		parts = append(parts, "大写")
	}
	if c.IncludeLowercase {
		parts = append(parts, "小写")
	}
	if c.IncludeDigits {
		parts = append(parts, "数字")
	}
	if c.IncludeSymbols {
		parts = append(parts, "符号")
	}
	base := strings.Join(parts, "·")
	if c.ExcludeAmbiguous {
		return base + " (无易混淆字符)"
	}
	return base
}

func buildActivePools(c PasswordConfig) []string {
	var pools []string
	if c.IncludeUppercase {
		if c.ExcludeAmbiguous {
			pools = append(pools, poolUpperClear)
		} else {
			pools = append(pools, poolUpper)
		}
	}
	if c.IncludeLowercase {
		if c.ExcludeAmbiguous {
			pools = append(pools, poolLowerClear)
		} else {
			pools = append(pools, poolLower)
		}
	}
	if c.IncludeDigits {
		if c.ExcludeAmbiguous {
			pools = append(pools, poolDigitsClr)
		} else {
			pools = append(pools, poolDigits)
		}
	}
	if c.IncludeSymbols {
		pools = append(pools, poolSymbols)
	}
	return pools
}

func secureRandInt(bound int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(bound)))
	if err != nil {
		panic(err)
	}
	return int(n.Int64())
}

func GeneratePassword(cfg PasswordConfig) (string, PasswordStrength, error) {
	if cfg.Length < 8 || cfg.Length > 64 {
		return "", PasswordStrength{}, errors.New("密码长度须在 8 到 64 位之间")
	}
	pools := buildActivePools(cfg)
	if len(pools) == 0 {
		return "", PasswordStrength{}, errors.New("至少选择一种字符类型")
	}
	combined := strings.Join(pools, "")
	out := make([]byte, cfg.Length)
	idx := 0
	for _, p := range pools {
		if idx < cfg.Length {
			out[idx] = p[secureRandInt(len(p))]
			idx++
		}
	}
	for idx < cfg.Length {
		out[idx] = combined[secureRandInt(len(combined))]
		idx++
	}
	for i := len(out) - 1; i > 0; i-- {
		j := secureRandInt(i + 1)
		out[i], out[j] = out[j], out[i]
	}

	pwd := string(out)
	for i := range out {
		out[i] = 0
	}
	strength := EvaluateStrength(pwd, len(combined))
	return pwd, strength, nil
}

func EvaluateStrength(password string, poolSize int) PasswordStrength {
	if len(password) == 0 || poolSize <= 1 {
		return PasswordStrength{EntropyBits: 0, Level: "WEAK", LabelZh: "偏弱", Score: 0.2}
	}
	bits := float64(len(password)) * math.Log2(float64(poolSize))
	switch {
	case bits < 45:
		return PasswordStrength{EntropyBits: bits, Level: "WEAK", LabelZh: "偏弱", Score: 0.2}
	case bits < 65:
		return PasswordStrength{EntropyBits: bits, Level: "FAIR", LabelZh: "一般", Score: 0.4}
	case bits < 85:
		return PasswordStrength{EntropyBits: bits, Level: "GOOD", LabelZh: "较强", Score: 0.65}
	case bits < 110:
		return PasswordStrength{EntropyBits: bits, Level: "STRONG", LabelZh: "强", Score: 0.85}
	default:
		return PasswordStrength{EntropyBits: bits, Level: "VERY_STRONG", LabelZh: "极强", Score: 1.0}
	}
}

func summarizePasswordContent(password string) (int, string) {
	hasUpper, hasLower, hasDigit, hasSym := false, false, false, false
	for _, r := range password {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	pool := 0
	var parts []string
	if hasUpper {
		pool += 26
		parts = append(parts, "大写")
	}
	if hasLower {
		pool += 26
		parts = append(parts, "小写")
	}
	if hasDigit {
		pool += 10
		parts = append(parts, "数字")
	}
	if hasSym {
		pool += len(poolSymbols)
		parts = append(parts, "符号")
	}
	if len(parts) == 0 {
		return 1, "自定义"
	}
	return pool, strings.Join(parts, "·")
}
