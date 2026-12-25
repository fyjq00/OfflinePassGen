package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	pbkdf2Salt       = "OfflinePassGen.SyncKey.v1"
	pbkdf2Iterations = 100000
	syncKeyBytes     = 32
	gcmIVBytes       = 12
	maxFrameBytes    = 32 * 1024 * 1024

	frameTypeJSON     byte = 1
	frameTypeFileBlob byte = 2
)

// PBKDF2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 (stdlib-only, matches Java PBKDF2WithHmacSHA256).
func PBKDF2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockIdx [4]byte

	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)

		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func DeriveSyncKey(passphrase string) []byte {
	return PBKDF2SHA256([]byte(strings.TrimSpace(passphrase)), []byte(pbkdf2Salt), pbkdf2Iterations, syncKeyBytes)
}

func ComputeGroupID(syncKey []byte) string {
	h := sha256.New()
	h.Write([]byte("group:"))
	h.Write(syncKey)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func GeneratePairingPassphrase() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	parts := make([]string, 4)
	for i := 0; i < 4; i++ {
		buf := make([]byte, 4)
		for j := 0; j < 4; j++ {
			buf[j] = alphabet[secureRandInt(len(alphabet))]
		}
		parts[i] = string(buf)
	}
	return strings.Join(parts, "-")
}

// Local vault file format: [1B version=1][1B ivLen=12][12B IV][AES-GCM ciphertext+tag]
func EncryptLocalVault(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, gcmIVBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, iv, plaintext, nil)
	out := make([]byte, 2+len(iv)+len(ct))
	out[0] = 1
	out[1] = byte(len(iv))
	copy(out[2:], iv)
	copy(out[2+len(iv):], ct)
	return out, nil
}

func DecryptLocalVault(key, data []byte) ([]byte, error) {
	if len(data) < 3 {
		return nil, errors.New("corrupted vault payload")
	}
	if data[0] != 1 {
		return nil, fmt.Errorf("unsupported vault version: %d", data[0])
	}
	ivLen := int(data[1])
	if ivLen < 12 || ivLen > 32 || len(data) <= 2+ivLen {
		return nil, errors.New("invalid vault IV length")
	}
	iv := data[2 : 2+ivLen]
	ct := data[2+ivLen:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv, ct, nil)
}

// P2P wire format: [4B big-endian len][12B IV][AES-GCM([1B frameType][body])]
func EncryptSyncFrame(syncKey []byte, frameType byte, body []byte) ([]byte, error) {
	block, err := aes.NewCipher(syncKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, gcmIVBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	plain := make([]byte, 1+len(body))
	plain[0] = frameType
	copy(plain[1:], body)
	ct := gcm.Seal(nil, iv, plain, nil)
	out := make([]byte, len(iv)+len(ct))
	copy(out, iv)
	copy(out[len(iv):], ct)
	return out, nil
}

func WriteEncryptedFrame(w io.Writer, syncKey []byte, frameType byte, body []byte) error {
	enc, err := EncryptSyncFrame(syncKey, frameType, body)
	if err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(enc)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(enc)
	return err
}

func ReadEncryptedFrame(r io.Reader, syncKey []byte) (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	frameLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	if frameLen <= gcmIVBytes+16 || frameLen > maxFrameBytes {
		return 0, nil, fmt.Errorf("invalid frame length: %d", frameLen)
	}
	enc := make([]byte, frameLen)
	if _, err := io.ReadFull(r, enc); err != nil {
		return 0, nil, err
	}
	block, err := aes.NewCipher(syncKey)
	if err != nil {
		return 0, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, nil, err
	}
	plain, err := gcm.Open(nil, enc[:gcmIVBytes], enc[gcmIVBytes:], nil)
	if err != nil {
		return 0, nil, err
	}
	if len(plain) < 1 {
		return 0, nil, errors.New("empty frame")
	}
	return plain[0], plain[1:], nil
}

func EncodeFileBlobBody(fileID string, fileBytes []byte) []byte {
	idBytes := []byte(fileID)
	out := make([]byte, 4+len(idBytes)+len(fileBytes))
	binary.BigEndian.PutUint32(out[:4], uint32(len(idBytes)))
	copy(out[4:], idBytes)
	copy(out[4+len(idBytes):], fileBytes)
	return out
}

func DecodeFileBlobBody(body []byte) (string, []byte, error) {
	if len(body) < 4 {
		return "", nil, errors.New("malformed file blob")
	}
	idLen := int(binary.BigEndian.Uint32(body[:4]))
	if idLen <= 0 || 4+idLen > len(body) {
		return "", nil, errors.New("invalid file id length")
	}
	return string(body[4 : 4+idLen]), body[4+idLen:], nil
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func NewUUID() string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
