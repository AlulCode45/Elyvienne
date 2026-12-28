package elyvienne

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	magicBytes      = "ELVN"
	formatVersionV1 = 0x01
	algoAES256GCM   = 0x01
	algoChaCha20    = 0x02
	tagLen          = 16
	wrappedDEKLen   = 40
	minHeaderLen    = 36
)

var aesKWDefaultIV = [8]byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// EncHeader holds the decoded big-endian ELVN v1 header metadata.
type EncHeader struct {
	FormatVersion uint8
	Algorithm     string
	Flags         uint16
	KeyVersion    uint32
	ChunkSize     uint32
	PlaintextSize uint64
	BaseNonce     [12]byte
	ClientID      string
	ResourceID    string
	ContentType   string
	WrappedDEK    []byte
	HeaderLen     int
}

// DecodeEncHeader parses an ELVN v1 binary header and returns the parsed header and raw header slice.
func DecodeEncHeader(buf []byte) (*EncHeader, []byte, error) {
	if len(buf) < minHeaderLen {
		return nil, nil, errors.New("INVALID_HEADER: truncated ELVN header")
	}
	if string(buf[:4]) != magicBytes {
		return nil, nil, errors.New("INVALID_MAGIC: expected ELVN header")
	}
	version := buf[4]
	if version != formatVersionV1 {
		return nil, nil, fmt.Errorf("UNSUPPORTED_VERSION: %d", version)
	}

	var algo string
	switch buf[5] {
	case algoAES256GCM:
		algo = "AES-256-GCM"
	case algoChaCha20:
		algo = "ChaCha20-Poly1305"
	default:
		return nil, nil, fmt.Errorf("UNSUPPORTED_ALGORITHM: %d", buf[5])
	}

	flags := binary.BigEndian.Uint16(buf[6:8])
	keyVersion := binary.BigEndian.Uint32(buf[8:12])
	chunkSize := binary.BigEndian.Uint32(buf[12:16])
	if chunkSize == 0 {
		return nil, nil, errors.New("INVALID_HEADER: chunk_size must be > 0")
	}
	plaintextSize := binary.BigEndian.Uint64(buf[16:24])

	var baseNonce [12]byte
	copy(baseNonce[:], buf[24:36])

	offset := minHeaderLen
	readField := func(name string) ([]byte, error) {
		if offset+2 > len(buf) {
			return nil, fmt.Errorf("INVALID_HEADER: missing %s length", name)
		}
		fieldLen := int(binary.BigEndian.Uint16(buf[offset : offset+2]))
		offset += 2
		if offset+fieldLen > len(buf) {
			return nil, fmt.Errorf("INVALID_HEADER: truncated %s", name)
		}
		val := buf[offset : offset+fieldLen]
		offset += fieldLen
		return val, nil
	}

	clientIDBytes, err := readField("client_id")
	if err != nil {
		return nil, nil, err
	}
	resourceIDBytes, err := readField("resource_id")
	if err != nil {
		return nil, nil, err
	}
	contentTypeBytes, err := readField("content_type")
	if err != nil {
		return nil, nil, err
	}
	wrappedDEKSlice, err := readField("wrapped_dek")
	if err != nil {
		return nil, nil, err
	}
	if len(wrappedDEKSlice) != wrappedDEKLen {
		return nil, nil, fmt.Errorf("INVALID_WRAPPED_DEK_LEN: %d", len(wrappedDEKSlice))
	}

	wrappedCopy := make([]byte, wrappedDEKLen)
	copy(wrappedCopy, wrappedDEKSlice)

	hdr := &EncHeader{
		FormatVersion: version,
		Algorithm:     algo,
		Flags:         flags,
		KeyVersion:    keyVersion,
		ChunkSize:     chunkSize,
		PlaintextSize: plaintextSize,
		BaseNonce:     baseNonce,
		ClientID:      string(clientIDBytes),
		ResourceID:    string(resourceIDBytes),
		ContentType:   string(contentTypeBytes),
		WrappedDEK:    wrappedCopy,
		HeaderLen:     offset,
	}

	return hdr, buf[:offset], nil
}

// DeriveChunkNonce XORs the 64-bit big-endian chunk index into the last 8 bytes of baseNonce.
func DeriveChunkNonce(baseNonce [12]byte, chunkIndex uint64) [12]byte {
	nonce := baseNonce
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBuf[i]
	}
	return nonce
}

// BuildChunkAAD constructs the 41-byte AAD: SHA-256(rawHeader) || chunk_index || is_final.
func BuildChunkAAD(headerHash [32]byte, chunkIndex uint64, isFinal bool) [41]byte {
	var aad [41]byte
	copy(aad[:32], headerHash[:])
	binary.BigEndian.PutUint64(aad[32:40], chunkIndex)
	if isFinal {
		aad[40] = 1
	} else {
		aad[40] = 0
	}
	return aad
}

// DecryptEncBytes decrypts an entire ELVN v1 payload in memory using the unwrapped 32-byte DEK.
func DecryptEncBytes(buf []byte, dek []byte) ([]byte, error) {
	if len(dek) != 32 {
		return nil, errors.New("INVALID_DEK: expected 32-byte DEK")
	}
	hdr, rawHeader, err := DecodeEncHeader(buf)
	if err != nil {
		return nil, err
	}

	var aead cipher.AEAD
	switch hdr.Algorithm {
	case "AES-256-GCM":
		block, err := aes.NewCipher(dek)
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
	case "ChaCha20-Poly1305":
		aead, err = chacha20poly1305.New(dek)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("UNSUPPORTED_ALGORITHM: %s", hdr.Algorithm)
	}

	headerHash := sha256.Sum256(rawHeader)
	chunkSize := uint64(hdr.ChunkSize)
	var totalChunks uint64
	if hdr.PlaintextSize == 0 {
		totalChunks = 1
	} else {
		totalChunks = (hdr.PlaintextSize + chunkSize - 1) / chunkSize
	}

	out := make([]byte, 0, hdr.PlaintextSize)
	offset := hdr.HeaderLen

	for idx := uint64(0); idx < totalChunks; idx++ {
		var expectedPtLen int
		if hdr.PlaintextSize == 0 {
			expectedPtLen = 0
		} else {
			remaining := hdr.PlaintextSize - idx*chunkSize
			if remaining > chunkSize {
				expectedPtLen = int(chunkSize)
			} else {
				expectedPtLen = int(remaining)
			}
		}

		ctWithTagLen := expectedPtLen + tagLen
		if offset+ctWithTagLen > len(buf) {
			return nil, errors.New("UNEXPECTED_EOF: truncated encrypted chunk")
		}

		ctWithTag := buf[offset : offset+ctWithTagLen]
		offset += ctWithTagLen

		isFinal := idx == totalChunks-1
		nonce := DeriveChunkNonce(hdr.BaseNonce, idx)
		aad := BuildChunkAAD(headerHash, idx, isFinal)

		pt, err := aead.Open(nil, nonce[:], ctWithTag, aad[:])
		if err != nil {
			return nil, fmt.Errorf("DECRYPTION_FAILED: chunk %d authentication failed", idx)
		}
		out = append(out, pt...)
	}

	if offset != len(buf) {
		return nil, errors.New("TRAILING_DATA: unexpected bytes after final chunk")
	}

	return out, nil
}

// UnwrapAES256KW implements RFC 3394 Section 2.2.2 AES Key Unwrap with default IV 0xA6A6A6A6A6A6A6A6.
func UnwrapAES256KW(kek, wrapped []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errors.New("INVALID_KEK: expected 32-byte AES-256 KEK")
	}
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, errors.New("INVALID_WRAPPED_KEY: length must be >= 24 and a multiple of 8")
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	n := (len(wrapped) / 8) - 1
	var a [8]byte
	copy(a[:], wrapped[:8])
	r := make([]byte, n*8)
	copy(r, wrapped[8:])

	var b [16]byte
	var tBuf [8]byte
	defer func() {
		clearBytes(b[:])
		clearBytes(a[:])
	}()

	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			t := uint64(n*j + i + 1)
			binary.BigEndian.PutUint64(tBuf[:], t)
			for k := 0; k < 8; k++ {
				b[k] = a[k] ^ tBuf[k]
			}
			copy(b[8:16], r[i*8:(i+1)*8])
			block.Decrypt(b[:], b[:])
			copy(a[:], b[:8])
			copy(r[i*8:(i+1)*8], b[8:16])
		}
	}

	if subtle.ConstantTimeCompare(a[:], aesKWDefaultIV[:]) != 1 {
		clearBytes(r)
		return nil, errors.New("AES_KW_INTEGRITY_FAILED: invalid integrity check value")
	}

	return r, nil
}

func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)

	okm := make([]byte, 0, length)
	var t []byte
	counter := byte(1)
	for len(okm) < length {
		expand := hmac.New(sha256.New, prk)
		expand.Write(t)
		expand.Write(info)
		expand.Write([]byte{counter})
		t = expand.Sum(nil)
		okm = append(okm, t...)
		counter++
	}
	clearBytes(prk)
	return okm[:length]
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
