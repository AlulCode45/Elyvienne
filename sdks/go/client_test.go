package elyvienne

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestUnwrapAES256KW_RFC3394Vector(t *testing.T) {
	// RFC 3394 Section 4.6: 256-bit KEK, 256-bit Key Data
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	wrapped, _ := hex.DecodeString("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
	expected, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")

	got, err := UnwrapAES256KW(kek, wrapped)
	if err != nil {
		t.Fatalf("UnwrapAES256KW failed: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("mismatch: got %x, want %x", got, expected)
	}
}

func TestELVNv1HeaderAndDecryptRoundTrip(t *testing.T) {
	dek := bytes.Repeat([]byte{0x42}, 32)
	wrappedDEK := bytes.Repeat([]byte{0xAA}, 40)
	var baseNonce [12]byte
	copy(baseNonce[:], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})

	plaintext := []byte("Elyvienne Go SDK ELVN v1 test payload!")

	var hdr bytes.Buffer
	hdr.WriteString("ELVN")
	hdr.WriteByte(0x01)                                        // version
	hdr.WriteByte(0x01)                                        // AES-256-GCM
	_ = binary.Write(&hdr, binary.BigEndian, uint16(0))        // flags
	_ = binary.Write(&hdr, binary.BigEndian, uint32(1))        // key_version
	_ = binary.Write(&hdr, binary.BigEndian, uint32(65536))    // chunk_size
	_ = binary.Write(&hdr, binary.BigEndian, uint64(len(plaintext)))
	hdr.Write(baseNonce[:])

	writeField := func(b []byte) {
		_ = binary.Write(&hdr, binary.BigEndian, uint16(len(b)))
		hdr.Write(b)
	}
	writeField([]byte("go_client"))
	writeField([]byte("/hello.txt"))
	writeField([]byte("text/plain"))
	writeField(wrappedDEK)

	rawHeader := hdr.Bytes()
	headerHash := sha256.Sum256(rawHeader)
	nonce := DeriveChunkNonce(baseNonce, 0)
	aad := BuildChunkAAD(headerHash, 0, true)

	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	ct := aead.Seal(nil, nonce[:], plaintext, aad[:])

	fullEnc := append(append([]byte{}, rawHeader...), ct...)

	decodedHdr, _, err := DecodeEncHeader(fullEnc)
	if err != nil {
		t.Fatalf("DecodeEncHeader failed: %v", err)
	}
	if decodedHdr.ClientID != "go_client" || decodedHdr.ResourceID != "/hello.txt" {
		t.Fatalf("unexpected header metadata: %+v", decodedHdr)
	}

	gotPt, err := DecryptEncBytes(fullEnc, dek)
	if err != nil {
		t.Fatalf("DecryptEncBytes failed: %v", err)
	}
	if !bytes.Equal(gotPt, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", gotPt, plaintext)
	}
}

func TestHKDFSHA256(t *testing.T) {
	out := hkdfSHA256([]byte("secret"), []byte("salt"), []byte("elyvienne-v1-dek-transport"), 32)
	if len(out) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(out))
	}
}
