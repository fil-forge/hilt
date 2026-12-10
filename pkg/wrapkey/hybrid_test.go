package wrapkey

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"testing/cryptotest"

	_ "embed"
)

// hybridVectorMultibase is the publicKeyMultibase of the pinned hybrid vector:
// base58btc of the 0x300000 varint followed by the 1665-byte public key.
//
//go:embed testdata/hybrid_pub_multibase.txt
var hybridVectorMultibase string

// hybridVectorComponents returns the pinned hybrid key's private components,
// the key Ingot and go-fee test against: the ML-KEM-1024 seed is bytes
// 0x00..0x3f and the P-384 scalar is 7.
func hybridVectorComponents() (seed, scalar []byte) {
	seed = make([]byte, MLKEMSeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	scalar = make([]byte, P384ScalarSize)
	scalar[P384ScalarSize-1] = 0x07
	return seed, scalar
}

// hybridVectorKey is the pinned hybrid key built from hybridVectorComponents.
func hybridVectorKey(t *testing.T) *HybridKeyPair {
	t.Helper()
	kp, err := HybridFromComponents(hybridVectorComponents())
	if err != nil {
		t.Fatalf("HybridFromComponents: %v", err)
	}
	return kp
}

// TestHybridVector pins the hybrid key's did:key encoding, kid and vault form
// against values computed independently of this package, so Hilt, Ingot and
// go-fee cannot drift, and a Go release that changes how MLKEM1024-P384 derives
// a public key from the stored components fails here.
func TestHybridVector(t *testing.T) {
	const (
		wantPubSHA256 = "5c2f2f79a3bbef9fa3f7d8d3379d09e54dff56bb423994a01fc45314bdfc7fa4"
		wantKID       = "zQmeHyz2rJJc5PUS2kAwQPuucQcgKivQMBQgwAonfSh6Vqa"
	)
	kp := hybridVectorKey(t)
	pub := kp.Public()

	if got := len(pub.Raw()); got != HybridPublicKeySize {
		t.Fatalf("public key length = %d, want %d", got, HybridPublicKeySize)
	}
	sum := sha256.Sum256(pub.Raw())
	if got := hex.EncodeToString(sum[:]); got != wantPubSHA256 {
		t.Errorf("SHA-256(public key) = %s, want %s", got, wantPubSHA256)
	}
	if got := pub.String(); got != hybridVectorMultibase {
		t.Errorf("String() = %q, want the pinned publicKeyMultibase", got)
	}
	keyDID := pub.KeyDID().String()
	if keyDID != "did:key:"+hybridVectorMultibase {
		t.Errorf("KeyDID() = %q, want did:key: + the pinned publicKeyMultibase", keyDID)
	}
	if len(keyDID) != 2289 {
		t.Errorf("KeyDID() length = %d, want 2289", len(keyDID))
	}
	if got := pub.KID(); got != wantKID {
		t.Errorf("KID() = %q, want %q", got, wantKID)
	}
	// 0x300000 as an unsigned varint.
	if got := pub.Bytes()[:4]; !bytes.Equal(got, []byte{0x80, 0x80, 0xc0, 0x01}) {
		t.Errorf("public key tag = % x, want 80 80 c0 01", got)
	}

	// The vault form is 0x300001 as an unsigned varint, then the ML-KEM-1024
	// seed, then the P-384 scalar, in that order.
	seed, scalar := hybridVectorComponents()
	wantVault := append([]byte{0x81, 0x80, 0xc0, 0x01}, seed...)
	wantVault = append(wantVault, scalar...)
	if !bytes.Equal(kp.Bytes(), wantVault) {
		t.Error("Bytes() is not 81 80 c0 01 || seed || scalar")
	}
	back, err := DecodeHybrid(wantVault)
	if err != nil {
		t.Fatalf("DecodeHybrid(pinned vault form): %v", err)
	}
	if got := back.Public().KID(); got != wantKID {
		t.Errorf("DecodeHybrid(pinned vault form) kid = %q, want %q", got, wantKID)
	}
}

// TestHybridKeyPairFormatHidesKey ensures formatting a keypair, as a log line
// or a test failure diff would, prints no private key material.
func TestHybridKeyPairFormatHidesKey(t *testing.T) {
	kp := hybridVectorKey(t)
	// How the vector's seed (bytes 0x00..0x3f) and scalar (ending in 7) would
	// render under %v, %#v and %x.
	secrets := []string{
		"0 1 2 3 4 5 6 7",
		"0x0, 0x1, 0x2, 0x3",
		"0001020304050607",
		"0000000000000007",
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		out := fmt.Sprintf(verb, kp)
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("Sprintf(%q, keypair) contains key material %q", verb, secret)
			}
		}
	}
}

// TestHybridCustodyRoundTrip seals a generated key in its vault form, reads it
// back, and opens with the decoded key what was sealed to the published key.
func TestHybridCustodyRoundTrip(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	kp, err := GenerateHybrid()
	if err != nil {
		t.Fatalf("GenerateHybrid: %v", err)
	}

	sealed := kp.Bytes()
	// 0x300001 as an unsigned varint, then the 112-byte component form.
	wantPrefix := []byte{0x81, 0x80, 0xc0, 0x01}
	if !bytes.HasPrefix(sealed, wantPrefix) || len(sealed) != len(wantPrefix)+HybridPrivateKeySize {
		t.Fatalf("sealed form = % x... (%d bytes), want prefix % x and %d bytes", sealed[:4], len(sealed), wantPrefix, len(wantPrefix)+HybridPrivateKeySize)
	}

	back, err := DecodeHybrid(sealed)
	if err != nil {
		t.Fatalf("DecodeHybrid: %v", err)
	}
	if back.Public().KID() != kp.Public().KID() {
		t.Fatal("DecodeHybrid round trip changed the public key")
	}

	// Seal to the public key as published (parsed back from its raw form).
	pub, err := HybridPublicFromRaw(kp.Public().Raw())
	if err != nil {
		t.Fatalf("HybridPublicFromRaw: %v", err)
	}
	kdf, aead := hpke.SHAKE256(), hpke.AES256GCM() // go-fee's HPKE-10-KE suite
	msg := []byte("content-encryption key")
	ct, err := hpke.Seal(pub.HPKE(), kdf, aead, []byte("info"), msg)
	if err != nil {
		t.Fatalf("hpke.Seal: %v", err)
	}
	got, err := hpke.Open(back.PrivateKey(), kdf, aead, []byte("info"), ct)
	if err != nil {
		t.Fatalf("hpke.Open with the decoded key: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("opened %q, want %q", got, msg)
	}
}

// TestDecodeHybridRejectsOtherForms ensures the hybrid and X25519 vault forms
// cannot be read as each other, and a truncated component form is refused.
func TestDecodeHybridRejectsOtherForms(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 2)
	hybrid, err := GenerateHybrid()
	if err != nil {
		t.Fatalf("GenerateHybrid: %v", err)
	}
	x, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := DecodeHybrid(x.Bytes()); err == nil {
		t.Error("DecodeHybrid accepted an X25519 vault value")
	}
	if _, err := Decode(hybrid.Bytes()); err == nil {
		t.Error("Decode accepted a hybrid vault value")
	}
	sealed := hybrid.Bytes()
	if _, err := DecodeHybrid(sealed[:len(sealed)-1]); err == nil {
		t.Error("DecodeHybrid accepted a truncated component form")
	}
}
