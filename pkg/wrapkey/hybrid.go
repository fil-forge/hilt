package wrapkey

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/did/key"
	"github.com/multiformats/go-multibase"
	"github.com/multiformats/go-multicodec"
)

// The hybrid wrap key is an HPKE (RFC 9180) MLKEM1024-P384 key: ML-KEM-1024
// combined with ECDH over P-384, from Go's crypto/hpke. It is the wrap key every
// new tenant gets. go-fee wraps a content-encryption key to it with HPKE suite
// HPKE-10-KE of draft-ietf-cose-hpke-pq-pqt (KEM 0x0051, SHAKE256,
// AES-256-GCM), and the recipient header names it by [HybridPublicKey.KID].
//
// No multicodec is registered for the hybrid, so both encodings use codes from
// the private-use range (0x300000-0x3FFFFF). Ingot reads the public code and
// must use the same constant; TestHybridVector pins both against a fixed key.
const (
	// HybridPublicKeyCode tags the 1665-byte hybrid public key in its did:key
	// (Multikey) encoding. Private-use multicodec.
	HybridPublicKeyCode multicodec.Code = 0x300000
	// HybridPrivateKeyCode tags the 112-byte component form of the hybrid
	// private key in the vault. Private-use multicodec.
	HybridPrivateKeyCode multicodec.Code = 0x300001
)

const (
	// HybridKEMID is the HPKE KEM identifier of MLKEM1024-P384.
	HybridKEMID uint16 = 0x0051
	// HybridPublicKeySize is the length of the serialized hybrid public key:
	// the ML-KEM-1024 encapsulation key (1568 bytes) followed by the
	// uncompressed P-384 point (97 bytes).
	HybridPublicKeySize = 1665
	// MLKEMSeedSize is the length of the ML-KEM-1024 seed d||z (FIPS 203).
	MLKEMSeedSize = mlkem.SeedSize
	// P384ScalarSize is the length of a P-384 private scalar.
	P384ScalarSize = 48
	// HybridPrivateKeySize is the length of the component form of the hybrid
	// private key: the ML-KEM-1024 seed followed by the P-384 scalar.
	HybridPrivateKeySize = MLKEMSeedSize + P384ScalarSize
)

// HybridKeyPair is an MLKEM1024-P384 key-encapsulation keypair. Like [KeyPair]
// it cannot sign; it exists only to be an HPKE recipient.
//
// Its private half is held in component form, the ML-KEM-1024 seed and the
// P-384 scalar, rather than the 32-byte seed [hpke.PrivateKey.Bytes] returns.
// Expanding that seed is defined by draft-ietf-hpke-pq, which is not final, so a
// Go release tracking a changed draft would derive different keys from a stored
// seed. The component form rests only on FIPS 203 and P-384.
//
// It holds the key objects rather than their bytes, so formatting a keypair
// (with %v, or in a test failure) prints pointers, never key material.
type HybridKeyPair struct {
	dk   *mlkem.DecapsulationKey1024
	ec   *ecdh.PrivateKey
	priv hpke.PrivateKey
}

// GenerateHybrid creates a new random hybrid keypair, drawing from crypto/rand.
func GenerateHybrid() (*HybridKeyPair, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generating ML-KEM-1024 key: %w", err)
	}
	ec, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating P-384 key: %w", err)
	}
	return HybridFromComponents(dk.Bytes(), ec.Bytes())
}

// HybridFromComponents builds a hybrid keypair from the 64-byte ML-KEM-1024
// seed and the 48-byte P-384 scalar.
func HybridFromComponents(seed, scalar []byte) (*HybridKeyPair, error) {
	if len(seed) != MLKEMSeedSize {
		return nil, fmt.Errorf("invalid ML-KEM-1024 seed length %d, want %d", len(seed), MLKEMSeedSize)
	}
	if len(scalar) != P384ScalarSize {
		return nil, fmt.Errorf("invalid P-384 scalar length %d, want %d", len(scalar), P384ScalarSize)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 seed: %w", err)
	}
	ec, err := ecdh.P384().NewPrivateKey(scalar)
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 scalar: %w", err)
	}
	priv, err := hpke.NewHybridPrivateKey(dk, ec)
	if err != nil {
		return nil, fmt.Errorf("building MLKEM1024-P384 private key: %w", err)
	}
	if id := priv.KEM().ID(); id != HybridKEMID {
		return nil, fmt.Errorf("built HPKE KEM 0x%04x, want 0x%04x", id, HybridKEMID)
	}
	return &HybridKeyPair{dk: dk, ec: ec, priv: priv}, nil
}

// DecodeHybrid decodes a hybrid keypair from its vault form (the output of
// [HybridKeyPair.Bytes]): the private-use 0x300001 varint followed by the
// 112-byte component form.
func DecodeHybrid(b []byte) (*HybridKeyPair, error) {
	raw, err := untag(HybridPrivateKeyCode, b)
	if err != nil {
		return nil, err
	}
	if len(raw) != HybridPrivateKeySize {
		return nil, fmt.Errorf("invalid hybrid private key length %d, want %d", len(raw), HybridPrivateKeySize)
	}
	return HybridFromComponents(raw[:MLKEMSeedSize], raw[MLKEMSeedSize:])
}

// Bytes returns the component form tagged with [HybridPrivateKeyCode]. This is
// the form to seal in the vault.
func (k *HybridKeyPair) Bytes() []byte {
	raw := k.Raw()
	defer clear(raw)
	return tag(HybridPrivateKeyCode, raw)
}

// Raw returns the 112-byte component form, the ML-KEM-1024 seed followed by
// the P-384 scalar, without a multicodec tag.
func (k *HybridKeyPair) Raw() []byte {
	out := make([]byte, 0, HybridPrivateKeySize)
	out = append(out, k.dk.Bytes()...)
	return append(out, k.ec.Bytes()...)
}

// PrivateKey returns the HPKE private key, for opening what was sealed to the
// public half.
func (k *HybridKeyPair) PrivateKey() hpke.PrivateKey { return k.priv }

// Public returns the public half of the keypair.
func (k *HybridKeyPair) Public() *HybridPublicKey {
	return &HybridPublicKey{pub: k.priv.PublicKey()}
}

// KeyDID returns the did:key DID for the public half, the value published at
// the tenant's #wrap verification method.
func (k *HybridKeyPair) KeyDID() did.DID { return k.Public().KeyDID() }

// HybridPublicKey is an MLKEM1024-P384 public key.
type HybridPublicKey struct {
	pub hpke.PublicKey
}

// HybridPublicFromRaw builds a hybrid public key from its 1665-byte serialized
// form, without a multicodec tag.
func HybridPublicFromRaw(b []byte) (*HybridPublicKey, error) {
	pub, err := hpke.MLKEM1024P384().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid MLKEM1024-P384 public key: %w", err)
	}
	return &HybridPublicKey{pub: pub}, nil
}

// HPKE returns the HPKE public key, for sealing to it.
func (p *HybridPublicKey) HPKE() hpke.PublicKey { return p.pub }

// Raw returns the 1665-byte serialized public key, without a multicodec tag.
func (p *HybridPublicKey) Raw() []byte { return p.pub.Bytes() }

// Bytes returns the public key tagged with [HybridPublicKeyCode].
func (p *HybridPublicKey) Bytes() []byte { return tag(HybridPublicKeyCode, p.pub.Bytes()) }

// String returns the multibase (base58btc) encoding of the tagged public key,
// the identifier of the key's did:key DID. Unlike the X25519 key, this is not
// the kid: see [HybridPublicKey.KID].
func (p *HybridPublicKey) String() string {
	s, err := multibase.Encode(multibase.Base58BTC, p.Bytes())
	if err != nil {
		panic(fmt.Errorf("encoding MLKEM1024-P384 public key: %w", err))
	}
	return s
}

// KeyDID returns the did:key DID for this public key (2289 characters).
func (p *HybridPublicKey) KeyDID() did.DID {
	d, err := did.New(key.Method, p.String())
	if err != nil {
		panic(fmt.Errorf("creating did:key of MLKEM1024-P384 public key: %w", err))
	}
	return d
}

// KID returns the key identifier go-fee writes in the recipient header and
// recovery matches an envelope against: the base58btc multibase of a sha2-256
// multihash over the big-endian HPKE KEM ID (0x0051) followed by the 1665-byte
// public key. It hashes the raw key rather than the did:key encoding, so the
// published multicodec can change without changing any kid, and at 47
// characters it fits an envelope header and the registry's unique index where
// the full key would not.
func (p *HybridPublicKey) KID() string {
	in := binary.BigEndian.AppendUint16(nil, HybridKEMID)
	in = append(in, p.pub.Bytes()...)
	sum := sha256.Sum256(in)
	// sha2-256 multihash: code 0x12, digest length 0x20, digest.
	mh := append([]byte{0x12, 0x20}, sum[:]...)
	s, err := multibase.Encode(multibase.Base58BTC, mh)
	if err != nil {
		panic(fmt.Errorf("encoding MLKEM1024-P384 kid: %w", err))
	}
	return s
}
