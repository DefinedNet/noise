package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// A DHKey is a keypair used for Diffie-Hellman key agreement.
type DHKey struct {
	Private []byte
	Public  []byte
}

// A DHFunc implements Diffie-Hellman key agreement.
type DHFunc interface {
	// GenerateKeypair generates a new keypair using random as a source of
	// entropy.
	GenerateKeypair(random io.Reader) (DHKey, error)

	// DH performs a Diffie-Hellman calculation between the provided private and
	// public keys and returns the result.
	DH(privkey, pubkey []byte) ([]byte, error)

	// DHLen is the number of bytes returned by DH.
	DHLen() int

	// DHName is the name of the DH function.
	DHName() string
}

// A HashFunc implements a cryptographic hash function.
type HashFunc interface {
	// Hash returns a hash state.
	Hash() hash.Hash

	// HashName is the name of the hash function.
	HashName() string
}

// A CipherFunc implements an AEAD symmetric cipher.
type CipherFunc interface {
	// Cipher initializes the algorithm with the provided key and returns a Cipher.
	Cipher(k [32]byte) Cipher

	// CipherName is the name of the cipher.
	CipherName() string
}

// A Cipher is a AEAD cipher that has been initialized with a key.
type Cipher interface {
	// Encrypt encrypts the provided plaintext with a nonce and then appends the
	// ciphertext to out along with an authentication tag over the ciphertext
	// and optional authenticated data.
	Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte

	// Decrypt authenticates the ciphertext and optional authenticated data and
	// then decrypts the provided ciphertext using the provided nonce and
	// appends it to out.
	Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error)
}

// A CipherSuite is a set of cryptographic primitives used in a Noise protocol.
// It should be constructed with NewCipherSuite.
type CipherSuite interface {
	DHFunc
	CipherFunc
	HashFunc
	Name() []byte
}

// A KEMKey is a keypair for a Key Encapsulation Mechanism.
type KEMKey struct {
	Private []byte
	Public  []byte
}

// A KEMFunc implements a Key Encapsulation Mechanism for post-quantum
// handshakes. In hybrid patterns, KEM shared secrets are mixed into the
// chaining key via MixKey alongside DH shared secrets — an attacker must
// break both to compromise the session.
type KEMFunc interface {
	// GenerateKeypair generates a new KEM keypair. The random parameter is
	// accepted for interface consistency with DHFunc but may be ignored by
	// implementations that use internal entropy (e.g., Go's crypto/mlkem).
	GenerateKeypair(random io.Reader) (KEMKey, error)

	// Encapsulate generates a shared secret and ciphertext using the provided
	// public key. The ciphertext is sent to the holder of the private key.
	Encapsulate(pubkey []byte) (ciphertext, sharedSecret []byte, err error)

	// Decapsulate recovers the shared secret from the ciphertext using the
	// provided private key.
	Decapsulate(privkey, ciphertext []byte) (sharedSecret []byte, err error)

	// PublicKeyLen returns the length of a KEM public key in bytes.
	PublicKeyLen() int

	// CiphertextLen returns the length of a KEM ciphertext in bytes.
	CiphertextLen() int

	// KEMName returns the name of the KEM algorithm.
	KEMName() string
}

// NewCipherSuite returns a CipherSuite constructed from the specified
// primitives.
func NewCipherSuite(dh DHFunc, c CipherFunc, h HashFunc) CipherSuite {
	return ciphersuite{
		DHFunc:     dh,
		CipherFunc: c,
		HashFunc:   h,
		name:       []byte(dh.DHName() + "_" + c.CipherName() + "_" + h.HashName()),
	}
}

type ciphersuite struct {
	DHFunc
	CipherFunc
	HashFunc
	name []byte
}

func (s ciphersuite) Name() []byte { return s.name }

// DH25519 is the Curve25519 ECDH function.
var DH25519 DHFunc = dh25519{}

type dh25519 struct{}

func (dh25519) GenerateKeypair(rng io.Reader) (DHKey, error) {
	privkey := make([]byte, 32)
	if rng == nil {
		rng = rand.Reader
	}
	if _, err := io.ReadFull(rng, privkey); err != nil {
		return DHKey{}, err
	}
	pubkey, err := curve25519.X25519(privkey, curve25519.Basepoint)
	if err != nil {
		return DHKey{}, err
	}
	return DHKey{Private: privkey, Public: pubkey}, nil
}

func (dh25519) DH(privkey, pubkey []byte) ([]byte, error) {
	return curve25519.X25519(privkey, pubkey)
}

func (dh25519) DHLen() int     { return 32 }
func (dh25519) DHName() string { return "25519" }

// KEMMLKEM768 is the ML-KEM-768 key encapsulation mechanism (FIPS 203).
var KEMMLKEM768 KEMFunc = kemMLKEM768{}

type kemMLKEM768 struct{}

func (kemMLKEM768) GenerateKeypair(_ io.Reader) (KEMKey, error) {
	// The random parameter is ignored because Go's crypto/mlkem does not accept
	// a custom entropy source — mlkem.GenerateKey768() always reads from
	// crypto/rand.Reader internally.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return KEMKey{}, fmt.Errorf("mlkem768: GenerateKey: %w", err)
	}
	return KEMKey{
		Private: dk.Bytes(),
		Public:  dk.EncapsulationKey().Bytes(),
	}, nil
}

func (kemMLKEM768) Encapsulate(pubkey []byte) (ciphertext, sharedSecret []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(pubkey)
	if err != nil {
		return nil, nil, fmt.Errorf("mlkem768: NewEncapsulationKey: %w", err)
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (kemMLKEM768) Decapsulate(privkey, ciphertext []byte) (sharedSecret []byte, err error) {
	dk, err := mlkem.NewDecapsulationKey768(privkey)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: NewDecapsulationKey: %w", err)
	}
	ss, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: Decapsulate: %w", err)
	}
	return ss, nil
}

func (kemMLKEM768) PublicKeyLen() int  { return mlkem.EncapsulationKeySize768 }
func (kemMLKEM768) CiphertextLen() int { return mlkem.CiphertextSize768 }
func (kemMLKEM768) KEMName() string    { return "MLKEM768" }

type cipherFn struct {
	fn   func([32]byte) Cipher
	name string
}

func (c cipherFn) Cipher(k [32]byte) Cipher { return c.fn(k) }
func (c cipherFn) CipherName() string       { return c.name }

// CipherAESGCM is the AES256-GCM AEAD cipher.
var CipherAESGCM CipherFunc = cipherFn{cipherAESGCM, "AESGCM"}

func cipherAESGCM(k [32]byte) Cipher {
	c, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(c)
	if err != nil {
		panic(err)
	}
	return aeadCipher{
		gcm,
		func(n uint64) []byte {
			var nonce [12]byte
			binary.BigEndian.PutUint64(nonce[4:], n)
			return nonce[:]
		},
	}
}

// CipherChaChaPoly is the ChaCha20-Poly1305 AEAD cipher construction.
var CipherChaChaPoly CipherFunc = cipherFn{cipherChaChaPoly, "ChaChaPoly"}

func cipherChaChaPoly(k [32]byte) Cipher {
	c, err := chacha20poly1305.New(k[:])
	if err != nil {
		panic(err)
	}
	return aeadCipher{
		c,
		func(n uint64) []byte {
			var nonce [12]byte
			binary.LittleEndian.PutUint64(nonce[4:], n)
			return nonce[:]
		},
	}
}

type aeadCipher struct {
	cipher.AEAD
	nonce func(uint64) []byte
}

func (c aeadCipher) Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte {
	return c.Seal(out, c.nonce(n), plaintext, ad)
}

func (c aeadCipher) Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	return c.Open(out, c.nonce(n), ciphertext, ad)
}

type hashFn struct {
	fn   func() hash.Hash
	name string
}

func (h hashFn) Hash() hash.Hash  { return h.fn() }
func (h hashFn) HashName() string { return h.name }

// HashSHA256 is the SHA-256 hash function.
var HashSHA256 HashFunc = hashFn{sha256.New, "SHA256"}

// HashSHA512 is the SHA-512 hash function.
var HashSHA512 HashFunc = hashFn{sha512.New, "SHA512"}

func blake2bNew() hash.Hash {
	h, err := blake2b.New512(nil)
	if err != nil {
		panic(err)
	}
	return h
}

// HashBLAKE2b is the BLAKE2b hash function.
var HashBLAKE2b HashFunc = hashFn{blake2bNew, "BLAKE2b"}

func blake2sNew() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic(err)
	}
	return h
}

// HashBLAKE2s is the BLAKE2s hash function.
var HashBLAKE2s HashFunc = hashFn{blake2sNew, "BLAKE2s"}
