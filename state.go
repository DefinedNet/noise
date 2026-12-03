// Package noise implements the Noise Protocol Framework.
//
// Noise is a low-level framework for building crypto protocols. Noise protocols
// support mutual and optional authentication, identity hiding, forward secrecy,
// zero round-trip encryption, and other advanced features. For more details,
// visit https://noiseprotocol.org.
package noise

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
)

// A CipherState provides symmetric encryption and decryption after a successful
// handshake.
type CipherState struct {
	cs CipherSuite
	c  Cipher
	k  [32]byte
	n  uint64

	invalid bool
}

// MaxNonce is the maximum value of n that is allowed. ErrMaxNonce is returned
// by Encrypt and Decrypt after this has been reached. 2^64-1 is reserved for rekeys.
const MaxNonce = uint64(math.MaxUint64) - 1

var ErrMaxNonce = errors.New("noise: cipherstate has reached maximum n, a new handshake must be performed")
var ErrCipherSuiteCopied = errors.New("noise: CipherSuite has been copied, state is invalid")

// UnsafeNewCipherState reconstructs a CipherState from exported components.
// It is important that, when resuming from an exported state, care is taken
// to synchronize the nonce state and not allow rollbacks.
func UnsafeNewCipherState(cs CipherSuite, k [32]byte, n uint64) *CipherState {
	return &CipherState{
		cs: cs,
		c:  cs.Cipher(k),
		k:  k,
		n:  n,
	}
}

// Encrypt encrypts the plaintext and then appends the ciphertext and an
// authentication tag across the ciphertext and optional authenticated data to
// out. This method automatically increments the nonce after every call, so
// messages must be decrypted in the same order. ErrMaxNonce is returned after
// the maximum nonce of 2^64-2 is reached.
func (s *CipherState) Encrypt(out, ad, plaintext []byte) ([]byte, error) {
	if s.invalid {
		return nil, ErrCipherSuiteCopied
	}
	if s.n > MaxNonce {
		return nil, ErrMaxNonce
	}
	out = s.c.Encrypt(out, s.n, ad, plaintext)
	s.n++
	return out, nil
}

// Decrypt checks the authenticity of the ciphertext and authenticated data and
// then decrypts and appends the plaintext to out. This method automatically
// increments the nonce after every call, messages must be provided in the same
// order that they were encrypted with no missing messages. ErrMaxNonce is
// returned after the maximum nonce of 2^64-2 is reached.
func (s *CipherState) Decrypt(out, ad, ciphertext []byte) ([]byte, error) {
	if s.invalid {
		return nil, ErrCipherSuiteCopied
	}
	if s.n > MaxNonce {
		return nil, ErrMaxNonce
	}
	out, err := s.c.Decrypt(out, s.n, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	s.n++
	return out, nil
}

// Cipher returns the low-level symmetric encryption primitive. It should only
// be used if nonces need to be managed manually, for example with a network
// protocol that can deliver out-of-order messages. This is dangerous, users
// must ensure that they are incrementing a nonce after every encrypt operation.
// After calling this method, it is an error to call Encrypt/Decrypt on the
// CipherState.
func (s *CipherState) Cipher() Cipher {
	s.invalid = true
	return s.c
}

// Nonce returns the current value of n. This can be used to determine if a
// new handshake should be performed due to approaching MaxNonce.
func (s *CipherState) Nonce() uint64 {
	return s.n
}

// SetNonce sets the current value of n.
func (s *CipherState) SetNonce(n uint64) {
	s.n = n
}

// UnsafeKey returns the current value of k. This exports the current key for the
// CipherState. Intended to be used alongside UnsafeNewCipherState to resume a
// CipherState at a later point.
func (s *CipherState) UnsafeKey() [32]byte {
	return s.k
}

func (s *CipherState) Rekey() {
	var zeros [32]byte
	var out []byte
	out = s.c.Encrypt(out, math.MaxUint64, []byte{}, zeros[:])
	copy(s.k[:], out[:32])
	s.c = s.cs.Cipher(s.k)
}

type symmetricState struct {
	CipherState
	hasK bool
	ck   []byte
	h    []byte
}

func (s *symmetricState) InitializeSymmetric(handshakeName []byte) {
	h := s.cs.Hash()
	if len(handshakeName) <= h.Size() {
		s.h = make([]byte, h.Size())
		copy(s.h, handshakeName)
	} else {
		h.Write(handshakeName)
		s.h = h.Sum(nil)
	}
	s.ck = make([]byte, len(s.h))
	copy(s.ck, s.h)
}

func (s *symmetricState) MixKey(dhOutput []byte) {
	s.n = 0
	s.hasK = true
	var hk []byte
	s.ck, hk, _ = hkdf(s.cs.Hash, 2, s.ck[:0], s.k[:0], nil, s.ck, dhOutput)
	copy(s.k[:], hk)
	s.c = s.cs.Cipher(s.k)
}

func (s *symmetricState) MixHash(data []byte) {
	h := s.cs.Hash()
	h.Write(s.h)
	h.Write(data)
	s.h = h.Sum(s.h[:0])
}

func (s *symmetricState) MixKeyAndHash(data []byte) {
	var hk []byte
	var temp []byte
	s.ck, temp, hk = hkdf(s.cs.Hash, 3, s.ck[:0], temp, s.k[:0], s.ck, data)
	s.MixHash(temp)
	copy(s.k[:], hk)
	s.c = s.cs.Cipher(s.k)
	s.n = 0
	s.hasK = true
}

func (s *symmetricState) EncryptAndHash(out, plaintext []byte) ([]byte, error) {
	if !s.hasK {
		s.MixHash(plaintext)
		return append(out, plaintext...), nil
	}
	ciphertext, err := s.Encrypt(out, s.h, plaintext)
	if err != nil {
		return nil, err
	}
	s.MixHash(ciphertext[len(out):])
	return ciphertext, nil
}

func (s *symmetricState) DecryptAndHash(out, data []byte) ([]byte, error) {
	if !s.hasK {
		s.MixHash(data)
		return append(out, data...), nil
	}
	plaintext, err := s.Decrypt(out, s.h, data)
	if err != nil {
		return nil, err
	}
	s.MixHash(data)
	return plaintext, nil
}

func (s *symmetricState) Split() (*CipherState, *CipherState) {
	s1, s2 := &CipherState{cs: s.cs}, &CipherState{cs: s.cs}
	hk1, hk2, _ := hkdf(s.cs.Hash, 2, s1.k[:0], s2.k[:0], nil, s.ck, nil)
	copy(s1.k[:], hk1)
	copy(s2.k[:], hk2)
	s1.c = s.cs.Cipher(s1.k)
	s2.c = s.cs.Cipher(s2.k)
	return s1, s2
}

// A MessagePattern is a single message or operation used in a Noise handshake.
type MessagePattern int

// A HandshakePattern is a list of messages and operations that are used to
// perform a specific Noise handshake.
type HandshakePattern struct {
	Name                 string
	InitiatorPreMessages []MessagePattern
	ResponderPreMessages []MessagePattern
	Messages             [][]MessagePattern
}

const (
	MessagePatternS MessagePattern = iota
	MessagePatternE
	MessagePatternDHEE
	MessagePatternDHES
	MessagePatternDHSE
	MessagePatternDHSS
	MessagePatternPSK

	// Tokens for hybrid post-quantum handshakes, which run a KEM such as
	// ML-KEM-768 next to the DH function (see PQ_RESEARCH.md). A pattern that
	// uses any of them requires Config.KEMFunc. MessagePatternE and
	// MessagePatternS always carry only a DH public key, even when KEMFunc is
	// set; a KEM public key is sent only by ehybrid and shybrid. DH tokens
	// (ee, es, se, ss) operate on the DH keys, ekem and skem on the KEM keys.

	// MessagePatternEKEM ("ekem", eprint.iacr.org/2022/539) encapsulates to
	// the remote party's ephemeral KEM key, which must have arrived in an
	// earlier ehybrid from that party. The ciphertext (CiphertextLen bytes)
	// is sent in cleartext and MixHash'd; the shared secret is MixKey'd.
	MessagePatternEKEM
	// MessagePatternSKEM ("skem", eprint.iacr.org/2022/539) encapsulates to
	// the remote party's static KEM key, which must have arrived in an
	// earlier shybrid from that party or in a shybrid pre-message. The
	// ciphertext is sent with EncryptAndHash (CiphertextLen bytes, plus a
	// 16 byte tag once a key is set); the shared secret is MixKeyAndHash'd.
	MessagePatternSKEM
	// MessagePatternEHybrid ("ehybrid") is a hybrid ephemeral key: it
	// generates a DH and a KEM ephemeral keypair and sends the DH public key
	// (DHLen bytes) followed by the KEM public key (PublicKeyLen bytes) in
	// cleartext. Each part is MixHash'd separately and, when a PSK is used,
	// MixKey'd, as e does for its single key. It supplies the key for a later
	// ekem from the peer. It cannot be used as a pre-message.
	MessagePatternEHybrid
	// MessagePatternSHybrid ("shybrid") is a hybrid static key: the DH public
	// key followed by the KEM public key, sent as a single EncryptAndHash
	// block (one 16 byte tag once a key is set). It supplies the key for a
	// later skem from the peer. As a pre-message it hashes the DH key, then
	// the KEM key.
	MessagePatternSHybrid
)

// MaxMsgLen is the maximum number of bytes that can be sent in a single Noise
// message.
const MaxMsgLen = 65535

// A HandshakeState tracks the state of a Noise handshake. It may be discarded
// after the handshake is complete.
type HandshakeState struct {
	ss              symmetricState
	s               DHKey  // local static keypair
	e               DHKey  // local ephemeral keypair
	rs              []byte // remote party's static public key
	re              []byte // remote party's ephemeral public key
	psk             []byte // preshared key, maybe zero length
	willPsk         bool   // indicates if preshared key will be used (even if not yet set)
	messagePatterns [][]MessagePattern
	shouldWrite     bool
	initiator       bool
	msgIdx          int
	rng             io.Reader

	// KEM fields for hybrid post-quantum handshakes. ehybrid and shybrid
	// carry a DH key, kept in e/s/re/rs like the one in e and s, and a KEM
	// key, kept in ke/ks/rke/rks. DH tokens (ee/es/se/ss) use the former,
	// KEM tokens (ekem/skem) the latter.
	kem KEMFunc // KEM algorithm, nil for classical-only handshakes
	ke  KEMKey  // local ephemeral KEM keypair, from our ehybrid
	ks  KEMKey  // local static KEM keypair, sent in our shybrid
	rke []byte  // remote party's ephemeral KEM public key, from its ehybrid
	rks []byte  // remote party's static KEM public key, from its shybrid

	// saved is what ReadMessage restores when it rejects a message. Its
	// buffers are reused from call to call.
	saved handshakeSnapshot
}

// A Config provides the details necessary to process a Noise handshake. It is
// never modified by this package, and can be reused.
type Config struct {
	// CipherSuite is the set of cryptographic primitives that will be used.
	CipherSuite CipherSuite

	// Random is the source for cryptographically appropriate random bytes. If
	// zero, it is automatically configured.
	Random io.Reader

	// Pattern is the pattern for the handshake.
	Pattern HandshakePattern

	// Initiator must be true if the first message in the handshake will be sent
	// by this peer.
	Initiator bool

	// Prologue is an optional message that has already be communicated and must
	// be identical on both sides for the handshake to succeed.
	Prologue []byte

	// PresharedKey is the optional preshared key for the handshake.
	PresharedKey []byte

	// PresharedKeyPlacement specifies the placement position of the PSK token
	// when PresharedKey is specified
	PresharedKeyPlacement int

	// StaticKeypair is this peer's static keypair, required if part of the
	// handshake.
	StaticKeypair DHKey

	// EphemeralKeypair is this peer's ephemeral keypair that was provided as
	// a pre-message in the handshake.
	EphemeralKeypair DHKey

	// PeerStatic is the static public key of the remote peer that was provided
	// as a pre-message in the handshake.
	PeerStatic []byte

	// PeerEphemeral is the ephemeral public key of the remote peer that was
	// provided as a pre-message in the handshake.
	PeerEphemeral []byte

	// KEMFunc is the KEM algorithm for hybrid post-quantum handshakes. It
	// must be set if and only if the pattern contains ehybrid, shybrid, ekem
	// or skem tokens. ehybrid and shybrid send a KEM public key next to the
	// DH one, and ekem/skem encapsulate to it. Plain e and s still send only
	// a DH key when KEMFunc is set. It also adds the KEM name to the
	// protocol name.
	KEMFunc KEMFunc

	// StaticKEMKeypair is this peer's static KEM keypair, required if this
	// peer sends a shybrid token or has one in its pre-messages.
	StaticKEMKeypair KEMKey

	// PeerStaticKEM is the static KEM public key of the remote peer that was
	// provided as a pre-message, required if the remote peer's pre-messages
	// contain shybrid. Its DH half goes in PeerStatic.
	PeerStaticKEM []byte
}

// NewHandshakeState starts a new handshake using the provided configuration.
func NewHandshakeState(c Config) (*HandshakeState, error) {
	hs := &HandshakeState{
		s:               c.StaticKeypair,
		e:               c.EphemeralKeypair,
		rs:              c.PeerStatic,
		kem:             c.KEMFunc,
		ks:              c.StaticKEMKeypair,
		rks:             c.PeerStaticKEM,
		messagePatterns: c.Pattern.Messages,
		shouldWrite:     c.Initiator,
		initiator:       c.Initiator,
		rng:             c.Random,
	}
	if hs.rng == nil {
		hs.rng = rand.Reader
	}

	if err := validateKEM(c); err != nil {
		return nil, err
	}
	if len(c.PeerEphemeral) > 0 {
		hs.re = make([]byte, len(c.PeerEphemeral))
		copy(hs.re, c.PeerEphemeral)
	}
	hs.ss.cs = c.CipherSuite

	pskModifier := ""
	// NB: for psk{0,1} we must have preshared key set in configuration as its needed in the first
	// message. For psk{2+} we may not know the correct psk yet so it might not be set.
	if len(c.PresharedKey) > 0 || c.PresharedKeyPlacement >= 2 {
		hs.willPsk = true
		if len(c.PresharedKey) > 0 {
			if err := hs.SetPresharedKey(c.PresharedKey); err != nil {
				return nil, err
			}
		}

		pskModifier = fmt.Sprintf("psk%d", c.PresharedKeyPlacement)
		hs.messagePatterns = append([][]MessagePattern(nil), hs.messagePatterns...)
		if c.PresharedKeyPlacement == 0 {
			hs.messagePatterns[0] = append([]MessagePattern{MessagePatternPSK}, hs.messagePatterns[0]...)
		} else {
			hs.messagePatterns[c.PresharedKeyPlacement-1] = append(hs.messagePatterns[c.PresharedKeyPlacement-1], MessagePatternPSK)
		}
	}

	// For hybrid handshakes, the protocol name includes both DH and KEM names.
	csName := string(hs.ss.cs.Name())
	if c.KEMFunc != nil {
		csName = hs.ss.cs.DHName() + "+" + c.KEMFunc.KEMName() + "_" + hs.ss.cs.CipherName() + "_" + hs.ss.cs.HashName()
	}

	hs.ss.InitializeSymmetric([]byte("Noise_" + c.Pattern.Name + pskModifier + "_" + csName))
	hs.ss.MixHash(c.Prologue)
	// A pre-message hashes its DH public key and, for shybrid, then its KEM
	// public key. local is true for this side's own pre-messages.
	mixPreMessage := func(m MessagePattern, local bool) {
		switch m {
		case MessagePatternE:
			if local {
				hs.ss.MixHash(hs.e.Public)
			} else {
				hs.ss.MixHash(hs.re)
			}
		case MessagePatternS, MessagePatternSHybrid:
			if local {
				hs.ss.MixHash(hs.s.Public)
			} else {
				hs.ss.MixHash(hs.rs)
			}
			if m == MessagePatternSHybrid {
				if local {
					hs.ss.MixHash(hs.ks.Public)
				} else {
					hs.ss.MixHash(hs.rks)
				}
			}
		}
	}
	for _, m := range c.Pattern.InitiatorPreMessages {
		mixPreMessage(m, c.Initiator)
	}
	for _, m := range c.Pattern.ResponderPreMessages {
		mixPreMessage(m, !c.Initiator)
	}
	return hs, nil
}

func isKEMToken(m MessagePattern) bool {
	switch m {
	case MessagePatternEHybrid, MessagePatternSHybrid, MessagePatternEKEM, MessagePatternSKEM:
		return true
	}
	return false
}

// validateKEM checks that the KEM tokens of c.Pattern fit together and with
// the KEM fields of c.
func validateKEM(c Config) error {
	p := c.Pattern
	// preMessages returns the pre-messages of the initiator (side 0) or the
	// responder (side 1). Message i is sent by side i%2.
	preMessages := func(side int) []MessagePattern {
		if side == 0 {
			return p.InitiatorPreMessages
		}
		return p.ResponderPreMessages
	}

	self := 0
	if !c.Initiator {
		self = 1
	}
	// PeerStaticKEM only means something next to a shybrid pre-message from
	// the peer. Anywhere else PeerStatic would report a KEM key the peer
	// never sent.
	peerPreSHybrid := slices.Contains(preMessages(1-self), MessagePatternSHybrid)
	if len(c.PeerStaticKEM) > 0 && !peerPreSHybrid {
		return errors.New("noise: PeerStaticKEM configured but the peer's pre-messages contain no shybrid")
	}

	// DHFunc is always present via CipherSuite, but KEMFunc is optional, so
	// check both directions: KEM tokens without KEMFunc and KEMFunc without
	// KEM tokens.
	hasKEMTokens := slices.ContainsFunc(p.InitiatorPreMessages, isKEMToken) ||
		slices.ContainsFunc(p.ResponderPreMessages, isKEMToken)
	for _, msg := range p.Messages {
		hasKEMTokens = hasKEMTokens || slices.ContainsFunc(msg, isKEMToken)
	}
	if hasKEMTokens && c.KEMFunc == nil {
		return errors.New("noise: pattern contains ehybrid/shybrid/ekem/skem tokens but no KEMFunc configured")
	}
	if c.KEMFunc != nil && !hasKEMTokens {
		return errors.New("noise: KEMFunc configured but pattern contains no ehybrid/shybrid/ekem/skem tokens")
	}
	if !hasKEMTokens {
		return nil
	}

	// Config has no field for an ephemeral KEM keypair.
	if slices.Contains(p.InitiatorPreMessages, MessagePatternEHybrid) ||
		slices.Contains(p.ResponderPreMessages, MessagePatternEHybrid) {
		return errors.New("noise: ehybrid pre-messages are not supported")
	}

	// Every ekem and skem needs a KEM key from the peer to encapsulate to.
	fromPeer := func(i int, tok MessagePattern) bool {
		for k := i - 1; k >= 0; k -= 2 {
			if slices.Contains(p.Messages[k], tok) {
				return true
			}
		}
		return false
	}
	for i, msg := range p.Messages {
		if slices.Contains(msg, MessagePatternEKEM) && !fromPeer(i, MessagePatternEHybrid) {
			return fmt.Errorf("noise: ekem in message %d has no earlier ehybrid from the peer to encapsulate to", i+1)
		}
		if slices.Contains(msg, MessagePatternSKEM) && !fromPeer(i, MessagePatternSHybrid) &&
			!slices.Contains(preMessages(1-i%2), MessagePatternSHybrid) {
			return fmt.Errorf("noise: skem in message %d has no earlier shybrid from the peer, in a message or pre-message, to encapsulate to", i+1)
		}
	}

	// Each side has one static and one ephemeral key, so it sends each at
	// most once, plain or hybrid, counting pre-messages. A second one would
	// overwrite the first on the reader, or fail with "rs is not nil".
	for side, name := range []string{"initiator", "responder"} {
		var statics, ephemerals int
		count := func(msg []MessagePattern) {
			for _, tok := range msg {
				switch tok {
				case MessagePatternS, MessagePatternSHybrid:
					statics++
				case MessagePatternE, MessagePatternEHybrid:
					ephemerals++
				}
			}
		}
		count(preMessages(side))
		for i := side; i < len(p.Messages); i += 2 {
			count(p.Messages[i])
		}
		if statics > 1 {
			return fmt.Errorf("noise: the %s sends more than one s or shybrid", name)
		}
		if ephemerals > 1 {
			return fmt.Errorf("noise: the %s sends more than one e or ehybrid", name)
		}
	}

	// The reader splits a shybrid at DHLen, so both halves must have the
	// right length, or the peer fails with an authentication error.
	dhLen, kemLen := c.CipherSuite.DHLen(), c.KEMFunc.PublicKeyLen()
	sendsSHybrid := slices.Contains(preMessages(self), MessagePatternSHybrid)
	peerSendsSKEM := false
	for i, msg := range p.Messages {
		if i%2 == self {
			sendsSHybrid = sendsSHybrid || slices.Contains(msg, MessagePatternSHybrid)
		} else {
			peerSendsSKEM = peerSendsSKEM || slices.Contains(msg, MessagePatternSKEM)
		}
	}
	if sendsSHybrid {
		if len(c.StaticKEMKeypair.Public) == 0 {
			return errors.New("noise: pattern has this side send shybrid but no StaticKEMKeypair configured")
		}
		if len(c.StaticKeypair.Public) != dhLen {
			return fmt.Errorf("noise: shybrid needs a %d byte StaticKeypair.Public, got %d", dhLen, len(c.StaticKeypair.Public))
		}
		if len(c.StaticKEMKeypair.Public) != kemLen {
			return fmt.Errorf("noise: shybrid needs a %d byte StaticKEMKeypair.Public, got %d", kemLen, len(c.StaticKEMKeypair.Public))
		}
	}
	// Opening the peer's skem needs the private half.
	if peerSendsSKEM && len(c.StaticKEMKeypair.Private) == 0 {
		return errors.New("noise: the peer sends skem but StaticKEMKeypair has no private key")
	}
	if peerPreSHybrid {
		if len(c.PeerStaticKEM) == 0 {
			return errors.New("noise: peer's pre-messages contain shybrid but no PeerStaticKEM configured")
		}
		if len(c.PeerStatic) != dhLen || len(c.PeerStaticKEM) != kemLen {
			return fmt.Errorf("noise: peer's shybrid pre-message needs a %d byte PeerStatic and a %d byte PeerStaticKEM, got %d and %d",
				dhLen, kemLen, len(c.PeerStatic), len(c.PeerStaticKEM))
		}
	}
	return nil
}

// mixEphemeral mixes one part (DH or KEM) of an e token's public key into the
// handshake hash and, when a PSK will be used, into the chaining key.
func (s *HandshakeState) mixEphemeral(pub []byte) {
	s.ss.MixHash(pub)
	if s.willPsk {
		s.ss.MixKey(pub)
	}
}

// WriteMessage appends a handshake message to out. The message will include the
// optional payload if provided. If the handshake is completed by the call, two
// CipherStates will be returned, one is used for encryption of messages to the
// remote peer, the other is used for decryption of messages from the remote
// peer. It is an error to call this method out of sync with the handshake
// pattern. If WriteMessage returns an error, the HandshakeState should be
// discarded — unlike ReadMessage, WriteMessage does not support rollback.
func (s *HandshakeState) WriteMessage(out, payload []byte) ([]byte, *CipherState, *CipherState, error) {
	if !s.shouldWrite {
		return nil, nil, nil, errors.New("noise: unexpected call to WriteMessage should be ReadMessage")
	}
	if s.msgIdx > len(s.messagePatterns)-1 {
		return nil, nil, nil, errors.New("noise: no handshake messages left")
	}
	if len(payload) > MaxMsgLen {
		return nil, nil, nil, errors.New("noise: message is too long")
	}

	var err error
	for _, msg := range s.messagePatterns[s.msgIdx] {
		switch msg {
		case MessagePatternE, MessagePatternEHybrid:
			e, err := s.ss.cs.GenerateKeypair(s.rng)
			if err != nil {
				return nil, nil, nil, err
			}
			s.e = e
			out = append(out, s.e.Public...)
			s.mixEphemeral(s.e.Public)
			if msg == MessagePatternEHybrid {
				// ehybrid also sends an ephemeral KEM public key for the
				// peer's later ekem to encapsulate to.
				ke, err := s.kem.GenerateKeypair(s.rng)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("noise: KEM GenerateKeypair: %w", err)
				}
				s.ke = ke
				out = append(out, s.ke.Public...)
				s.mixEphemeral(s.ke.Public)
			}
		case MessagePatternS, MessagePatternSHybrid:
			if len(s.s.Public) == 0 {
				return nil, nil, nil, errors.New("noise: invalid state, s.Public is nil")
			}
			// A single EncryptAndHash over the DH key and, for shybrid, the
			// KEM key.
			var ks []byte
			if msg == MessagePatternSHybrid {
				if ks = s.ks.Public; len(ks) == 0 {
					return nil, nil, nil, errors.New("noise: invalid state, static public key is nil")
				}
			}
			// The capped slice makes append copy rather than write into
			// s.s.Public's spare capacity.
			out, err = s.ss.EncryptAndHash(out, append(s.s.Public[:len(s.s.Public):len(s.s.Public)], ks...))
			if err != nil {
				return nil, nil, nil, err
			}
		case MessagePatternDHEE:
			dh, err := s.ss.cs.DH(s.e.Private, s.re)
			if err != nil {
				return nil, nil, nil, err
			}
			s.ss.MixKey(dh)
		case MessagePatternDHES:
			if s.initiator {
				dh, err := s.ss.cs.DH(s.e.Private, s.rs)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			} else {
				dh, err := s.ss.cs.DH(s.s.Private, s.re)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			}
		case MessagePatternDHSE:
			if s.initiator {
				dh, err := s.ss.cs.DH(s.s.Private, s.re)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			} else {
				dh, err := s.ss.cs.DH(s.e.Private, s.rs)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			}
		case MessagePatternDHSS:
			dh, err := s.ss.cs.DH(s.s.Private, s.rs)
			if err != nil {
				return nil, nil, nil, err
			}
			s.ss.MixKey(dh)
		case MessagePatternPSK:
			if len(s.psk) == 0 {
				return nil, nil, nil, errors.New("noise: cannot send psk message without psk set")
			}
			s.ss.MixKeyAndHash(s.psk)
		case MessagePatternEKEM:
			// Writer encapsulates to the remote's KEM ephemeral public key
			ct, ss, err := s.kem.Encapsulate(s.rke)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("noise: KEM Encapsulate (ekem): %w", err)
			}
			out = append(out, ct...)
			s.ss.MixHash(ct)
			s.ss.MixKey(ss)
		case MessagePatternSKEM:
			// Writer encapsulates to the remote's KEM static public key.
			// Per PQNoise, skem ciphertext is EncryptAndHash'd (not cleartext)
			// and the shared secret uses MixKeyAndHash for additional transcript
			// binding, following the Clatter implementation.
			ct, ss, err := s.kem.Encapsulate(s.rks)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("noise: KEM Encapsulate (skem): %w", err)
			}
			out, err = s.ss.EncryptAndHash(out, ct)
			if err != nil {
				return nil, nil, nil, err
			}
			s.ss.MixKeyAndHash(ss)
		}
	}
	s.shouldWrite = false
	s.msgIdx++
	out, err = s.ss.EncryptAndHash(out, payload)
	if err != nil {
		return nil, nil, nil, err
	}

	if s.msgIdx >= len(s.messagePatterns) {
		cs1, cs2 := s.ss.Split()
		return out, cs1, cs2, nil
	}

	return out, nil, nil, nil
}

// ErrShortMessage is returned by ReadMessage if a message is not as long as it should be.
var ErrShortMessage = errors.New("noise: message is too short")

func (s *HandshakeState) SetPresharedKey(psk []byte) error {
	if len(psk) != 32 {
		return errors.New("noise: specification mandates 256-bit preshared keys")
	}
	s.psk = make([]byte, 32)
	copy(s.psk, psk)
	return nil
}

// ReadMessage processes a received handshake message and appends the payload,
// if any to out. If the handshake is completed by the call, two CipherStates
// will be returned, one is used for encryption of messages to the remote peer,
// the other is used for decryption of messages from the remote peer. It is an
// error to call this method out of sync with the handshake pattern. If
// ReadMessage returns an error, the HandshakeState is as it was before the
// call, so the genuine message can still be read after a forged or corrupted
// one. The one exception is PeerEphemeral, which keeps the ephemeral key of
// the rejected message: a responder that fails to read an IK message passes
// it to HandshakeXXfallback.
func (s *HandshakeState) ReadMessage(out, message []byte) ([]byte, *CipherState, *CipherState, error) {
	if s.shouldWrite {
		return nil, nil, nil, errors.New("noise: unexpected call to ReadMessage should be WriteMessage")
	}
	if s.msgIdx > len(s.messagePatterns)-1 {
		return nil, nil, nil, errors.New("noise: no handshake messages left")
	}
	s.save()
	out, cs1, cs2, err := s.readMessage(out, message)
	if err != nil {
		s.restore()
	}
	return out, cs1, cs2, err
}

// handshakeSnapshot is the part of a HandshakeState that ReadMessage restores
// after rejecting a message. rs only needs a flag: reading a static key into
// a non-empty rs is an error before anything changes. rke and rks are only
// ever replaced, never written through, so their slice headers are enough.
type handshakeSnapshot struct {
	cs       CipherState
	hasK     bool
	ck, h    []byte
	rsEmpty  bool
	rke, rks []byte
}

func (s *HandshakeState) save() {
	v := &s.saved
	v.cs, v.hasK = s.ss.CipherState, s.ss.hasK
	v.ck = append(v.ck[:0], s.ss.ck...)
	v.h = append(v.h[:0], s.ss.h...)
	v.rsEmpty = len(s.rs) == 0
	v.rke, v.rks = s.rke, s.rks
}

func (s *HandshakeState) restore() {
	v := &s.saved
	s.ss.CipherState, s.ss.hasK = v.cs, v.hasK
	s.ss.ck = append(s.ss.ck[:0], v.ck...)
	s.ss.h = append(s.ss.h[:0], v.h...)
	if v.rsEmpty {
		s.rs = nil
	}
	s.rke, s.rks = v.rke, v.rks
}

// readMessage is ReadMessage after its sequencing checks, which leave the
// HandshakeState untouched.
func (s *HandshakeState) readMessage(out, message []byte) ([]byte, *CipherState, *CipherState, error) {
	var err error
	for _, msg := range s.messagePatterns[s.msgIdx] {
		switch msg {
		case MessagePatternE, MessagePatternEHybrid:
			// The DH key, then for ehybrid the KEM key.
			dhLen, kemLen := s.ss.cs.DHLen(), 0
			if msg == MessagePatternEHybrid {
				kemLen = s.kem.PublicKeyLen()
			}
			if len(message) < dhLen+kemLen {
				return nil, nil, nil, ErrShortMessage
			}
			if cap(s.re) < dhLen {
				s.re = make([]byte, dhLen)
			}
			s.re = s.re[:dhLen]
			copy(s.re, message)
			s.mixEphemeral(s.re)
			if kemLen > 0 {
				s.rke = make([]byte, kemLen)
				copy(s.rke, message[dhLen:])
				s.mixEphemeral(s.rke)
			}
			message = message[dhLen+kemLen:]
		case MessagePatternS, MessagePatternSHybrid:
			// A single ciphertext over the DH key and, for shybrid, the KEM
			// key.
			dhLen, kemLen := s.ss.cs.DHLen(), 0
			if msg == MessagePatternSHybrid {
				kemLen = s.kem.PublicKeyLen()
			}
			expected := dhLen + kemLen
			if s.ss.hasK {
				expected += 16
			}
			if len(message) < expected {
				return nil, nil, nil, ErrShortMessage
			}
			if len(s.rs) > 0 {
				return nil, nil, nil, errors.New("noise: invalid state, rs is not nil")
			}
			s.rs, err = s.ss.DecryptAndHash(s.rs[:0], message[:expected])
			if err != nil {
				return nil, nil, nil, err
			}
			if msg == MessagePatternSHybrid {
				s.rs, s.rks = s.rs[:dhLen:dhLen], s.rs[dhLen:]
			}
			message = message[expected:]
		case MessagePatternDHEE:
			dh, err := s.ss.cs.DH(s.e.Private, s.re)
			if err != nil {
				return nil, nil, nil, err
			}
			s.ss.MixKey(dh)
		case MessagePatternDHES:
			if s.initiator {
				dh, err := s.ss.cs.DH(s.e.Private, s.rs)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			} else {
				dh, err := s.ss.cs.DH(s.s.Private, s.re)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			}
		case MessagePatternDHSE:
			if s.initiator {
				dh, err := s.ss.cs.DH(s.s.Private, s.re)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			} else {
				dh, err := s.ss.cs.DH(s.e.Private, s.rs)
				if err != nil {
					return nil, nil, nil, err
				}
				s.ss.MixKey(dh)
			}
		case MessagePatternDHSS:
			dh, err := s.ss.cs.DH(s.s.Private, s.rs)
			if err != nil {
				return nil, nil, nil, err
			}
			s.ss.MixKey(dh)
		case MessagePatternPSK:
			s.ss.MixKeyAndHash(s.psk)
		case MessagePatternEKEM:
			// Reader decapsulates using local KEM ephemeral private key
			expected := s.kem.CiphertextLen()
			if len(message) < expected {
				return nil, nil, nil, ErrShortMessage
			}
			ss, err := s.kem.Decapsulate(s.ke.Private, message[:expected])
			if err != nil {
				return nil, nil, nil, fmt.Errorf("noise: KEM Decapsulate (ekem): %w", err)
			}
			s.ss.MixHash(message[:expected])
			s.ss.MixKey(ss)
			message = message[expected:]
		case MessagePatternSKEM:
			// Reader decapsulates using local KEM static private key.
			// Per PQNoise, skem ciphertext is DecryptAndHash'd (not cleartext)
			// and the shared secret uses MixKeyAndHash for additional transcript
			// binding, following the Clatter implementation.
			expected := s.kem.CiphertextLen()
			if s.ss.hasK {
				expected += 16
			}
			if len(message) < expected {
				return nil, nil, nil, ErrShortMessage
			}
			var ct []byte
			ct, err = s.ss.DecryptAndHash(ct, message[:expected])
			if err != nil {
				return nil, nil, nil, err
			}
			ss, err := s.kem.Decapsulate(s.ks.Private, ct)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("noise: KEM Decapsulate (skem): %w", err)
			}
			s.ss.MixKeyAndHash(ss)
			message = message[expected:]
		}
	}
	out, err = s.ss.DecryptAndHash(out, message)
	if err != nil {
		return nil, nil, nil, err
	}
	s.shouldWrite = true
	s.msgIdx++

	if s.msgIdx >= len(s.messagePatterns) {
		cs1, cs2 := s.ss.Split()
		return out, cs1, cs2, nil
	}

	return out, nil, nil, nil
}

// ChannelBinding provides a value that uniquely identifies the session and can
// be used as a channel binding. It is an error to call this method before the
// handshake is complete.
func (s *HandshakeState) ChannelBinding() []byte {
	return s.ss.h
}

// PeerStatic returns the static public key provided by the remote peer during
// a handshake. If the peer's static key is a hybrid one (shybrid), this returns
// the DH public key followed by the KEM public key. Callers that check the key
// against a certificate or allowlist must check all of it: a KEM half the
// caller doesn't vouch for lets whoever holds its private key read the session.
//
// In a hybrid handshake the peer's KEM key is proven only once the peer sends
// something encrypted under a secret sealed to it with skem. In IXhybrid that
// means the initiator has the responder's KEM key confirmed only when the
// first transport message from the responder decrypts, not when the handshake
// completes. Until then, an attacker who broke the responder's DH key can send
// a msg 2 that the initiator accepts, though it cannot read anything after it.
func (s *HandshakeState) PeerStatic() []byte {
	if len(s.rks) == 0 {
		return s.rs
	}
	composite := make([]byte, 0, len(s.rs)+len(s.rks))
	composite = append(composite, s.rs...)
	composite = append(composite, s.rks...)
	return composite
}

// MessageIndex returns the current handshake message id
func (s *HandshakeState) MessageIndex() int {
	return s.msgIdx
}

// PeerEphemeral returns the ephemeral key provided by the remote peer during
// a handshake. It is an error to call this method if a handshake message
// containing a static key has not been read. For an ehybrid this is only the
// DH key; unlike PeerStatic, the KEM half is not included. The returned slice
// is overwritten by the next ReadMessage, so copy it to keep it.
func (s *HandshakeState) PeerEphemeral() []byte {
	return s.re
}

// LocalEphemeral returns the local ephemeral key pair generated during
// a handshake. For an ehybrid this is only the DH key pair.
func (s *HandshakeState) LocalEphemeral() DHKey {
	return s.e
}
