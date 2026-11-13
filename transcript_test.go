package noise

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math/rand"
	"testing"
)

// detReader is a deterministic io.Reader backed by math/rand.
type detReader struct{ r *rand.Rand }

func (d detReader) Read(p []byte) (int, error) { return d.r.Read(p) }

// detKEM is a deterministic stand-in for ML-KEM-768 with the same name and
// sizes. crypto/mlkem ignores the supplied random source, so it cannot be
// used for a reproducible transcript. It is NOT secure: it only has to
// round-trip and be deterministic.
type detKEM struct{ rng io.Reader }

func (k detKEM) expand(seed []byte) []byte {
	out := make([]byte, 0, k.PublicKeyLen())
	for i := byte(0); len(out) < k.PublicKeyLen(); i++ {
		b := sha256.Sum256(append([]byte{i}, seed...))
		out = append(out, b[:]...)
	}
	return out[:k.PublicKeyLen()]
}

func (k detKEM) GenerateKeypair(_ io.Reader) (KEMKey, error) {
	seed := make([]byte, 32)
	if _, err := io.ReadFull(k.rng, seed); err != nil {
		return KEMKey{}, err
	}
	return KEMKey{Private: seed, Public: k.expand(seed)}, nil
}

func (k detKEM) Encapsulate(pub []byte) ([]byte, []byte, error) {
	if len(pub) != k.PublicKeyLen() {
		return nil, nil, fmt.Errorf("detKEM: bad public key length %d", len(pub))
	}
	ct := make([]byte, k.CiphertextLen())
	if _, err := io.ReadFull(k.rng, ct); err != nil {
		return nil, nil, err
	}
	ss := sha256.Sum256(append(append([]byte(nil), pub...), ct...))
	return ct, ss[:], nil
}

func (k detKEM) Decapsulate(priv, ct []byte) ([]byte, error) {
	ss := sha256.Sum256(append(k.expand(priv), ct...))
	return ss[:], nil
}

func (detKEM) PublicKeyLen() int  { return KEMMLKEM768.PublicKeyLen() }
func (detKEM) CiphertextLen() int { return KEMMLKEM768.CiphertextLen() }
func (detKEM) KEMName() string    { return KEMMLKEM768.KEMName() }

// transcriptCase is one handshake configuration for TestTranscriptDigest.
type transcriptCase struct {
	name      string
	pattern   HandshakePattern
	cs        CipherSuite
	hybrid    bool
	psk       bool
	placement int
	want      string // hex SHA-256 of the case's transcript
}

// TestTranscriptDigest pins the wire bytes, transcript and error behavior of a
// fixed set of classical and hybrid handshakes. Each case runs from a fixed
// seed and is digested over every handshake message, the received payloads,
// the peer keys, the final handshake hash and one transport message in each
// direction; the digest must equal the case's want. Unless -short is set, the
// reader of every message is also fed truncated and bit-flipped variants (each
// from a fresh replay), and the errors it returns are digested per case into
// wantErrs. Only the errors are pinned, not the reader's state after a failed
// read, so that a fix to rollback on failure does not show up here. A change
// to the handshake code that is meant to leave the protocol as it is must
// leave every digest unchanged.
//
// Hybrid cases use detKEM rather than KEMMLKEM768 because crypto/mlkem ignores
// the supplied random source, which would make the transcript irreproducible.
func TestTranscriptDigest(t *testing.T) {
	// Per-case digests of the errors from corrupted messages.
	wantErrs := map[string]string{
		"HybridIX":     "46bdf9ce1ff1c6186e54c71d0131531e127940c260c8a55604d84014f31969fd",
		"HybridIXpsk0": "fc8b1136bb01bf8e05f95c93f72e7a6b39017c2becd0635c2844c364a281e5ca",
		"HybridIXpsk2": "fc8b1136bb01bf8e05f95c93f72e7a6b39017c2becd0635c2844c364a281e5ca",
		"HybridXX":     "f87bce83a85d77f67743d1292da4845dfa767e34bd1c590734014599046f8b91",
		"HybridXXpsk0": "55a509de96edc6eba04bc8b4796468bbc3d867a0ca6a30a9cdab54b2ff9c67d2",
		"HybridXXpsk2": "55a509de96edc6eba04bc8b4796468bbc3d867a0ca6a30a9cdab54b2ff9c67d2",
		"HybridXXpsk3": "70dd5ece4a91e5c80e53afa45848e006acd19985d8328195a661502ea0899441",
		"XX":           "6c4738ac7da56030f7a7cf4cdbed30c64fa9bb2714ec1295026809abfaf7a090",
		"XXpsk3":       "a4fd3a0415fc455da03475db7418b1300618517d96644f59efb96bcf205b1545",
		"IKpsk2":       "87192267d02485ee362f97d08983c51a870542e31e6f23d7c69cd1d3f6c0cb9f",
		"IKpsk0":       "e82217fc22d095b47a4bbc1c7f18bf618dd0a6dc082175c0cfcd8989c203db7a",
		"KK":           "2b323c5fb40def7b6fde9e12a6d40cc82600087dc05151f6253b072aa78855c4",
		"NN":           "d630a2f02f8df3d18aab6756af8e3eb84e154c61484ad57e477e584eea6a85cb",
		"IX":           "52152ad347bd63b5c0db94a9d9ca1290708b5d8bfb1dd889a96f7849704f19c3",
		"XXfallback":   "ddf90270c3a43063445043cf8c4823898a39332ca3da2c233507406151d7d704",
		"HybridIK":     "9898bdec08a87945f18ae626bd77dc19e73c4de0718842ac84c2ea2066b56e55",
		"HybridKKpsk2": "47f55dddc0dca8c8bc17b7beead45ac0c35b47e832a79a548f0bc4c34541cb11",
	}

	aes := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	chacha := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s)
	cases := []transcriptCase{
		{"HybridIX", HandshakeHybridIX, aes, true, false, 0, "6f20b7fc7e97a7f21a21982167931de0936cfca28cc8ea2bb69ec78d061ca7cd"},
		{"HybridIXpsk0", HandshakeHybridIX, aes, true, true, 0, "dad2b8ecb6535d40f18f3b2178dac6a9e92d28119e81890dc88398bd2456139a"},
		{"HybridIXpsk2", HandshakeHybridIX, aes, true, true, 2, "f36b963f71150cf6de2837bcd5be812b05b48bf9bc83514d8e9db5f466ff5ea7"},
		{"HybridXX", HandshakeHybridXX, aes, true, false, 0, "d4dbe0184a09066fd55f7a180a8e27aad47944514380d26b3c38cad87b3c82cc"},
		{"HybridXXpsk0", HandshakeHybridXX, aes, true, true, 0, "780649c5e0b1d15626e772970a8fb33e1a20715f9308ea9e2e513e3fd1698d22"},
		{"HybridXXpsk2", HandshakeHybridXX, aes, true, true, 2, "45b2f81be498e86deebc9d9087a26aa6affda8f617a9096610271029ee22b8e2"},
		{"HybridXXpsk3", HandshakeHybridXX, chacha, true, true, 3, "669ef82ca0073c7fc648d075af1f60361ca241ac1f0dce68881942b85f26694e"},
		{"XX", HandshakeXX, aes, false, false, 0, "923265f422a1a8cbae9f7737576dcf0b110af0da47659b120942bd658ef85ee1"},
		{"XXpsk3", HandshakeXX, chacha, false, true, 3, "c91b49f3f3c1a695f4f520f3a00ad7213f9b58fc0ce6fa9e7c5a97e43306b2b1"},
		{"IKpsk2", HandshakeIK, aes, false, true, 2, "7b04e571e6420cf00de550f3e1be2c1e9aff8dd27c23411e1683fff635e70e82"},
		{"IKpsk0", HandshakeIK, chacha, false, true, 0, "df7f7c1ae4c5a0d2b3f2bcc08fd7259f51711ac1114cf5d498271736a5b9fe73"},
		{"KK", HandshakeKK, aes, false, false, 0, "80f51a057ef4e57e2946b18fb5c389df89f5f25feb0fbae226af7279dae13a09"},
		{"NN", HandshakeNN, aes, false, false, 0, "0e38907cfcc258798c4b5582e3cfa1d7a82b153c04c7790c91c7cb3bab403a24"},
		{"IX", HandshakeIX, aes, false, false, 0, "29d4131f0702899d0fc8c37cbcb606b84552f78456e696a6d83ac2fd2093530f"},
		{"XXfallback", HandshakeXXfallback, aes, false, false, 0, "67e1fb6459960ea04d6dd61e8ba61270c9f6dc148f7fab89d7320e1cf5b36f2e"},
		// Hybrid patterns with static pre-messages on one or both sides.
		{"HybridIK", hybridIKTest, aes, true, false, 0, "be494738e2edda16083d4fa62fc46243e2fd2587aebc27e877b4121013f981c9"},
		{"HybridKKpsk2", hybridKKTest, chacha, true, true, 2, "22a523f8ad8635701e380d1b85449a46941e3f5284daf4e6fcf9b266166b4108"},
	}

	for _, c := range cases {
		h := sha256.New()
		replayTranscript(t, h, c, -1, nil)
		if got := hex.EncodeToString(h.Sum(nil)); got != c.want {
			t.Errorf("%s: transcript digest %s, want %s", c.name, got, c.want)
		}
		if !testing.Short() {
			he := sha256.New()
			probeTranscriptErrors(t, he, c)
			if got := hex.EncodeToString(he.Sum(nil)); got != wantErrs[c.name] {
				t.Errorf("%s: error digest %s, want %s", c.name, got, wantErrs[c.name])
			}
		}
	}
}

func recorder(h hash.Hash) func(string, []byte) {
	return func(label string, b []byte) {
		_, _ = fmt.Fprintf(h, "%s:%d:", label, len(b))
		h.Write(b)
	}
}

// probeTranscriptErrors, for every message of c, replays the handshake up to
// that message and hands the reader a corrupted copy, recording the error.
func probeTranscriptErrors(t *testing.T, h hash.Hash, c transcriptCase) {
	t.Helper()
	rec := recorder(h)
	for i := range c.pattern.Messages {
		var msgLen int
		replayTranscript(t, nil, c, i, func(_ *HandshakeState, msg []byte) { msgLen = len(msg) })

		type corruption struct {
			trunc bool
			off   int
		}
		var cs []corruption
		for l := 0; l < msgLen; l++ {
			if l <= 80 || l%53 == 0 || l >= msgLen-40 {
				cs = append(cs, corruption{true, l})
			}
		}
		for o := 0; o < msgLen; o++ {
			if o == 0 || o == 31 || o == 32 || o%101 == 0 || o == msgLen-1 {
				cs = append(cs, corruption{false, o})
			}
		}
		for _, cor := range cs {
			replayTranscript(t, nil, c, i, func(r *HandshakeState, msg []byte) {
				bad := append([]byte(nil), msg...)
				if cor.trunc {
					bad = bad[:cor.off]
				} else {
					bad[cor.off] ^= 0x80
				}
				label := fmt.Sprintf("m%d/%v/%d/", i, cor.trunc, cor.off)
				_, _, _, err := r.ReadMessage(nil, bad)
				rec(label+"err", []byte(fmt.Sprint(err)))
			})
		}
	}
}

// Hybrid patterns with static pre-messages, used only by TestTranscriptDigest.
var hybridIKTest = HandshakePattern{
	Name:                 "IKhybridtest",
	ResponderPreMessages: []MessagePattern{MessagePatternSHybrid},
	Messages: [][]MessagePattern{
		{MessagePatternEHybrid, MessagePatternDHES, MessagePatternSKEM, MessagePatternSHybrid, MessagePatternDHSS},
		{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE, MessagePatternDHSE, MessagePatternSKEM},
	},
}

var hybridKKTest = HandshakePattern{
	Name:                 "KKhybridtest",
	InitiatorPreMessages: []MessagePattern{MessagePatternSHybrid},
	ResponderPreMessages: []MessagePattern{MessagePatternSHybrid},
	Messages: [][]MessagePattern{
		{MessagePatternEHybrid, MessagePatternDHES, MessagePatternDHSS, MessagePatternSKEM},
		{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE, MessagePatternDHSE, MessagePatternSKEM},
	},
}

// replayTranscript runs case c from a fixed seed. If stop >= 0, it calls
// probe with the reader and message stop instead of reading that message, and
// returns. Otherwise it runs to completion, recording into h.
func replayTranscript(t *testing.T, h hash.Hash, c transcriptCase, stop int, probe func(*HandshakeState, []byte)) {
	t.Helper()
	if h == nil {
		h = sha256.New()
	}
	rec := recorder(h)
	psk := []byte("0123456789abcdef0123456789abcdef")
	p, cs := c.pattern, c.cs
	rng := detReader{rand.New(rand.NewSource(42))}
	var kem KEMFunc
	if c.hybrid {
		kem = detKEM{rng}
	}
	sI, err := cs.GenerateKeypair(rng)
	if err != nil {
		t.Fatal(err)
	}
	sR, err := cs.GenerateKeypair(rng)
	if err != nil {
		t.Fatal(err)
	}
	var kI, kR KEMKey
	if kem != nil {
		if kI, err = kem.GenerateKeypair(rng); err != nil {
			t.Fatal(err)
		}
		if kR, err = kem.GenerateKeypair(rng); err != nil {
			t.Fatal(err)
		}
	}
	cfgI := Config{CipherSuite: cs, Random: rng, Pattern: p, Initiator: true, Prologue: []byte("prologue"),
		StaticKeypair: sI, KEMFunc: kem, StaticKEMKeypair: kI}
	cfgR := Config{CipherSuite: cs, Random: rng, Pattern: p, Initiator: false, Prologue: []byte("prologue"),
		StaticKeypair: sR, KEMFunc: kem, StaticKEMKeypair: kR}
	if c.psk {
		cfgI.PresharedKey, cfgI.PresharedKeyPlacement = psk, c.placement
		cfgR.PresharedKey, cfgR.PresharedKeyPlacement = psk, c.placement
	}
	for _, m := range p.InitiatorPreMessages {
		switch m {
		case MessagePatternS:
			cfgR.PeerStatic = sI.Public
		case MessagePatternSHybrid:
			cfgR.PeerStatic, cfgR.PeerStaticKEM = sI.Public, kI.Public
		case MessagePatternE:
			t.Fatal("initiator e pre-message not supported by this test")
		}
	}
	for _, m := range p.ResponderPreMessages {
		switch m {
		case MessagePatternS:
			cfgI.PeerStatic = sR.Public
		case MessagePatternSHybrid:
			cfgI.PeerStatic, cfgI.PeerStaticKEM = sR.Public, kR.Public
		case MessagePatternE:
			eR, err := cs.GenerateKeypair(rng)
			if err != nil {
				t.Fatal(err)
			}
			cfgR.EphemeralKeypair = eR
			cfgI.PeerEphemeral = eR.Public
		}
	}

	hsI, err := NewHandshakeState(cfgI)
	if err != nil {
		t.Fatal(err)
	}
	hsR, err := NewHandshakeState(cfgR)
	if err != nil {
		t.Fatal(err)
	}

	var csW, csR [2]*CipherState // [initiator, responder]
	for i := range p.Messages {
		w, r := hsI, hsR
		if i%2 == 1 {
			w, r = hsR, hsI
		}
		payload := []byte(fmt.Sprintf("payload %d", i))
		msg, c1, c2, err := w.WriteMessage(nil, payload)
		if err != nil {
			t.Fatalf("%s msg %d write: %v", p.Name, i, err)
		}
		rec(fmt.Sprintf("msg%d", i), msg)
		if i == stop {
			probe(r, msg)
			return
		}
		got, d1, d2, err := r.ReadMessage(nil, msg)
		if err != nil {
			t.Fatalf("%s msg %d read: %v", p.Name, i, err)
		}
		rec(fmt.Sprintf("pt%d", i), got)
		if c1 != nil {
			if i%2 == 0 {
				csW[0], csR[0], csW[1], csR[1] = c1, c2, d2, d1
			} else {
				csW[1], csR[1], csW[0], csR[0] = c2, c1, d1, d2
			}
		}
	}
	rec("hI", hsI.ChannelBinding())
	rec("hR", hsR.ChannelBinding())
	rec("psI", hsI.PeerStatic())
	rec("psR", hsR.PeerStatic())
	rec("peI", hsI.PeerEphemeral())
	rec("peR", hsR.PeerEphemeral())
	if csW[0] == nil || csW[1] == nil {
		t.Fatalf("%s: handshake did not complete", p.Name)
	}
	// One transport message in each direction: initiator's send key is c1.
	ct, err := csW[0].Encrypt(nil, nil, []byte("i->r"))
	if err != nil {
		t.Fatal(err)
	}
	rec("tIR", ct)
	ct, err = csW[1].Encrypt(nil, nil, []byte("r->i"))
	if err != nil {
		t.Fatal(err)
	}
	rec("tRI", ct)
}
