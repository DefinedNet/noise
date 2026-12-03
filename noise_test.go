package noise

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	. "gopkg.in/check.v1"
)

func Test(t *testing.T) { TestingT(t) }

type NoiseSuite struct{}

var _ = Suite(&NoiseSuite{})

type RandomInc byte

func (r *RandomInc) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*r)
		*r = (*r) + 1
	}
	return len(p), nil
}

func (NoiseSuite) TestN(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rng := new(RandomInc)
	staticR, _ := cs.GenerateKeypair(rng)
	hs, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rng,
		Pattern:     HandshakeN,
		Initiator:   true,
		PeerStatic:  staticR.Public,
	})

	hello, _, _, _ := hs.WriteMessage(nil, nil)
	expected, _ := hex.DecodeString("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662548331a3d1e93b490263abc7a4633867f4")
	c.Assert(hello, DeepEquals, expected)
}

func (NoiseSuite) TestX(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rng := new(RandomInc)
	staticI, _ := cs.GenerateKeypair(rng)
	staticR, _ := cs.GenerateKeypair(rng)
	hs, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rng,
		Pattern:       HandshakeX,
		Initiator:     true,
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})

	hello, _, _, _ := hs.WriteMessage(nil, nil)
	expected, _ := hex.DecodeString("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ad203cd28d81cf65a2da637f557a05728b3ae4abdc3a42d1cda5f719d6cf41d7f2cf1b1c5af10e38a09a9bb7e3b1d589a99492cc50293eaa1f3f391b59bb6990d")
	c.Assert(hello, DeepEquals, expected)
}

func (NoiseSuite) TestNN(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngI,
		Pattern:     HandshakeNN,
		Initiator:   true,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngR,
		Pattern:     HandshakeNN,
		Initiator:   false,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 35)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c5e4dc9545d41b3280f4586a5481829e1e24ec5a0")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) TestXX(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 35)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 100)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	msg, _, _, _ = hsI.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 64)
	res, _, _, err = hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	expected, _ := hex.DecodeString("8127f4b35cdbdf0935fcf1ec99016d1dcbc350055b8af360be196905dfb50a2c1c38a7ca9cb0cfe8f4576f36c47a4933eee32288f590ac4305d4b53187577be7")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) TestIK(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeIK,
		Initiator:     true,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeIK,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 99)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	expected, _ := hex.DecodeString("5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b7555a94199d0ce2972e0861b06c2152419a278de")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) TestXXRoundtrip(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		StaticKeypair: staticR,
	})

	// -> e
	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abcdef"))
	c.Assert(msg, HasLen, 38)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abcdef")

	// <- e, dhee, s, dhse
	msg, _, _, _ = hsR.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 96)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	// -> s, dhse
	payload := "0123456789012345678901234567890123456789012345678901234567890123456789"
	msg, csI0, csI1, _ := hsI.WriteMessage(nil, []byte(payload))
	c.Assert(msg, HasLen, 134)
	res, csR0, csR1, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, payload)

	// transport message I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("wubba"))
	c.Assert(err, IsNil)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "wubba")

	// transport message I -> R again
	msg, err = csI0.Encrypt(nil, nil, []byte("aleph"))
	c.Assert(err, IsNil)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "aleph")

	// transport message R <- I
	msg, err = csR1.Encrypt(nil, nil, []byte("worri"))
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "worri")
}

func (NoiseSuite) Test_IXpsk2_Roundtrip(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, err := cs.GenerateKeypair(rngI)
	if err != nil {
		c.Fatal(err)
	}
	staticR, err := cs.GenerateKeypair(rngR)
	if err != nil {
		c.Fatal(err)
	}

	psk := []byte("00000000000000000000000000000000")

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:           cs,
		Random:                rngI,
		Pattern:               HandshakeIX,
		PresharedKeyPlacement: 2,
		PresharedKey:          psk,
		Initiator:             true,
		StaticKeypair:         staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:           cs,
		Random:                rngR,
		Pattern:               HandshakeIX,
		PresharedKeyPlacement: 2,
		StaticKeypair:         staticR,
	})

	// -> e, s
	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 96)

	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	if !bytes.Equal(hsR.PeerStatic(), staticI.Public) {
		c.Error("wrong public key from peer")
	}

	// Look up psk from peer static public key

	// responder should know psk now and set it from the
	// initiators preshared key
	if err = hsR.SetPresharedKey(psk); err != nil {
		c.Fatal(err)
	}
	// <- e, dhee, dhse, s, dhes, psk
	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 96)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	// transport I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("foo"))
	c.Assert(err, IsNil)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "foo")

	// transport R -> I
	msg, err = csR1.Encrypt(nil, nil, []byte("bar"))
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "bar")
}

func (NoiseSuite) Test_NNpsk0_Roundtrip(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngI,
		Pattern:      HandshakeNN,
		Initiator:    true,
		PresharedKey: []byte("supersecretsupersecretsupersecre"),
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngR,
		Pattern:      HandshakeNN,
		PresharedKey: []byte("supersecretsupersecretsupersecre"),
	})

	// -> e
	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 48)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	// <- e, dhee
	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 48)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	// transport I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("foo"))
	c.Assert(err, IsNil)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "foo")

	// transport R -> I
	msg, err = csR1.Encrypt(nil, nil, []byte("bar"))
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "bar")
}

func (NoiseSuite) Test_Npsk0(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rng := new(RandomInc)
	staticR, _ := cs.GenerateKeypair(rng)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rng,
		Pattern:      HandshakeN,
		Initiator:    true,
		PresharedKey: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
		PeerStatic:   staticR.Public,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 48)

	expected, _ := hex.DecodeString("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662542044ae563929068930dcf04674526cb9")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) Test_Xpsk0(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rng := new(RandomInc)
	staticI, _ := cs.GenerateKeypair(rng)
	staticR, _ := cs.GenerateKeypair(rng)

	hs, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rng,
		Pattern:       HandshakeX,
		Initiator:     true,
		PresharedKey:  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})
	msg, _, _, _ := hs.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 96)

	expected, _ := hex.DecodeString("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ad51eef529db0dd9127d4aa59a9183e118337d75a4e55e7e00f85c3d20ede536dd0112eec8c3b2a514018a90ab685b027dd24aa0c70b0c0f00524cc23785028b9")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) Test_NNpsk0(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1
	prologue := []byte{0x01, 0x02, 0x03}
	psk := []byte{0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23}

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngI,
		Pattern:      HandshakeNN,
		Initiator:    true,
		Prologue:     prologue,
		PresharedKey: psk,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngR,
		Pattern:      HandshakeNN,
		Prologue:     prologue,
		PresharedKey: psk,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 51)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c3e42e140cfffbcdf5d9d2a1c24ce4cdbdf1eaf37")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) Test_XXpsk0(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)
	prologue := []byte{0x01, 0x02, 0x03}
	psk := []byte{0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23}

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		Prologue:      prologue,
		PresharedKey:  psk,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		Prologue:      prologue,
		PresharedKey:  psk,
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 51)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 100)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	msg, _, _, _ = hsI.WriteMessage(nil, nil)
	c.Assert(msg, HasLen, 64)
	res, _, _, err = hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	expected, _ := hex.DecodeString("1b6d7cc3b13bd02217f9cdb98c50870db96281193dca4df570bf6230a603b686fd90d2914c7e797d9276ef8fb34b0c9d87faa048ce4bc7e7af21b6a450352275")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) TestHandshakeRollback(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngI,
		Pattern:     HandshakeNN,
		Initiator:   true,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngR,
		Pattern:     HandshakeNN,
		Initiator:   false,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 35)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 52)
	prev := msg[1]
	msg[1] = msg[1] + 1
	_, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, Not(IsNil))
	msg[1] = prev
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c5e4dc9545d41b3280f4586a5481829e1e24ec5a0")
	c.Assert(msg, DeepEquals, expected)
}

func (NoiseSuite) TestHandshakeRollback_rs(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeIX,
		Initiator:     true,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeIX,
		Initiator:     false,
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	c.Assert(msg, HasLen, 67)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	c.Assert(msg, HasLen, 100)
	prev := msg[1]
	msg[1] = msg[1] + 1
	_, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, Not(IsNil))
	msg[1] = prev
	res, _, _, err = hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(res), Equals, "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7cf66fc41515606de81af64a5364fbc0b2cbd71e0837ea590b72b77ae2caaaa93bc19c167c28236a18e0737d395fe95083e41da26a30a8062faf92ed05bbdc36db2369f19b")
	c.Assert(msg, DeepEquals, expected)
}

// TestHandshakeRetryAfterReject delivers a corrupted copy of one XX message,
// then the genuine one, which must complete the handshake. Each corruption is
// rejected after the reader has already processed part of the message: a
// message 2 cut short after e and ee, a message 2 whose e is the all-zero
// point that fails ee, and a message 3 whose payload is flipped after s and se
// succeeded.
func (NoiseSuite) TestHandshakeRetryAfterReject(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	dh := cs.DHLen()
	for _, tc := range []struct {
		name    string
		msg     int // index of the corrupted message
		corrupt func([]byte) []byte
	}{
		{"msg 2 cut after e", 1, func(m []byte) []byte { return append([]byte{}, m[:dh]...) }},
		{"msg 2 zero e", 1, func(m []byte) []byte {
			m = append([]byte{}, m...)
			copy(m, make([]byte, dh))
			return m
		}},
		{"msg 3 payload flipped", 2, func(m []byte) []byte {
			m = append([]byte{}, m...)
			m[dh+16+1] ^= 1
			return m
		}},
	} {
		rngI, rngR := new(RandomInc), new(RandomInc)
		*rngR = 1
		staticI, _ := cs.GenerateKeypair(rngI)
		staticR, _ := cs.GenerateKeypair(rngR)
		hsI, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngI, Pattern: HandshakeXX, Initiator: true, StaticKeypair: staticI})
		hsR, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngR, Pattern: HandshakeXX, StaticKeypair: staticR})

		var csW, csR *CipherState
		for i := range HandshakeXX.Messages {
			w, r := hsI, hsR
			if i%2 == 1 {
				w, r = hsR, hsI
			}
			payload := []byte("payload " + string(rune('1'+i)))
			msg, cw, _, err := w.WriteMessage(nil, payload)
			c.Assert(err, IsNil, Commentf("%s: WriteMessage %d", tc.name, i))
			if i == tc.msg {
				h := append([]byte{}, r.ChannelBinding()...)
				_, _, _, err = r.ReadMessage(nil, tc.corrupt(msg))
				c.Assert(err, NotNil, Commentf("%s: corrupted message accepted", tc.name))
				c.Assert(r.ChannelBinding(), DeepEquals, h, Commentf("%s: handshake hash changed by a rejected message", tc.name))
			}
			res, cr, _, err := r.ReadMessage(nil, msg)
			c.Assert(err, IsNil, Commentf("%s: genuine message %d", tc.name, i))
			c.Assert(res, DeepEquals, payload, Commentf("%s", tc.name))
			csW, csR = cw, cr
		}
		ct, err := csW.Encrypt(nil, nil, []byte("transport"))
		c.Assert(err, IsNil)
		_, err = csR.Decrypt(nil, nil, ct)
		c.Assert(err, IsNil, Commentf("%s: transport keys differ", tc.name))
	}
}

// TestHandshakeFallbackAfterRejectedIK covers Noise Pipes: a responder that
// cannot read an IK message, because the initiator used a stale static key,
// takes the initiator's ephemeral from PeerEphemeral and completes
// HandshakeXXfallback with it. It pins that ReadMessage's rollback leaves re
// alone.
func (NoiseSuite) TestHandshakeFallbackAfterRejectedIK(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rngI, rngR := new(RandomInc), new(RandomInc)
	*rngR = 1
	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)
	stale, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngI, Pattern: HandshakeIK, Initiator: true, StaticKeypair: staticI, PeerStatic: stale.Public})
	hsR, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngR, Pattern: HandshakeIK, StaticKeypair: staticR})
	msg, _, _, err := hsI.WriteMessage(nil, nil)
	c.Assert(err, IsNil)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	c.Assert(err, NotNil)
	c.Assert(hsR.PeerEphemeral(), DeepEquals, msg[:cs.DHLen()])

	// The IK responder starts XXfallback as its initiator, with the IK
	// initiator's ephemeral as the responder pre-message.
	fbR, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngR, Pattern: HandshakeXXfallback, Initiator: true, StaticKeypair: staticR, PeerEphemeral: hsR.PeerEphemeral()})
	fbI, _ := NewHandshakeState(Config{CipherSuite: cs, Random: rngI, Pattern: HandshakeXXfallback, StaticKeypair: staticI, EphemeralKeypair: hsI.e})
	msg, _, _, err = fbR.WriteMessage(nil, nil)
	c.Assert(err, IsNil)
	_, _, _, err = fbI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	msg, csI, _, err := fbI.WriteMessage(nil, nil)
	c.Assert(err, IsNil)
	_, csR, _, err := fbR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	ct, err := csR.Encrypt(nil, nil, []byte("transport"))
	c.Assert(err, IsNil)
	_, err = csI.Decrypt(nil, nil, ct)
	c.Assert(err, IsNil)
}

// TestReadMessageRejectAllocs pins that saving and restoring the handshake
// state reuses its buffers: rejecting a message too short for its first token
// does not allocate after the first call. Rejections after DH or decryption
// still allocate in those primitives.
func (NoiseSuite) TestReadMessageRejectAllocs(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	hs, _ := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN})
	_, _, _, err := hs.ReadMessage(nil, nil)
	c.Assert(err, Equals, ErrShortMessage)
	allocs := testing.AllocsPerRun(100, func() { _, _, _, _ = hs.ReadMessage(nil, nil) })
	c.Assert(allocs, Equals, float64(0))
}

// retryAfterReject runs cfgI and cfgR to completion, delivering corrupt(msg)
// before message k and then the genuine message, and checks that the
// rejected copy changed nothing and the handshake still completes.
func retryAfterReject(c *C, name string, cfgI, cfgR Config, k int, corrupt func([]byte) []byte) {
	hsI, err := NewHandshakeState(cfgI)
	c.Assert(err, IsNil, Commentf("%s", name))
	hsR, err := NewHandshakeState(cfgR)
	c.Assert(err, IsNil, Commentf("%s", name))
	var csW, csR *CipherState
	for i := range cfgI.Pattern.Messages {
		w, r := hsI, hsR
		if i%2 == 1 {
			w, r = hsR, hsI
		}
		payload := []byte("payload " + string(rune('1'+i)))
		msg, cw, _, err := w.WriteMessage(nil, payload)
		c.Assert(err, IsNil, Commentf("%s: WriteMessage %d", name, i))
		if i == k {
			h := append([]byte{}, r.ChannelBinding()...)
			key, n, hasK := r.ss.k, r.ss.n, r.ss.hasK
			_, _, _, err = r.ReadMessage(nil, corrupt(msg))
			c.Assert(err, NotNil, Commentf("%s: corrupted message %d accepted", name, i))
			c.Assert(r.ChannelBinding(), DeepEquals, h, Commentf("%s: handshake hash changed by a rejected message", name))
			// The genuine message may rekey before it uses the cipher, so
			// check the cipher state here rather than relying on the retry.
			c.Assert(r.ss.k, Equals, key, Commentf("%s: cipher key changed by a rejected message", name))
			c.Assert(r.ss.n, Equals, n, Commentf("%s: nonce changed by a rejected message", name))
			c.Assert(r.ss.hasK, Equals, hasK, Commentf("%s: hasK changed by a rejected message", name))
		}
		res, cr, _, err := r.ReadMessage(nil, msg)
		c.Assert(err, IsNil, Commentf("%s: genuine message %d", name, i))
		c.Assert(res, DeepEquals, payload, Commentf("%s", name))
		csW, csR = cw, cr
	}
	ct, err := csW.Encrypt(nil, nil, []byte("transport"))
	c.Assert(err, IsNil)
	_, err = csR.Decrypt(nil, nil, ct)
	c.Assert(err, IsNil, Commentf("%s: transport keys differ", name))
}

func flipLastByte(m []byte) []byte {
	m = append([]byte{}, m...)
	m[len(m)-1] ^= 1
	return m
}

// TestHandshakeRetryAfterRejectPSK covers PSK patterns, where an e token and
// the psk token re-key the cipher before the payload: XX with the PSK mixed
// in at messages 0 and 2, each message's last byte flipped in turn.
func (NoiseSuite) TestHandshakeRetryAfterRejectPSK(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	psk := make([]byte, 32)
	for _, place := range []int{0, 2} {
		for k := range HandshakeXX.Messages {
			rngI, rngR := new(RandomInc), new(RandomInc)
			*rngR = 1
			staticI, _ := cs.GenerateKeypair(rngI)
			staticR, _ := cs.GenerateKeypair(rngR)
			cfg := func(initiator bool, static DHKey, rng *RandomInc) Config {
				return Config{CipherSuite: cs, Random: rng, Pattern: HandshakeXX, Initiator: initiator,
					StaticKeypair: static, PresharedKey: psk, PresharedKeyPlacement: place}
			}
			name := "XXpsk" + string(rune('0'+place)) + " msg " + string(rune('1'+k))
			retryAfterReject(c, name, cfg(true, staticI, rngI), cfg(false, staticR, rngR), k, flipLastByte)
		}
	}
}

// TestHandshakeRetryAfterRejectHasK covers a message that sends a static key
// before its first DH: s goes in the clear, ee keys the cipher, and a flipped
// payload is rejected after that. The retry must read s in the clear again,
// which needs hasK restored along with the cipher.
func (NoiseSuite) TestHandshakeRetryAfterRejectHasK(c *C) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	pattern := HandshakePattern{
		Name: "Ntest",
		Messages: [][]MessagePattern{
			{MessagePatternE},
			{MessagePatternE, MessagePatternS, MessagePatternDHEE},
		},
	}
	rngI, rngR := new(RandomInc), new(RandomInc)
	*rngR = 1
	staticR, _ := cs.GenerateKeypair(rngR)
	retryAfterReject(c, "s before the first DH",
		Config{CipherSuite: cs, Random: rngI, Pattern: pattern, Initiator: true},
		Config{CipherSuite: cs, Random: rngR, Pattern: pattern, StaticKeypair: staticR},
		1, flipLastByte)
}

func (NoiseSuite) TestSetNonce(c *C) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngI,
		Pattern:     HandshakeNN,
		Initiator:   true,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngR,
		Pattern:     HandshakeNN,
		Initiator:   false,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	c.Assert(err, IsNil)
	c.Assert(res, HasLen, 0)

	c.Assert(csI0.Nonce(), Equals, uint64(0))
	c.Assert(csI1.Nonce(), Equals, uint64(0))
	c.Assert(csR0.Nonce(), Equals, uint64(0))
	c.Assert(csR1.Nonce(), Equals, uint64(0))

	const n = 1234
	clientMessage := []byte("msg1")
	csI0.SetNonce(n)
	msg, err = csI0.Encrypt(nil, nil, clientMessage)
	c.Assert(err, IsNil)
	// decrypt with incorrect nonce
	_, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, NotNil)
	// decrypt with correct nonce
	csR0.SetNonce(n)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(clientMessage), Equals, string(res))

	c.Assert(csI0.Nonce(), Equals, uint64(n+1))
	c.Assert(csI1.Nonce(), Equals, uint64(0))
	c.Assert(csR0.Nonce(), Equals, uint64(n+1))
	c.Assert(csR1.Nonce(), Equals, uint64(0))

	serverMessage := []byte("msg2")
	csR1.SetNonce(MaxNonce + 1)
	_, err = csR1.Encrypt(nil, nil, serverMessage)
	c.Assert(err, Equals, ErrMaxNonce)
}

func (NoiseSuite) TestRekey(c *C) {
	rng := new(RandomInc)

	clientStaticKeypair, _ := DH25519.GenerateKeypair(rng)
	clientConfig := Config{}
	clientConfig.CipherSuite = NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	clientConfig.Random = rng
	clientConfig.Pattern = HandshakeNN
	clientConfig.Initiator = true
	clientConfig.Prologue = []byte{0}
	clientConfig.StaticKeypair = clientStaticKeypair
	clientConfig.EphemeralKeypair, _ = DH25519.GenerateKeypair(rng)
	clientHs, _ := NewHandshakeState(clientConfig)

	serverStaticKeypair, _ := DH25519.GenerateKeypair(rng)
	serverConfig := Config{}
	serverConfig.CipherSuite = NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	serverConfig.Random = rng
	serverConfig.Pattern = HandshakeNN
	serverConfig.Initiator = false
	serverConfig.Prologue = []byte{0}
	serverConfig.StaticKeypair = serverStaticKeypair
	serverConfig.EphemeralKeypair, _ = DH25519.GenerateKeypair(rng)
	serverHs, _ := NewHandshakeState(serverConfig)

	clientHsMsg, _, _, _ := clientHs.WriteMessage(nil, nil)
	c.Assert(32, Equals, len(clientHsMsg))

	serverHsResult, _, _, err := serverHs.ReadMessage(nil, clientHsMsg)
	c.Assert(err, IsNil)
	c.Assert(0, Equals, len(serverHsResult))

	serverHsMsg, csR0, csR1, _ := serverHs.WriteMessage(nil, nil)
	c.Assert(48, Equals, len(serverHsMsg))

	clientHsResult, csI0, csI1, err := clientHs.ReadMessage(nil, serverHsMsg)
	c.Assert(err, IsNil)
	c.Assert(0, Equals, len(clientHsResult))

	clientMessage := []byte("hello")
	msg, err := csI0.Encrypt(nil, nil, clientMessage)
	c.Assert(err, IsNil)
	res, err := csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(clientMessage), Equals, string(res))

	oldK := csI0.k
	csI0.Rekey()
	c.Assert(oldK, Not(Equals), csI0.k)
	csR0.Rekey()

	clientMessage = []byte("hello again")
	msg, err = csI0.Encrypt(nil, nil, clientMessage)
	c.Assert(err, IsNil)
	res, err = csR0.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(clientMessage), Equals, string(res))

	serverMessage := []byte("bye")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(serverMessage), Equals, string(res))

	preNonce := csR1.Nonce()

	csR1.Rekey()
	csI1.Rekey()

	postNonce := csR1.Nonce()
	c.Assert(preNonce, Equals, postNonce)

	serverMessage = []byte("bye bye")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, IsNil)
	c.Assert(string(serverMessage), Equals, string(res))

	// only rekey one side, test for failure
	csR1.Rekey()
	serverMessage = []byte("bye again")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	c.Assert(err, IsNil)
	res, err = csI1.Decrypt(nil, nil, msg)
	c.Assert(err, NotNil)
	c.Assert(string(serverMessage), Not(Equals), string(res))

	// check nonce overflow handling
	csI1.n = math.MaxUint64
	msg, err = csI1.Encrypt(nil, nil, nil)
	c.Assert(err, Equals, ErrMaxNonce)
	c.Assert(msg, IsNil)
	msg, err = csI1.Decrypt(nil, nil, nil)
	c.Assert(err, Equals, ErrMaxNonce)
	c.Assert(msg, IsNil)
}
