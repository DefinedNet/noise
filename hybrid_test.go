package noise

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
)

// tagLen is the size of the AEAD tag that every CipherFunc in this package
// (AES-GCM and ChaCha20-Poly1305) adds to an encrypted token or payload.
const tagLen = 16

// handshakePayload is the payload runHandshake sends in handshake message i.
func handshakePayload(i int) []byte {
	return []byte(fmt.Sprintf("payload %d", i))
}

// hybridLens returns the lengths that make up hybrid handshake messages: the
// DH public key, the KEM public key, the KEM ciphertext, and p(i), the length
// of the payload runHandshake sends in message i.
func hybridLens(cs CipherSuite, kem KEMFunc) (dh, pk, ct int, p func(i int) int) {
	return cs.DHLen(), kem.PublicKeyLen(), kem.CiphertextLen(), func(i int) int { return len(handshakePayload(i)) }
}

// newHybridKeypair generates a static DH keypair from the cipher suite and a
// static KEM keypair from kem, the two halves of a shybrid key. Both are
// provided to Config separately.
func newHybridKeypair(t *testing.T, cs CipherSuite, kem KEMFunc) (DHKey, KEMKey) {
	t.Helper()
	dh, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kem.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	return dh, k
}

// testHybridHandshake runs pattern to completion with fresh hybrid static keys
// on both sides, checks that each side sees the other's DH and KEM static
// keys, and returns the length of each handshake message.
func testHybridHandshake(t *testing.T, pattern HandshakePattern, cs CipherSuite, kem KEMFunc) []int {
	t.Helper()

	dhI, kemI := newHybridKeypair(t, cs, kem)
	dhR, kemR := newHybridKeypair(t, cs, kem)

	sizes, hsI, hsR := runHandshake(t, Config{
		CipherSuite:      cs,
		Pattern:          pattern,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          kem,
		StaticKEMKeypair: kemI,
	}, Config{
		CipherSuite:      cs,
		Pattern:          pattern,
		Initiator:        false,
		StaticKeypair:    dhR,
		KEMFunc:          kem,
		StaticKEMKeypair: kemR,
	})

	// PeerStatic returns the DH key followed by the KEM key for a shybrid.
	expectedR := append(dhR.Public, kemR.Public...)
	if !bytes.Equal(hsI.PeerStatic(), expectedR) {
		t.Fatal("Initiator has wrong peer static key")
	}
	expectedI := append(dhI.Public, kemI.Public...)
	if !bytes.Equal(hsR.PeerStatic(), expectedI) {
		t.Fatal("Responder has wrong peer static key")
	}
	return sizes
}

// runHandshake runs the handshake described by cfgI and cfgR to completion
// with handshakePayload(i) in message i, checks the payloads and the
// transport keys in both directions, and returns the length of each handshake
// message and both handshake states.
func runHandshake(t *testing.T, cfgI, cfgR Config) ([]int, *HandshakeState, *HandshakeState) {
	t.Helper()

	hsI, err := NewHandshakeState(cfgI)
	if err != nil {
		t.Fatal(err)
	}
	hsR, err := NewHandshakeState(cfgR)
	if err != nil {
		t.Fatal(err)
	}

	var (
		cs1i, cs2i, cs1r, cs2r *CipherState
		msg, out               []byte
		sizes                  []int
	)

	for i, mp := range cfgI.Pattern.Messages {
		payload := handshakePayload(i)

		if i%2 == 0 {
			msg, cs1i, cs2i, err = hsI.WriteMessage(nil, payload)
			if err != nil {
				t.Fatalf("WriteMessage %d (initiator): %v", i, err)
			}
			t.Logf("Message %d (%d tokens): %d bytes", i+1, len(mp), len(msg))

			out, cs1r, cs2r, err = hsR.ReadMessage(nil, msg)
			if err != nil {
				t.Fatalf("ReadMessage %d (responder): %v", i, err)
			}
		} else {
			msg, cs1r, cs2r, err = hsR.WriteMessage(nil, payload)
			if err != nil {
				t.Fatalf("WriteMessage %d (responder): %v", i, err)
			}
			t.Logf("Message %d (%d tokens): %d bytes", i+1, len(mp), len(msg))

			out, cs1i, cs2i, err = hsI.ReadMessage(nil, msg)
			if err != nil {
				t.Fatalf("ReadMessage %d (initiator): %v", i, err)
			}
		}

		if !bytes.Equal(out, payload) {
			t.Fatalf("Payload %d mismatch: got %q, want %q", i, out, payload)
		}
		sizes = append(sizes, len(msg))
	}

	if cs1i == nil || cs2i == nil || cs1r == nil || cs2r == nil {
		t.Fatal("Expected cipher states after handshake completion")
	}

	// Verify bidirectional transport with multiple messages
	for i := 0; i < 10; i++ {
		testMsg := []byte(fmt.Sprintf("i->r message %d", i))
		ct, err := cs1i.Encrypt(nil, nil, testMsg)
		if err != nil {
			t.Fatalf("Encrypt i->r %d: %v", i, err)
		}
		pt, err := cs1r.Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatalf("Decrypt i->r %d: %v", i, err)
		}
		if !bytes.Equal(pt, testMsg) {
			t.Fatalf("Decrypted message mismatch i->r %d", i)
		}
	}

	for i := 0; i < 10; i++ {
		testMsg := []byte(fmt.Sprintf("r->i message %d", i))
		ct, err := cs2r.Encrypt(nil, nil, testMsg)
		if err != nil {
			t.Fatalf("Encrypt r->i %d: %v", i, err)
		}
		pt, err := cs2i.Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatalf("Decrypt r->i %d: %v", i, err)
		}
		if !bytes.Equal(pt, testMsg) {
			t.Fatalf("Decrypted message mismatch r->i %d", i)
		}
	}
	return sizes, hsI, hsR
}

func assertSizes(t *testing.T, got, want []int) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("message %d: got %d bytes, want %d", i+1, got[i], want[i])
		}
	}
}

func TestHandshakeHybridIX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	sizes := testHybridHandshake(t, HandshakeHybridIX, cs, KEMMLKEM768)

	// The responder's e is plain, so it carries only the DH key.
	dh, pk, ct, p := hybridLens(cs, KEMMLKEM768)
	assertSizes(t, sizes, []int{
		(dh + pk) + (dh + pk) + p(0),                                   // ehybrid, shybrid (no key yet), payload
		ct + (ct + tagLen) + dh + (dh + pk + tagLen) + (p(1) + tagLen), // ekem, skem, e, shybrid, payload
		(ct + tagLen) + (p(2) + tagLen),                                // skem, payload
	})
}

// wantHybridXXSizes returns the expected message sizes of a HandshakeHybridXX
// run by testHybridHandshake.
func wantHybridXXSizes(cs CipherSuite, kem KEMFunc) []int {
	// The responder's e is plain, so it carries only the DH key.
	dh, pk, ct, p := hybridLens(cs, kem)
	return []int{
		(dh + pk) + p(0), // ehybrid, payload
		ct + dh + (dh + pk + tagLen) + (p(1) + tagLen),       // ekem, e, shybrid, payload
		(ct + tagLen) + (dh + pk + tagLen) + (p(2) + tagLen), // skem, shybrid, payload
		(ct + tagLen) + (p(3) + tagLen),                      // skem, payload
	}
}

func TestHandshakeHybridXX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	sizes := testHybridHandshake(t, HandshakeHybridXX, cs, KEMMLKEM768)
	assertSizes(t, sizes, wantHybridXXSizes(cs, KEMMLKEM768))
}

func TestHandshakeHybridXX_ChaChaPoly(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s)
	sizes := testHybridHandshake(t, HandshakeHybridXX, cs, KEMMLKEM768)
	assertSizes(t, sizes, wantHybridXXSizes(cs, KEMMLKEM768))
}

func TestHandshakeHybridXX_TamperedCiphertext(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, kemI := newHybridKeypair(t, cs, KEMMLKEM768)
	dhR, kemR := newHybridKeypair(t, cs, KEMMLKEM768)

	hsI, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridXX,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemI,
	})
	if err != nil {
		t.Fatal(err)
	}

	hsR, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridXX,
		Initiator:        false,
		StaticKeypair:    dhR,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemR,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Complete the handshake
	var cs1i, cs1r *CipherState
	var msg []byte

	for i := range HandshakeHybridXX.Messages {
		if i%2 == 0 {
			msg, cs1i, _, err = hsI.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, cs1r, _, err = hsR.ReadMessage(nil, msg)
		} else {
			msg, cs1r, _, err = hsR.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, cs1i, _, err = hsI.ReadMessage(nil, msg)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	// Encrypt then tamper
	ct, err := cs1i.Encrypt(nil, nil, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := make([]byte, len(ct))
	copy(tampered, ct)
	tampered[len(tampered)/2] ^= 0xff

	_, err = cs1r.Decrypt(nil, nil, tampered)
	if err == nil {
		t.Fatal("Expected error when decrypting tampered ciphertext")
	}
}

func TestHandshakeHybridXX_WrongStaticKey(t *testing.T) {
	// A "wrong" static key doesn't cause handshake or transport failure — both
	// sides agree on all shared secrets. Authentication is the application's
	// responsibility: check PeerStatic() against expected values.
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, kemI := newHybridKeypair(t, cs, KEMMLKEM768)
	_, _ = newHybridKeypair(t, cs, KEMMLKEM768) // real responder keys (unused)
	dhWrong, kemWrong := newHybridKeypair(t, cs, KEMMLKEM768)

	hsI, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridXX,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemI,
	})
	if err != nil {
		t.Fatal(err)
	}

	hsR, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridXX,
		Initiator:        false,
		StaticKeypair:    dhWrong,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemWrong,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Complete the handshake
	var cs1i, cs2i, cs1r, cs2r *CipherState
	var msg []byte

	for i := range HandshakeHybridXX.Messages {
		if i%2 == 0 {
			msg, cs1i, cs2i, err = hsI.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, cs1r, cs2r, err = hsR.ReadMessage(nil, msg)
		} else {
			msg, cs1r, cs2r, err = hsR.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, cs1i, cs2i, err = hsI.ReadMessage(nil, msg)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	// Transport works in both directions
	ct, err := cs1i.Encrypt(nil, nil, []byte("i->r"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := cs1r.Decrypt(nil, nil, ct)
	if err != nil {
		t.Fatal("i->r transport should work:", err)
	}
	if !bytes.Equal(pt, []byte("i->r")) {
		t.Fatal("Decrypted message mismatch i->r")
	}

	ct, err = cs2r.Encrypt(nil, nil, []byte("r->i"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err = cs2i.Decrypt(nil, nil, ct)
	if err != nil {
		t.Fatal("r->i transport should work:", err)
	}
	if !bytes.Equal(pt, []byte("r->i")) {
		t.Fatal("Decrypted message mismatch r->i")
	}

	// Application must verify identity
	expectedWrong := append(dhWrong.Public, kemWrong.Public...)
	if !bytes.Equal(hsI.PeerStatic(), expectedWrong) {
		t.Fatal("Initiator should see wrong static key")
	}
}

func TestHandshakeHybridIX_TamperedStaticKey(t *testing.T) {
	// In hybrid IX, the initiator sends ehybrid and shybrid in cleartext in
	// message 1. Tampering with the KEM half of its static key causes an skem
	// shared secret mismatch and handshake failure.
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, kemI := newHybridKeypair(t, cs, KEMMLKEM768)
	dhR, kemR := newHybridKeypair(t, cs, KEMMLKEM768)

	hsI, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridIX,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemI,
	})
	if err != nil {
		t.Fatal(err)
	}

	hsR, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeHybridIX,
		Initiator:        false,
		StaticKeypair:    dhR,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemR,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Message 1: -> ehybrid, shybrid (both cleartext)
	msg1, _, _, err := hsI.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the KEM portion of the static key in message 1.
	// Layout: ehybrid (DHLen + KEMPubLen) || shybrid (DHLen + KEMPubLen) || payload
	dhLen := cs.DHLen()
	kemPubLen := KEMMLKEM768.PublicKeyLen()
	compositeLen := dhLen + kemPubLen

	// Replace the KEM portion of s with a different key
	attackerKEM, err := KEMMLKEM768.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	// shybrid starts at offset compositeLen (after ehybrid), its KEM part at compositeLen + dhLen
	copy(msg1[compositeLen+dhLen:compositeLen+dhLen+kemPubLen], attackerKEM.Public)

	// Responder reads tampered message 1 — succeeds (no auth yet)
	_, _, _, err = hsR.ReadMessage(nil, msg1)
	if err != nil {
		t.Fatal("ReadMessage 1 should succeed:", err)
	}

	// Message 2: <- ekem, skem, e, ee, se, shybrid, es
	// skem encapsulates to the tampered KEM key — initiator can't decapsulate
	msg2, _, _, err := hsR.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, _, _, err = hsI.ReadMessage(nil, msg2)
	if err == nil {
		t.Fatal("Expected error: tampered KEM static key should cause skem mismatch")
	}
}

func TestHybridWithoutKEMFunc(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, _ := cs.GenerateKeypair(nil)

	// Using a hybrid pattern without KEMFunc should fail at construction time.
	_, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       HandshakeHybridXX,
		Initiator:     true,
		StaticKeypair: dhI,
	})
	if err == nil {
		t.Fatal("Expected error when using hybrid pattern without KEMFunc")
	}
}

func TestHybridWithoutStaticKEMKeypair(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, _ := cs.GenerateKeypair(nil)

	// Using a hybrid pattern with KEMFunc but no StaticKEMKeypair should fail
	// at construction time since the initiator sends shybrid.
	_, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       HandshakeHybridXX,
		Initiator:     true,
		StaticKeypair: dhI,
		KEMFunc:       KEMMLKEM768,
		// StaticKEMKeypair intentionally omitted
	})
	if err == nil {
		t.Fatal("Expected error when using hybrid pattern without StaticKEMKeypair")
	}
}

func TestKEMFuncWithClassicalPattern(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	dhI, _ := cs.GenerateKeypair(nil)
	kemI, _ := KEMMLKEM768.GenerateKeypair(nil)

	// Using KEMFunc with a classical pattern (no ehybrid/shybrid/ekem/skem
	// tokens) should fail.
	_, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          HandshakeXX,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemI,
	})
	if err == nil {
		t.Fatal("Expected error when using KEMFunc with classical pattern")
	}
}

func TestHybridEphemeralPreMessageRejected(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	msgs := [][]MessagePattern{
		{MessagePatternEHybrid},
		{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE},
	}
	eh := []MessagePattern{MessagePatternEHybrid}
	for _, tc := range []struct {
		name      string
		init, rsp []MessagePattern
	}{
		{"initiator", eh, nil},
		{"responder", nil, eh},
	} {
		for _, initiator := range []bool{true, false} {
			_, err := NewHandshakeState(Config{
				CipherSuite: cs,
				Pattern: HandshakePattern{Name: "hybridpre", Messages: msgs,
					InitiatorPreMessages: tc.init, ResponderPreMessages: tc.rsp},
				Initiator: initiator,
				KEMFunc:   KEMMLKEM768,
			})
			if err == nil || !strings.Contains(err.Error(), "ehybrid pre-messages are not supported") {
				t.Errorf("%s pre-message ehybrid, initiator=%v: got %v, want ehybrid pre-message error", tc.name, initiator, err)
			}
		}
	}

	// The same pattern without the pre-message is accepted, and so is a plain
	// e pre-message, which carries only a DH key. The responder then must not
	// send another e.
	msgsPreE := [][]MessagePattern{
		{MessagePatternEHybrid},
		{MessagePatternEKEM, MessagePatternDHEE},
	}
	for _, tc := range []struct {
		rsp  []MessagePattern
		msgs [][]MessagePattern
	}{{nil, msgs}, {[]MessagePattern{MessagePatternE}, msgsPreE}} {
		rsp := tc.rsp
		if _, err := NewHandshakeState(Config{
			CipherSuite: cs,
			Pattern:     HandshakePattern{Name: "hybridpre", Messages: tc.msgs, ResponderPreMessages: rsp},
			Initiator:   true,
			KEMFunc:     KEMMLKEM768,
		}); err != nil {
			t.Errorf("responder pre-messages %v: %v", rsp, err)
		}
	}
}

// hybridNKTest is an NK-style hybrid pattern: the responder's hybrid static
// key is known in advance, and the initiator has no static key at all.
var hybridNKTest = HandshakePattern{
	Name:                 "NKhybridtest",
	ResponderPreMessages: []MessagePattern{MessagePatternSHybrid},
	Messages: [][]MessagePattern{
		{MessagePatternEHybrid, MessagePatternDHES, MessagePatternSKEM},
		{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE},
	},
}

func TestHybridPatternValidation(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	dh, kem := newHybridKeypair(t, cs, KEMMLKEM768)
	const (
		E    = MessagePatternE
		S    = MessagePatternS
		EH   = MessagePatternEHybrid
		SH   = MessagePatternSHybrid
		EKEM = MessagePatternEKEM
		SKEM = MessagePatternSKEM
		ee   = MessagePatternDHEE
		es   = MessagePatternDHES
		se   = MessagePatternDHSE
	)
	both, initiatorOnly, responderOnly := []bool{true, false}, []bool{true}, []bool{false}
	for _, tc := range []struct {
		name       string
		pattern    HandshakePattern
		initiators []bool        // sides to construct
		mod        func(*Config) // removes a field from a fully keyed config
		wantErr    string
	}{
		{
			name:       "ekem without peer ehybrid",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{E}, {EKEM, E, ee}}},
			initiators: both,
			wantErr:    "ekem in message 2 has no earlier ehybrid from the peer",
		},
		{
			name:       "ekem in first message",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{EH, EKEM}, {E, ee}}},
			initiators: both,
			wantErr:    "ekem in message 1 has no earlier ehybrid from the peer",
		},
		{
			name:       "ekem to own ehybrid",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{EH}, {E, ee}, {EKEM}}},
			initiators: both,
			wantErr:    "ekem in message 3 has no earlier ehybrid from the peer",
		},
		{
			name:       "ekem before peer ehybrid",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{E}, {EKEM, E, ee}, {EH}}},
			initiators: both,
			wantErr:    "ekem in message 2 has no earlier ehybrid from the peer",
		},
		{
			name:       "skem to plain s",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{EH, S}, {EKEM, SKEM, E, ee, se}}},
			initiators: both,
			wantErr:    "skem in message 2 has no earlier shybrid from the peer",
		},
		{
			name:       "skem to own shybrid",
			pattern:    HandshakePattern{Messages: [][]MessagePattern{{EH, SH}, {EKEM, E, ee}, {SKEM}}},
			initiators: both,
			wantErr:    "skem in message 3 has no earlier shybrid from the peer",
		},
		{
			name: "skem to plain s pre-message",
			pattern: HandshakePattern{ResponderPreMessages: []MessagePattern{S},
				Messages: [][]MessagePattern{{EH, es, SKEM}, {EKEM, E, ee}}},
			initiators: both,
			wantErr:    "skem in message 1 has no earlier shybrid from the peer",
		},
		{
			name: "skem to own shybrid pre-message",
			pattern: HandshakePattern{InitiatorPreMessages: []MessagePattern{SH},
				Messages: [][]MessagePattern{{EH, SKEM}, {EKEM, E, ee}}},
			initiators: both,
			wantErr:    "skem in message 1 has no earlier shybrid from the peer",
		},
		{
			name:       "shybrid sender without StaticKEMKeypair",
			pattern:    HandshakeHybridXX,
			initiators: both,
			mod:        func(c *Config) { c.StaticKEMKeypair = KEMKey{} },
			wantErr:    "no StaticKEMKeypair configured",
		},
		{
			name:       "shybrid pre-message owner without StaticKEMKeypair",
			pattern:    hybridNKTest,
			initiators: responderOnly,
			mod:        func(c *Config) { c.StaticKEMKeypair = KEMKey{} },
			wantErr:    "no StaticKEMKeypair configured",
		},
		{
			name:       "shybrid pre-message receiver without PeerStaticKEM",
			pattern:    hybridNKTest,
			initiators: initiatorOnly,
			mod:        func(c *Config) { c.PeerStaticKEM = nil },
			wantErr:    "no PeerStaticKEM configured",
		},
		{
			name:       "shybrid pre-message receiver with empty PeerStatic",
			pattern:    hybridNKTest,
			initiators: initiatorOnly,
			mod:        func(c *Config) { c.PeerStatic = nil },
			wantErr:    "needs a 32 byte PeerStatic and a 1184 byte PeerStaticKEM",
		},
		{
			name:       "PeerStaticKEM without a shybrid pre-message",
			pattern:    HandshakeHybridXX,
			initiators: both,
			mod:        func(c *Config) { c.PeerStaticKEM = kem.Public },
			wantErr:    "PeerStaticKEM configured but the peer's pre-messages contain no shybrid",
		},
		{
			name:       "PeerStaticKEM in a classical handshake",
			pattern:    HandshakeXX,
			initiators: both,
			mod: func(c *Config) {
				c.KEMFunc, c.StaticKEMKeypair, c.PeerStaticKEM = nil, KEMKey{}, kem.Public
			},
			wantErr: "PeerStaticKEM configured but the peer's pre-messages contain no shybrid",
		},
		{
			name: "s and shybrid from one side",
			pattern: HandshakePattern{Messages: [][]MessagePattern{
				{EH, S}, {EKEM, E, ee}, {SH}}},
			initiators: both,
			wantErr:    "the initiator sends more than one s or shybrid",
		},
		{
			name: "two ephemerals from one side",
			pattern: HandshakePattern{Messages: [][]MessagePattern{
				{EH}, {EKEM, E, ee}, {E}}},
			initiators: both,
			wantErr:    "the initiator sends more than one e or ehybrid",
		},
		{
			name:       "StaticKEMKeypair without a private key",
			pattern:    HandshakeHybridIX,
			initiators: both,
			mod:        func(c *Config) { c.StaticKEMKeypair = KEMKey{Public: kem.Public} },
			wantErr:    "StaticKEMKeypair has no private key",
		},
		{
			name:       "short StaticKEMKeypair.Public",
			pattern:    HandshakeHybridIX,
			initiators: both,
			mod:        func(c *Config) { c.StaticKEMKeypair = KEMKey{Private: kem.Private, Public: kem.Public[:100]} },
			wantErr:    "shybrid needs a 1184 byte StaticKEMKeypair.Public, got 100",
		},
		{
			name:       "short StaticKeypair.Public",
			pattern:    HandshakeHybridIX,
			initiators: both,
			mod:        func(c *Config) { c.StaticKeypair = DHKey{Private: dh.Private, Public: dh.Public[:31]} },
			wantErr:    "shybrid needs a 32 byte StaticKeypair.Public, got 31",
		},
		{
			name: "shybrid pre-message without KEMFunc",
			pattern: HandshakePattern{ResponderPreMessages: []MessagePattern{SH},
				Messages: [][]MessagePattern{{E, es}, {E, ee}}},
			initiators: both,
			mod:        func(c *Config) { c.KEMFunc = nil },
			wantErr:    "no KEMFunc configured",
		},
	} {
		for _, initiator := range tc.initiators {
			c := Config{
				CipherSuite:      cs,
				Pattern:          tc.pattern,
				Initiator:        initiator,
				StaticKeypair:    dh,
				PeerStatic:       dh.Public,
				KEMFunc:          KEMMLKEM768,
				StaticKEMKeypair: kem,
				PeerStaticKEM:    kem.Public,
			}
			c.Pattern.Name = "validationtest"
			// PeerStaticKEM is only allowed next to a shybrid pre-message
			// from the peer.
			peerPre := tc.pattern.ResponderPreMessages
			if !initiator {
				peerPre = tc.pattern.InitiatorPreMessages
			}
			hasPeerSH := false
			for _, tok := range peerPre {
				hasPeerSH = hasPeerSH || tok == SH
			}
			if !hasPeerSH {
				c.PeerStaticKEM = nil
			}
			if tc.mod != nil {
				tc.mod(&c)
			}
			_, err := NewHandshakeState(c)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s, initiator=%v: got %v, want %q", tc.name, initiator, err, tc.wantErr)
			}
		}
	}
}

func TestHandshakeHybridNKStyle(t *testing.T) {
	// The responder's hybrid static key is a shybrid pre-message. The
	// initiator authenticates it with skem and needs no static keys of its
	// own, DH or KEM.
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	dhR, kemR := newHybridKeypair(t, cs, KEMMLKEM768)
	sizes, hsI, hsR := runHandshake(t, Config{
		CipherSuite:   cs,
		Pattern:       hybridNKTest,
		Initiator:     true,
		KEMFunc:       KEMMLKEM768,
		PeerStatic:    dhR.Public,
		PeerStaticKEM: kemR.Public,
	}, Config{
		CipherSuite:      cs,
		Pattern:          hybridNKTest,
		Initiator:        false,
		StaticKeypair:    dhR,
		KEMFunc:          KEMMLKEM768,
		StaticKEMKeypair: kemR,
	})

	dh, pk, ct, p := hybridLens(cs, KEMMLKEM768)
	assertSizes(t, sizes, []int{
		(dh + pk) + (ct + tagLen) + (p(0) + tagLen), // ehybrid, skem (es set a key), payload
		ct + dh + (p(1) + tagLen),                   // ekem, e, payload
	})
	if !bytes.Equal(hsI.PeerStatic(), append(dhR.Public, kemR.Public...)) {
		t.Error("Initiator has wrong peer static key")
	}
	if len(hsR.PeerStatic()) != 0 {
		t.Error("Responder should have no peer static key")
	}
}

func TestHandshakeHybridXXEphemeralOnly(t *testing.T) {
	// PQ forward secrecy only: the ephemerals are hybrid, the static keys are
	// plain s, so neither side needs a StaticKEMKeypair.
	pattern := HandshakePattern{
		Name: "XXhybridephtest",
		Messages: [][]MessagePattern{
			{MessagePatternEHybrid},
			{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE, MessagePatternS, MessagePatternDHES},
			{MessagePatternS, MessagePatternDHSE},
		},
	}
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	dhI, _ := cs.GenerateKeypair(nil)
	dhR, _ := cs.GenerateKeypair(nil)
	sizes, hsI, hsR := runHandshake(t, Config{
		CipherSuite:   cs,
		Pattern:       pattern,
		Initiator:     true,
		StaticKeypair: dhI,
		KEMFunc:       KEMMLKEM768,
	}, Config{
		CipherSuite:   cs,
		Pattern:       pattern,
		Initiator:     false,
		StaticKeypair: dhR,
		KEMFunc:       KEMMLKEM768,
	})

	dh, pk, ct, p := hybridLens(cs, KEMMLKEM768)
	assertSizes(t, sizes, []int{
		(dh + pk) + p(0), // ehybrid, payload
		ct + dh + (dh + tagLen) + (p(1) + tagLen), // ekem, e, s, payload
		(dh + tagLen) + (p(2) + tagLen),           // s, payload
	})
	if !bytes.Equal(hsI.PeerStatic(), dhR.Public) {
		t.Error("Initiator has wrong peer static key")
	}
	if !bytes.Equal(hsR.PeerStatic(), dhI.Public) {
		t.Error("Responder has wrong peer static key")
	}
}

func TestHandshakeHybridUnusedKEMKey(t *testing.T) {
	// The responder's ehybrid KEM key is never encapsulated to. That is
	// wasteful but allowed.
	pattern := HandshakePattern{
		Name: "NNhybridunusedtest",
		Messages: [][]MessagePattern{
			{MessagePatternEHybrid},
			{MessagePatternEHybrid, MessagePatternEKEM, MessagePatternDHEE},
		},
	}
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	sizes, _, _ := runHandshake(t, Config{
		CipherSuite: cs,
		Pattern:     pattern,
		Initiator:   true,
		KEMFunc:     KEMMLKEM768,
	}, Config{
		CipherSuite: cs,
		Pattern:     pattern,
		Initiator:   false,
		KEMFunc:     KEMMLKEM768,
	})

	dh, pk, ct, p := hybridLens(cs, KEMMLKEM768)
	assertSizes(t, sizes, []int{
		(dh + pk) + p(0),                 // ehybrid, payload
		(dh + pk) + ct + (p(1) + tagLen), // ehybrid, ekem, payload
	})
}

func TestMLKEM768Roundtrip(t *testing.T) {
	kp, err := KEMMLKEM768.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(kp.Public) != KEMMLKEM768.PublicKeyLen() {
		t.Fatalf("Public key length: got %d, want %d", len(kp.Public), KEMMLKEM768.PublicKeyLen())
	}

	ct, ss1, err := KEMMLKEM768.Encapsulate(kp.Public)
	if err != nil {
		t.Fatal(err)
	}

	if len(ct) != KEMMLKEM768.CiphertextLen() {
		t.Fatalf("Ciphertext length: got %d, want %d", len(ct), KEMMLKEM768.CiphertextLen())
	}

	if len(ss1) != 32 {
		t.Fatalf("Shared secret length: got %d, want 32", len(ss1))
	}

	ss2, err := KEMMLKEM768.Decapsulate(kp.Private, ct)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(ss1, ss2) {
		t.Fatal("Shared secrets do not match")
	}
}

func TestMLKEM768InvalidInputs(t *testing.T) {
	kp, err := KEMMLKEM768.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong public key length
	_, _, err = KEMMLKEM768.Encapsulate([]byte("too short"))
	if err == nil {
		t.Fatal("Expected error for invalid public key length")
	}

	// Wrong ciphertext length
	_, err = KEMMLKEM768.Decapsulate(kp.Private, []byte("too short"))
	if err == nil {
		t.Fatal("Expected error for invalid ciphertext length")
	}

	// Corrupted ciphertext — ML-KEM uses implicit rejection, producing
	// a different shared secret rather than an error
	ct, ss1, err := KEMMLKEM768.Encapsulate(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := make([]byte, len(ct))
	copy(corrupted, ct)
	if _, err := rand.Read(corrupted); err != nil {
		t.Fatal(err)
	}

	ss2, err := KEMMLKEM768.Decapsulate(kp.Private, corrupted)
	if err != nil {
		// Some implementations may error, which is fine
		return
	}
	if bytes.Equal(ss1, ss2) {
		t.Fatal("Corrupted ciphertext should produce different shared secret")
	}
}

// TestHybridRetryAfterReject delivers a corrupted copy of one hybrid handshake
// message, then the genuine one, which must complete the handshake. Each case
// rejects the message after the reader has already mixed part of it: a KEM
// token, a decrypted skem or shybrid, or a DH. Right after the rejection it
// also checks the state a retry would overwrite anyway, such as rke and rks.
func TestHybridRetryAfterReject(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	dh, pk, ct, _ := hybridLens(cs, KEMMLKEM768)
	truncate := func(n int) func([]byte) []byte { return func(m []byte) []byte { return bytes.Clone(m[:n]) } }
	flip := func(i int) func([]byte) []byte {
		return func(m []byte) []byte { m = bytes.Clone(m); m[i] ^= 1; return m }
	}
	flipLast := func(m []byte) []byte { return flip(len(m) - 1)(m) }
	zero := func(from, n int) func([]byte) []byte {
		return func(m []byte) []byte { m = bytes.Clone(m); clear(m[from : from+n]); return m }
	}
	// IXhybrid message 2 is ekem, skem, e, ee, se, shybrid, es, payload.
	ixSkem, ixE := ct, ct+ct+tagLen
	ixS := ixE + dh
	for _, tc := range []struct {
		name    string
		pattern HandshakePattern
		msg     int // index of the corrupted message
		corrupt func([]byte) []byte
	}{
		{"IXhybrid msg 1 cut after ehybrid", HandshakeHybridIX, 0, truncate(dh + pk)},
		{"IXhybrid msg 2 cut after ekem", HandshakeHybridIX, 1, truncate(ixSkem)},
		{"IXhybrid msg 2 ekem flipped", HandshakeHybridIX, 1, flip(1)},
		{"IXhybrid msg 2 cut after skem", HandshakeHybridIX, 1, truncate(ixE)},
		{"IXhybrid msg 2 zero e", HandshakeHybridIX, 1, zero(ixE, dh)},
		{"IXhybrid msg 2 shybrid flipped", HandshakeHybridIX, 1, flip(ixS + 1)},
		{"IXhybrid msg 2 payload flipped", HandshakeHybridIX, 1, flipLast},
		{"IXhybrid msg 3 skem flipped", HandshakeHybridIX, 2, flip(1)},
		{"IXhybrid msg 3 payload flipped", HandshakeHybridIX, 2, flipLast},
		{"XXhybrid msg 3 shybrid flipped", HandshakeHybridXX, 2, flip(ct + tagLen + 2)},
		{"XXhybrid msg 3 payload flipped", HandshakeHybridXX, 2, flipLast},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := func(initiator bool) Config {
				c := Config{CipherSuite: cs, Pattern: tc.pattern, Initiator: initiator, KEMFunc: KEMMLKEM768}
				c.StaticKeypair, c.StaticKEMKeypair = newHybridKeypair(t, cs, KEMMLKEM768)
				return c
			}
			hsI, err := NewHandshakeState(cfg(true))
			if err != nil {
				t.Fatal(err)
			}
			hsR, err := NewHandshakeState(cfg(false))
			if err != nil {
				t.Fatal(err)
			}
			var csW, csR *CipherState
			for i := range tc.pattern.Messages {
				w, r := hsI, hsR
				if i%2 == 1 {
					w, r = hsR, hsI
				}
				msg, cw, _, err := w.WriteMessage(nil, handshakePayload(i))
				if err != nil {
					t.Fatalf("WriteMessage %d: %v", i, err)
				}
				if i == tc.msg {
					h := bytes.Clone(r.ChannelBinding())
					key, n, hasK := r.ss.k, r.ss.n, r.ss.hasK
					rs, rke, rks := bytes.Clone(r.rs), bytes.Clone(r.rke), bytes.Clone(r.rks)
					if _, _, _, err := r.ReadMessage(nil, tc.corrupt(msg)); err == nil {
						t.Fatalf("corrupted message %d accepted", i)
					}
					switch {
					case !bytes.Equal(r.ChannelBinding(), h):
						t.Fatal("handshake hash changed by a rejected message")
					case r.ss.k != key || r.ss.n != n || r.ss.hasK != hasK:
						t.Fatal("cipher state changed by a rejected message")
					case !bytes.Equal(r.rs, rs) || !bytes.Equal(r.rke, rke) || !bytes.Equal(r.rks, rks):
						t.Fatal("peer keys changed by a rejected message")
					}
				}
				out, cr, _, err := r.ReadMessage(nil, msg)
				if err != nil {
					t.Fatalf("ReadMessage %d: %v", i, err)
				}
				if !bytes.Equal(out, handshakePayload(i)) {
					t.Fatalf("payload %d mismatch", i)
				}
				csW, csR = cw, cr
			}
			ct, err := csW.Encrypt(nil, nil, []byte("transport"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := csR.Decrypt(nil, nil, ct); err != nil {
				t.Fatal("transport keys differ:", err)
			}
		})
	}
}
