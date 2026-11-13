package noise

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
)

// newHybridKeypair generates a composite DH+KEM keypair for hybrid handshakes.
// The static DH keypair is generated from the cipher suite, and the static KEM
// keypair is generated from the KEMFunc. Both are provided to Config separately.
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

// testHybridHandshake runs pattern to completion with a payload of
// "payload <i>" in message i, checks the transport keys and peer static keys,
// and returns the length of each handshake message.
func testHybridHandshake(t *testing.T, pattern HandshakePattern, cs CipherSuite, kem KEMFunc) []int {
	t.Helper()

	dhI, kemI := newHybridKeypair(t, cs, kem)
	dhR, kemR := newHybridKeypair(t, cs, kem)

	hsI, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          pattern,
		Initiator:        true,
		StaticKeypair:    dhI,
		KEMFunc:          kem,
		StaticKEMKeypair: kemI,
	})
	if err != nil {
		t.Fatal(err)
	}

	hsR, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          pattern,
		Initiator:        false,
		StaticKeypair:    dhR,
		KEMFunc:          kem,
		StaticKEMKeypair: kemR,
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		cs1i, cs2i, cs1r, cs2r *CipherState
		msg, out               []byte
		sizes                  []int
	)

	for i, mp := range pattern.Messages {
		payload := []byte(fmt.Sprintf("payload %d", i))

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

	// Verify peer static keys — PeerStatic returns composite (DH + KEM) in hybrid mode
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

	// The responder's e follows its ekem, so it carries only the DH key.
	dh, pk, ct, tag, p := cs.DHLen(), KEMMLKEM768.PublicKeyLen(), KEMMLKEM768.CiphertextLen(), 16, len("payload 0")
	assertSizes(t, sizes, []int{
		(dh + pk) + (dh + pk) + p,                          // e, s (no key yet), payload
		ct + (ct + tag) + dh + (dh + pk + tag) + (p + tag), // ekem, skem, e, s, payload
		(ct + tag) + (p + tag),                             // skem, payload
	})
}

func TestHandshakeHybridXX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	sizes := testHybridHandshake(t, HandshakeHybridXX, cs, KEMMLKEM768)

	// The responder's e follows its ekem, so it carries only the DH key.
	dh, pk, ct, tag, p := cs.DHLen(), KEMMLKEM768.PublicKeyLen(), KEMMLKEM768.CiphertextLen(), 16, len("payload 0")
	assertSizes(t, sizes, []int{
		(dh + pk) + p,                            // e, payload
		ct + dh + (dh + pk + tag) + (p + tag),    // ekem, e, s, payload
		(ct + tag) + (dh + pk + tag) + (p + tag), // skem, s, payload
		(ct + tag) + (p + tag),                   // skem, payload
	})
}

func TestHandshakeHybridXX_ChaChaPoly(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s)
	testHybridHandshake(t, HandshakeHybridXX, cs, KEMMLKEM768)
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
	// In hybrid IX, the initiator sends e and s (composite keys) in cleartext
	// in message 1. Tampering with the static key causes skem shared secret
	// mismatch and handshake failure.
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

	// Message 1: -> e, s (both composite, both cleartext)
	msg1, _, _, err := hsI.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the KEM portion of the static key in message 1.
	// Layout: e (DHLen + KEMPubLen) || s (DHLen + KEMPubLen) || payload
	dhLen := cs.DHLen()
	kemPubLen := KEMMLKEM768.PublicKeyLen()
	compositeLen := dhLen + kemPubLen

	// Replace the KEM portion of s with a different key
	attackerKEM, err := KEMMLKEM768.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	// s starts at offset compositeLen (after e), KEM portion starts at compositeLen + dhLen
	copy(msg1[compositeLen+dhLen:compositeLen+dhLen+kemPubLen], attackerKEM.Public)

	// Responder reads tampered message 1 — succeeds (no auth yet)
	_, _, _, err = hsR.ReadMessage(nil, msg1)
	if err != nil {
		t.Fatal("ReadMessage 1 should succeed:", err)
	}

	// Message 2: <- ekem, skem, e, ee, se, s, es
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
	// at construction time since the pattern contains skem tokens.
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

	// Using KEMFunc with a classical pattern (no ekem/skem tokens) should fail.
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
		{MessagePatternE},
		{MessagePatternEKEM, MessagePatternE, MessagePatternDHEE},
	}
	e := []MessagePattern{MessagePatternE}
	for _, tc := range []struct {
		name      string
		init, rsp []MessagePattern
	}{
		{"initiator", e, nil},
		{"responder", nil, e},
	} {
		for _, initiator := range []bool{true, false} {
			_, err := NewHandshakeState(Config{
				CipherSuite: cs,
				Pattern: HandshakePattern{Name: "hybridpre", Messages: msgs,
					InitiatorPreMessages: tc.init, ResponderPreMessages: tc.rsp},
				Initiator: initiator,
				KEMFunc:   KEMMLKEM768,
			})
			if err == nil || !strings.Contains(err.Error(), "e pre-messages are not supported") {
				t.Errorf("%s pre-message e, initiator=%v: got %v, want e pre-message error", tc.name, initiator, err)
			}
		}
	}

	// The same pattern without the pre-message is accepted.
	if _, err := NewHandshakeState(Config{
		CipherSuite: cs,
		Pattern:     HandshakePattern{Name: "hybridpre", Messages: msgs},
		Initiator:   true,
		KEMFunc:     KEMMLKEM768,
	}); err != nil {
		t.Fatal(err)
	}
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
