package noise

import (
	"bytes"
	"testing"
)

func assertTransportWorks(t *testing.T, cs1i, cs2i, cs1r, cs2r *CipherState) {
	t.Helper()
	if cs1i == nil || cs2i == nil || cs1r == nil || cs2r == nil {
		t.Fatal("expected non-nil transport cipher states")
	}
	ct, err := cs1i.Encrypt(nil, nil, []byte("i->r"))
	if err != nil {
		t.Fatalf("cs1i.Encrypt: %v", err)
	}
	pt, err := cs1r.Decrypt(nil, nil, ct)
	if err != nil || !bytes.Equal(pt, []byte("i->r")) {
		t.Fatalf("cs1r.Decrypt: pt=%q err=%v", pt, err)
	}
	ct, err = cs2r.Encrypt(nil, nil, []byte("r->i"))
	if err != nil {
		t.Fatalf("cs2r.Encrypt: %v", err)
	}
	pt, err = cs2i.Decrypt(nil, nil, ct)
	if err != nil || !bytes.Equal(pt, []byte("r->i")) {
		t.Fatalf("cs2i.Decrypt: pt=%q err=%v", pt, err)
	}
}

func TestReadMessageRollback_HybridIX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	kem := KEMMLKEM768
	dhLen, pkLen, ctLen := cs.DHLen(), kem.PublicKeyLen(), kem.CiphertextLen()

	newPair := func(t *testing.T) (*HandshakeState, *HandshakeState) {
		t.Helper()
		dhI, kemI := newHybridKeypair(t, cs, kem)
		dhR, kemR := newHybridKeypair(t, cs, kem)
		hsI, err := NewHandshakeState(Config{
			CipherSuite:      cs,
			Pattern:          HandshakeHybridIX,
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
			Pattern:          HandshakeHybridIX,
			Initiator:        false,
			StaticKeypair:    dhR,
			KEMFunc:          kem,
			StaticKEMKeypair: kemR,
		})
		if err != nil {
			t.Fatal(err)
		}
		return hsI, hsR
	}

	t.Run("msg1 short after ehybrid", func(t *testing.T) {
		hsI, hsR := newPair(t)
		msg1, _, _, err := hsI.WriteMessage(nil, []byte("m1"))
		if err != nil {
			t.Fatal(err)
		}

		// Long enough to process ehybrid (mutating h, re, rke), too short for shybrid.
		short := msg1[:dhLen+pkLen+10]
		if _, _, _, err := hsR.ReadMessage(nil, short); err == nil {
			t.Fatal("expected error for truncated msg1")
		}
		if len(hsR.PeerEphemeral()) != 0 {
			t.Fatalf("PeerEphemeral not rolled back: len=%d", len(hsR.PeerEphemeral()))
		}
		if len(hsR.rke) != 0 {
			t.Fatalf("rke not rolled back: len=%d", len(hsR.rke))
		}

		if _, _, _, err := hsR.ReadMessage(nil, msg1); err != nil {
			t.Fatalf("real msg1 failed after rollback: %v", err)
		}
		msg2, _, _, err := hsR.WriteMessage(nil, []byte("m2"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := hsI.ReadMessage(nil, msg2); err != nil {
			t.Fatalf("msg2: %v", err)
		}
		msg3, cs1i, cs2i, err := hsI.WriteMessage(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, cs1r, cs2r, err := hsR.ReadMessage(nil, msg3)
		if err != nil {
			t.Fatalf("msg3: %v", err)
		}
		assertTransportWorks(t, cs1i, cs2i, cs1r, cs2r)
	})

	t.Run("msg2 garbage ekem then bad skem", func(t *testing.T) {
		hsI, hsR := newPair(t)
		msg1, _, _, err := hsI.WriteMessage(nil, []byte("m1"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := hsR.ReadMessage(nil, msg1); err != nil {
			t.Fatal(err)
		}
		msg2, _, _, err := hsR.WriteMessage(nil, []byte("m2"))
		if err != nil {
			t.Fatal(err)
		}

		// Flip a byte in ekem (ML-KEM implicit rejection sets hasK=true with a
		// pseudorandom key, then skem fails authentication).
		badEkem := append([]byte(nil), msg2...)
		badEkem[0] ^= 0xff
		if _, _, _, err := hsI.ReadMessage(nil, badEkem); err == nil {
			t.Fatal("expected error for corrupted ekem in msg2")
		}

		// Flip a byte in skem so ekem succeeds (setting hasK=true and k/c) and skem fails.
		badSkem := append([]byte(nil), msg2...)
		badSkem[ctLen+5] ^= 0xff
		if _, _, _, err := hsI.ReadMessage(nil, badSkem); err == nil {
			t.Fatal("expected error for corrupted skem in msg2")
		}

		// Also try a truncated msg2 right after ekem.
		if _, _, _, err := hsI.ReadMessage(nil, msg2[:ctLen+1]); err == nil {
			t.Fatal("expected error for truncated msg2")
		}

		// Flip a byte in the trailing payload tag so ekem, skem, e, ee, se,
		// shybrid (setting rs/rks), and es all succeed before payload fails.
		badPayload := append([]byte(nil), msg2...)
		badPayload[len(badPayload)-1] ^= 0x01
		if _, _, _, err := hsI.ReadMessage(nil, badPayload); err == nil {
			t.Fatal("expected error for corrupted payload tag in msg2")
		}
		if len(hsI.PeerStatic()) != 0 || len(hsI.rs) != 0 || len(hsI.rks) != 0 {
			t.Fatalf("PeerStatic not rolled back: rs=%d rks=%d", len(hsI.rs), len(hsI.rks))
		}
		if len(hsI.PeerEphemeral()) != 0 {
			t.Fatalf("PeerEphemeral not rolled back: len=%d", len(hsI.PeerEphemeral()))
		}

		if _, _, _, err := hsI.ReadMessage(nil, msg2); err != nil {
			t.Fatalf("real msg2 failed after rollback: %v", err)
		}
		msg3, cs1i, cs2i, err := hsI.WriteMessage(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, cs1r, cs2r, err := hsR.ReadMessage(nil, msg3)
		if err != nil {
			t.Fatalf("msg3: %v", err)
		}
		assertTransportWorks(t, cs1i, cs2i, cs1r, cs2r)
	})

	t.Run("msg3 trailing bytes or bad payload tag after skem", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func([]byte) []byte
		}{
			{
				name:   "trailing bytes",
				mutate: func(m []byte) []byte { return append(append([]byte(nil), m...), 0xff, 0xaa) },
			},
			{
				name: "flipped payload tag",
				mutate: func(m []byte) []byte {
					b := append([]byte(nil), m...)
					b[len(b)-1] ^= 0x01
					return b
				},
			},
			{
				name:   "truncated before payload tag",
				mutate: func(m []byte) []byte { return append([]byte(nil), m[:ctLen+tagLen]...) },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				hsI, hsR := newPair(t)
				msg1, _, _, err := hsI.WriteMessage(nil, []byte("m1"))
				if err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := hsR.ReadMessage(nil, msg1); err != nil {
					t.Fatal(err)
				}
				msg2, _, _, err := hsR.WriteMessage(nil, []byte("m2"))
				if err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := hsI.ReadMessage(nil, msg2); err != nil {
					t.Fatal(err)
				}
				msg3, cs1i, cs2i, err := hsI.WriteMessage(nil, nil)
				if err != nil {
					t.Fatal(err)
				}

				if _, _, _, err := hsR.ReadMessage(nil, tc.mutate(msg3)); err == nil {
					t.Fatal("expected error for mutated msg3")
				}

				_, cs1r, cs2r, err := hsR.ReadMessage(nil, msg3)
				if err != nil {
					t.Fatalf("real msg3 failed after rollback: %v", err)
				}
				assertTransportWorks(t, cs1i, cs2i, cs1r, cs2r)
			})
		}
	})
}

func TestReadMessageRollback_ClassicalIX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	dhI, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	dhR, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	hsI, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       HandshakeIX,
		Initiator:     true,
		StaticKeypair: dhI,
	})
	if err != nil {
		t.Fatal(err)
	}
	hsR, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       HandshakeIX,
		Initiator:     false,
		StaticKeypair: dhR,
	})
	if err != nil {
		t.Fatal(err)
	}

	msg1, _, _, err := hsI.WriteMessage(nil, []byte("m1"))
	if err != nil {
		t.Fatal(err)
	}
	// Truncated after e, before s finishes.
	if _, _, _, err := hsR.ReadMessage(nil, msg1[:cs.DHLen()+5]); err == nil {
		t.Fatal("expected error for truncated msg1")
	}
	if _, _, _, err := hsR.ReadMessage(nil, msg1); err != nil {
		t.Fatalf("real msg1 failed after rollback: %v", err)
	}

	msg2, cs1r, cs2r, err := hsR.WriteMessage(nil, []byte("m2"))
	if err != nil {
		t.Fatal(err)
	}
	// Truncated after e (after ee/se ran MixKey) and also bad payload tag.
	if _, _, _, err := hsI.ReadMessage(nil, msg2[:cs.DHLen()+5]); err == nil {
		t.Fatal("expected error for truncated msg2")
	}
	bad2 := append([]byte(nil), msg2...)
	bad2[len(bad2)-1] ^= 1
	if _, _, _, err := hsI.ReadMessage(nil, bad2); err == nil {
		t.Fatal("expected error for corrupted msg2")
	}

	_, cs1i, cs2i, err := hsI.ReadMessage(nil, msg2)
	if err != nil {
		t.Fatalf("real msg2 failed after rollback: %v", err)
	}
	assertTransportWorks(t, cs1i, cs2i, cs1r, cs2r)
}

func TestReadMessageRollback_PreservesPreExistingRE(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	preE, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	dhI, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pattern := HandshakePattern{
		Name:                 "TestPreE",
		InitiatorPreMessages: []MessagePattern{MessagePatternE},
		Messages: [][]MessagePattern{
			{MessagePatternE, MessagePatternS},
		},
	}

	hsI, err := NewHandshakeState(Config{
		CipherSuite:      cs,
		Pattern:          pattern,
		Initiator:        true,
		StaticKeypair:    dhI,
		EphemeralKeypair: preE,
	})
	if err != nil {
		t.Fatal(err)
	}
	hsR, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       pattern,
		Initiator:     false,
		PeerEphemeral: preE.Public,
	})
	if err != nil {
		t.Fatal(err)
	}

	origRE := hsR.PeerEphemeral()
	origCopy := append([]byte(nil), origRE...)

	// Send a message with distinct e bytes that fails on truncated s.
	bad := bytes.Repeat([]byte{0xaa}, cs.DHLen()+5)
	if _, _, _, err := hsR.ReadMessage(nil, bad); err == nil {
		t.Fatal("expected error for truncated message")
	}
	if !bytes.Equal(hsR.PeerEphemeral(), origCopy) {
		t.Fatalf("PeerEphemeral not restored after rollback: got %x want %x", hsR.PeerEphemeral(), origCopy)
	}
	if !bytes.Equal(origRE, origCopy) {
		t.Fatalf("pre-existing PeerEphemeral backing slice was mutated in place")
	}

	msg, cs1i, cs2i, err := hsI.WriteMessage(nil, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	pt, cs1r, cs2r, err := hsR.ReadMessage(nil, msg)
	if err != nil || !bytes.Equal(pt, []byte("ok")) {
		t.Fatalf("real message failed after rollback: pt=%q err=%v", pt, err)
	}
	if !bytes.Equal(origRE, origCopy) {
		t.Fatalf("pre-existing PeerEphemeral backing slice was mutated on commit")
	}
	assertTransportWorks(t, cs1i, cs2i, cs1r, cs2r)
}
