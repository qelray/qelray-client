package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

func frame(key, signature, message []byte) []byte {
	out := append([]byte(frameMagic), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[8:], uint32(len(message)))
	out = append(out, key...)
	out = append(out, signature...)
	return append(out, message...)
}

func canonicalFixture() ([]byte, []byte, []byte) {
	// Exact synthetic Go/C# canonical health proof fixture. The public
	// seed 00..1f is for an offline test only, never production authority.
	raw := "{\"version\":1,\"ticket\":{\"scope\":{\"serviceName\":\"MaVPNFullDeviceCandidate\",\"pipeName\":\"MaVPN.Controller.full-device-v1\",\"processId\":50,\"instanceId\":\"22222222-2222-4222-8222-222222222222\",\"artifactSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"brokerScopeSha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"deviceId\":\"11111111-1111-4111-8111-111111111111\"},\"nonce\":\"44444444-4444-4444-8444-444444444444\",\"brokerCounter\":1,\"leaseId\":\"33333333-3333-4333-8333-333333333333\",\"generation\":1,\"leaseExpiresUnixNanos\":1798459245000000000,\"deadlineUnixNanos\":1798459206000000000,\"budgetNanos\":6000000000,\"families\":2},\"source\":2,\"path\":3,\"guard\":2,\"strictHybrid\":2,\"ipv4Dns\":2,\"ipv4Https\":2,\"ipv6Dns\":2,\"ipv6Https\":2,\"ipv6Denied\":0}"
	pub, _ := hex.DecodeString("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
	sig, _ := hex.DecodeString("afc21a5272768bffdc706ea85e802314b2eaf34a9d11e0889c39fa941598eeb5713dc654f7de23d3c0a1d3cdcb19fed31caf9b0e7ce93db6170dcc57f1090100")
	return pub, sig, []byte("Ma.VPN.PrivateFullDevice.KernelHealth.v1\x00" + raw)
}

func TestCanonicalProofAndMalformedFrames(t *testing.T) {
	pub, sig, message := canonicalFixture()
	sum := sha256.Sum256(message)
	if hex.EncodeToString(sum[:]) != "a950f57339ab7560b537f9439ffd65678b90c6bdb535b716007248e7d4450e85" {
		t.Fatal("cross-language canonical message mismatch")
	}
	good := frame(pub, sig, message)
	if !verifyFrame(bytes.NewReader(good)) {
		t.Fatal("exact fixture refused")
	}
	for _, mutate := range []func([]byte) []byte{
		func(b []byte) []byte { return nil },
		func(b []byte) []byte { b[0] ^= 1; return b },
		func(b []byte) []byte { binary.BigEndian.PutUint32(b[8:], 0); return b },
		func(b []byte) []byte { binary.BigEndian.PutUint32(b[8:], maxMessage+1); return b },
		func(b []byte) []byte { return b[:len(b)-1] },
		func(b []byte) []byte { return append(b, 0) },
		func(b []byte) []byte { clear(b[12:44]); return b },
		func(b []byte) []byte { b[12] ^= 1; return b },
		func(b []byte) []byte { b[44] ^= 1; return b },
		func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
	} {
		if verifyFrame(bytes.NewReader(mutate(append([]byte(nil), good...)))) {
			t.Fatal("malformed frame or invalid signature accepted")
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	maximum := bytes.Repeat([]byte{7}, maxMessage)
	if !verifyFrame(bytes.NewReader(frame(key.Public().(ed25519.PublicKey), ed25519.Sign(key, maximum), maximum))) {
		t.Fatal("exact maximum frame refused")
	}
}

func TestUnclosedInputDeadline(t *testing.T) {
	pub, sig, message := canonicalFixture()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	done := make(chan struct{})
	go func() { _, _ = writer.Write(frame(pub, sig, message)); close(done) }() // no EOF
	if verifyBounded(reader, 100*time.Millisecond) {
		t.Fatal("unclosed stdin accepted")
	}
	_ = reader.Close()
	<-done
}
