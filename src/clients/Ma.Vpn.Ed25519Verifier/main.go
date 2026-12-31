package main

// Bounded standalone Ed25519 verification, using only the reviewed Go
// standard library. No service, keys, filesystem, destination, network,
// shell, configuration, or argument data is accepted. Frame:
// "MAVPNED1" || message length (uint32 big endian) || 32-byte public key
// || 64-byte signature || exact message || EOF.
// Output is exactly OK\n (exit 0) or NO\n (exit 1).
import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"os"
	"time"
)

const (
	frameMagic    = "MAVPNED1"
	maxMessage    = 2089 // 2048 canonical evidence + 41-byte domain prefix.
	inputDeadline = 2 * time.Second
)

func verifyFrame(in io.Reader) bool {
	var header [12]byte
	if _, err := io.ReadFull(in, header[:]); err != nil || !bytes.Equal(header[:8], []byte(frameMagic)) {
		return false
	}
	length := binary.BigEndian.Uint32(header[8:])
	if length == 0 || length > maxMessage {
		return false
	}
	// Allocate only after validating the bounded unsigned length.
	payload := make([]byte, ed25519.PublicKeySize+ed25519.SignatureSize+int(length))
	defer clear(payload)
	if _, err := io.ReadFull(in, payload); err != nil {
		return false
	}
	// No concatenated frames or silently ignored trailing data.
	var extra [1]byte
	if n, err := io.ReadFull(in, extra[:]); n != 0 || err != io.EOF {
		return false
	}
	key := ed25519.PublicKey(payload[:ed25519.PublicKeySize])
	var nonzero byte
	for _, b := range key {
		nonzero |= b
	}
	if nonzero == 0 {
		return false
	}
	const messageOffset = ed25519.PublicKeySize + ed25519.SignatureSize
	return ed25519.Verify(key, payload[messageOffset:], payload[ed25519.PublicKeySize:messageOffset])
}

// Pipes need EOF to reject extra bytes. The parent may fail to close stdin;
// a process-level deadline refuses without waiting on the blocked reader.
// In production main exits the entire helper after a timeout.
func verifyBounded(in io.Reader, limit time.Duration) bool {
	result := make(chan bool, 1)
	deadline := time.Now().Add(limit)
	timer := time.NewTimer(limit)
	defer timer.Stop()
	go func() { result <- verifyFrame(in) }()
	select {
	case <-timer.C:
		return false
	case verified := <-result:
		return time.Now().Before(deadline) && verified
	}
}

func main() {
	if len(os.Args) == 1 && verifyBounded(os.Stdin, inputDeadline) {
		if _, err := io.WriteString(os.Stdout, "OK\n"); err == nil {
			return
		}
		os.Exit(1)
	}
	_, _ = io.WriteString(os.Stdout, "NO\n")
	os.Exit(1)
}
