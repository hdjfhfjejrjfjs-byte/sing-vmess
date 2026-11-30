package vmess

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type refHmac struct {
	parent *refHmac
	value  []byte
}

func (h *refHmac) Create() hash.Hash {
	if h.parent == nil {
		return hmac.New(sha256.New, h.value)
	}
	return hmac.New(h.parent.Create, h.value)
}

func refKDF(key []byte, salt string, path ...[]byte) []byte {
	c := &refHmac{value: []byte(KDFSaltConstVMessAEADKDF)}
	c = &refHmac{value: []byte(salt), parent: c}
	for _, v := range path {
		c = &refHmac{value: v, parent: c}
	}
	f := c.Create()
	f.Write(key)
	return f.Sum(nil)
}

func TestH_RustKDFAndKeyDerivationEquivalence(t *testing.T) {
	u := uuid.Must(uuid.FromString("6ba7b810-9dad-11d1-80b4-00c04fd430c8"))

	// Key()
	gotKey := Key(u)
	h := md5.New()
	h.Write(u[:])
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	var wantKey [16]byte
	h.Sum(wantKey[:0])
	if gotKey != wantKey {
		t.Fatalf("Key mismatch: got %x want %x", gotKey, wantKey)
	}

	// AlterId()
	gotAlt := AlterId(u)
	h2 := md5.New()
	h2.Write(u[:])
	h2.Write([]byte("16167dc8-16b6-4e6d-b8bb-65dd68113a81"))
	var wantAlt uuid.UUID
	h2.Sum(wantAlt[:0])
	if gotAlt != wantAlt {
		t.Fatalf("AlterId mismatch: got %x want %x", gotAlt, wantAlt)
	}

	// KDF() with 0, 1, 2 paths
	authID := []byte("0123456789abcdef")
	connNonce := []byte("87654321")
	for _, tc := range []struct {
		salt string
		path [][]byte
	}{
		{KDFSaltConstAuthIDEncryptionKey, nil},
		{KDFSaltConstAEADRespHeaderLenKey, nil},
		{"auth_len", nil},
		{KDFSaltConstVMessHeaderPayloadAEADKey, [][]byte{authID, connNonce}},
		{KDFSaltConstVMessHeaderPayloadLengthAEADIV, [][]byte{authID, connNonce}},
	} {
		got := KDF(gotKey[:], tc.salt, tc.path...)
		want := refKDF(gotKey[:], tc.salt, tc.path...)
		if !bytes.Equal(got, want) {
			t.Fatalf("KDF(%s) mismatch: got %x want %x", tc.salt, got, want)
		}
	}

	// AuthID() decrypts back to valid unix timestamp + crc32
	ts := time.Unix(1700000000, 0)
	b := buf.NewSize(16)
	defer b.Release()
	AuthID(gotKey, ts, b)
	if b.Len() != 16 {
		t.Fatalf("AuthID len = %d", b.Len())
	}
	blk, _ := aes.NewCipher(refKDF(gotKey[:], KDFSaltConstAuthIDEncryptionKey)[:16])
	plain := make([]byte, 16)
	blk.Decrypt(plain, b.Bytes())
	if int64(binary.BigEndian.Uint64(plain[:8])) != ts.Unix() {
		t.Fatalf("AuthID ts mismatch")
	}
	if binary.BigEndian.Uint32(plain[12:16]) != crc32.ChecksumIEEE(plain[:12]) {
		t.Fatalf("AuthID crc32 mismatch")
	}

	// GenerateChacha20Poly1305Key()
	gotCC := GenerateChacha20Poly1305Key(gotKey[:])
	wantCC := make([]byte, 32)
	s1 := md5.Sum(gotKey[:])
	copy(wantCC[:16], s1[:])
	s2 := md5.Sum(wantCC[:16])
	copy(wantCC[16:], s2[:])
	if !bytes.Equal(gotCC, wantCC) {
		t.Fatalf("ChaCha20 key mismatch")
	}
}

func TestH_RustStreamCFBAndChecksumEquivalence(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := []byte("fedcba9876543210")
	payload := []byte("hello vmess legacy stream cipher with multiple block boundaries 0123456789!")

	var wire bytes.Buffer
	w := NewStreamWriter(&wire, key, iv)
	dataCopy := append([]byte(nil), payload...)
	if _, err := w.Write(dataCopy[:7]); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(dataCopy[7:]); err != nil {
		t.Fatal(err)
	}

	// Compare ciphertext byte-for-byte with Go stdlib CFB
	blk, _ := aes.NewCipher(key)
	wantCT := make([]byte, len(payload))
	cipher.NewCFBEncrypter(blk, iv).XORKeyStream(wantCT, payload)
	if !bytes.Equal(wire.Bytes(), wantCT) {
		t.Fatalf("CFB ciphertext mismatch with stdlib")
	}

	// Decrypt via Rust StreamReader
	r := NewStreamReader(&wire, key, iv)
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(r, out[:11]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(r, out[11:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("CFB decrypt mismatch: got %q want %q", out, payload)
	}

	// FNV1a checksum equivalence
	fh := fnv.New32a()
	fh.Write(payload)
	if rsFnv1a32(payload) != fh.Sum32() {
		t.Fatalf("FNV1a mismatch")
	}
}

func TestH_RustChunkCodecsRoundtripAllSecurityModes(t *testing.T) {
	reqKey := []byte("1111111111111111")
	reqNonce := []byte("2222222222222222")
	bodyKey := []byte("3333333333333333")
	bodyNonce := []byte("4444444444444444")

	securities := []byte{
		SecurityTypeNone,
		SecurityTypeLegacy,
		SecurityTypeAes128Gcm,
		SecurityTypeChacha20Poly1305,
	}
	options := []byte{
		RequestOptionChunkStream,
		RequestOptionChunkStream | RequestOptionChunkMasking,
		RequestOptionChunkStream | RequestOptionChunkMasking | RequestOptionGlobalPadding,
		RequestOptionChunkStream | RequestOptionAuthenticatedLength,
		RequestOptionChunkStream | RequestOptionAuthenticatedLength | RequestOptionGlobalPadding,
	}

	msg1 := bytes.Repeat([]byte("VMess-Rust-Test-Payload-"), 120)
	msg2 := []byte("second-chunk")

	for _, sec := range securities {
		for _, opt := range options {
			if sec == SecurityTypeLegacy && opt&RequestOptionAuthenticatedLength != 0 {
				continue
			}
			var wire bytes.Buffer
			w := CreateWriter(&wire, nil, reqKey, reqNonce, bodyKey, bodyNonce, sec, opt)
			if _, err := w.Write(append([]byte(nil), msg1...)); err != nil {
				t.Fatalf("sec=%d opt=%d write1: %v", sec, opt, err)
			}
			if _, err := w.Write(append([]byte(nil), msg2...)); err != nil {
				t.Fatalf("sec=%d opt=%d write2: %v", sec, opt, err)
			}

			r := CreateReader(&wire, nil, reqKey, reqNonce, bodyKey, bodyNonce, sec, opt)
			got := make([]byte, 0, len(msg1)+len(msg2))
			tmp := make([]byte, ReadChunkSize)
			for len(got) < len(msg1)+len(msg2) {
				n, err := r.Read(tmp)
				if n > 0 {
					got = append(got, tmp[:n]...)
				}
				if err != nil {
					t.Fatalf("sec=%d opt=%d read: %v", sec, opt, err)
				}
			}
			want := append(append([]byte(nil), msg1...), msg2...)
			if !bytes.Equal(got, want) {
				t.Fatalf("sec=%d opt=%d roundtrip mismatch", sec, opt)
			}
		}
	}
}

func TestH_RustXUDPRoundtrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	dst1 := M.Socksaddr{Addr: netip.MustParseAddr("1.2.3.4"), Port: 53}
	dst2 := M.Socksaddr{Fqdn: "dns.google", Port: 443}
	x1 := NewXUDPConn(c1, dst1)
	x2 := NewXUDPConn(c2, dst1)

	errCh := make(chan error, 1)
	go func() {
		// Write packet 1 (StatusNew) + packet 2 (StatusKeep with FQDN)
		// Note: XUDP ReadPacket expects StatusKeep from server, so force requestWritten=true on sender
		x1.requestWritten = true
		if _, err := x1.WriteTo([]byte("pkt1"), dst1.UDPAddr()); err != nil {
			errCh <- err
			return
		}
		b2 := buf.NewPacket()
		b2.Resize(x1.FrontHeadroom(), 0)
		b2.WriteString("pkt2-fqdn")
		if err := x1.WritePacket(b2, dst2); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	b := buf.NewPacket()
	defer b.Release()
	gotDst1, err := x2.ReadPacket(b)
	if err != nil {
		t.Fatalf("read1: %v", err)
	}
	if gotDst1 != dst1 || string(b.Bytes()) != "pkt1" {
		t.Fatalf("pkt1 mismatch: dst=%v data=%q", gotDst1, b.Bytes())
	}

	b.FullReset()
	gotDst2, err := x2.ReadPacket(b)
	if err != nil {
		t.Fatalf("read2: %v", err)
	}
	if gotDst2 != dst2 || string(b.Bytes()) != "pkt2-fqdn" {
		t.Fatalf("pkt2 mismatch: dst=%v data=%q", gotDst2, b.Bytes())
	}
	if err := <-errCh; err != nil {
		t.Fatalf("writer err: %v", err)
	}
}

type echoHandler struct{}

func (echoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	_, _ = io.Copy(conn, conn)
}

func (echoHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	b := buf.NewPacket()
	defer b.Release()
	for {
		b.FullReset()
		dst, err := conn.ReadPacket(b)
		if err != nil {
			return
		}
		out := buf.NewPacket()
		out.Write(b.Bytes())
		if err := conn.WritePacket(out, dst); err != nil {
			return
		}
	}
}

func TestH_VMessClientServiceEndToEnd(t *testing.T) {
	userID := "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	cases := []struct {
		name     string
		security string
		alterID  int
		opts     []ClientOption
	}{
		{"aead-gcm", "aes-128-gcm", 0, nil},
		{"aead-chacha-pad-authlen", "chacha20-poly1305", 0, []ClientOption{ClientWithGlobalPadding(), ClientWithAuthenticatedLength()}},
		{"aead-none-pad", "none", 0, []ClientOption{ClientWithGlobalPadding()}},
		{"legacy-cfb", "aes-128-cfb", 4, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService[string](echoHandler{})
			if err := svc.UpdateUsers([]string{"u1"}, []string{userID}, []int{tc.alterID}); err != nil {
				t.Fatal(err)
			}
			cli, err := NewClient(userID, tc.security, tc.alterID, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}

			c1, c2 := net.Pipe()
			go func() {
				_ = svc.NewConnection(context.Background(), c2, M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 12345}, nil)
			}()

			conn, err := cli.DialConn(c1, M.Socksaddr{Fqdn: "example.com", Port: 80})
			if err != nil {
				t.Fatalf("DialConn: %v", err)
			}
			defer conn.Close()

			want := bytes.Repeat([]byte("hello-vmess-e2e-rust!"), 100)
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo mismatch")
			}
		})
	}
}
