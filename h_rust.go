package vmess

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"
)

// VMess KDF, key/AuthID derivation, AEAD/Stream/Checksum chunk codecs, AES-128-CFB
// stream cipher, and XUDP wire framing backed by Rust (libhiddify_rs, crate hiddify-vmess).

const (
	Version              = 1
	ReadChunkSize        = 16384
	WriteChunkSize       = 15000
	CacheDurationSeconds = 120
	MaxPaddingSize       = 64
	MaxFrontHeadroom     = 2 + CipherOverhead
	MaxRearHeadroom      = CipherOverhead*2 + MaxPaddingSize
)

const (
	SecurityTypeLegacy           = 1
	SecurityTypeAuto             = 2
	SecurityTypeAes128Gcm        = 3
	SecurityTypeChacha20Poly1305 = 4
	SecurityTypeNone             = 5
	SecurityTypeZero             = 6
)

const (
	CommandTCP = 1
	CommandUDP = 2
	CommandMux = 3
)

const (
	RequestOptionChunkStream         = 1
	RequestOptionConnectionReuse     = 2
	RequestOptionChunkMasking        = 4
	RequestOptionGlobalPadding       = 8
	RequestOptionAuthenticatedLength = 16
)

const (
	KDFSaltConstAuthIDEncryptionKey             = "AES Auth ID Encryption"
	KDFSaltConstAEADRespHeaderLenKey            = "AEAD Resp Header Len Key"
	KDFSaltConstAEADRespHeaderLenIV             = "AEAD Resp Header Len IV"
	KDFSaltConstAEADRespHeaderPayloadKey        = "AEAD Resp Header Key"
	KDFSaltConstAEADRespHeaderPayloadIV         = "AEAD Resp Header IV"
	KDFSaltConstVMessAEADKDF                    = "VMess AEAD KDF"
	KDFSaltConstVMessHeaderPayloadAEADKey       = "VMess Header AEAD Key"
	KDFSaltConstVMessHeaderPayloadAEADIV        = "VMess Header AEAD Nonce"
	KDFSaltConstVMessHeaderPayloadLengthAEADKey = "VMess Header AEAD Key_Length"
	KDFSaltConstVMessHeaderPayloadLengthAEADIV  = "VMess Header AEAD Nonce_Length"
)

const (
	CipherOverhead = 16
)

const (
	StatusNew       = 1
	StatusKeep      = 2
	StatusEnd       = 3
	StatusKeepAlive = 4
	OptionData      = 1
	OptionError     = 2
	NetworkTCP      = 1
	NetworkUDP      = 2
)

const (
	rsAeadAes128Gcm        = 0
	rsAeadChacha20Poly1305 = 1
)

var MuxDestination = M.Socksaddr{
	Fqdn: "v1.mux.cool",
	Port: 666,
}

type TimeFunc = func() time.Time

var (
	ErrUnsupportedSecurityType = E.New("vmess: unsupported security type")
	ErrInvalidChecksum         = E.New("vmess: invalid chunk checksum")
	ErrBadLengthChunk          = E.New("bad length chunk")
	errAeadOpenFailed          = errors.New("cipher: message authentication failed")
)

var AddressSerializer = M.NewSerializer(
	M.AddressFamilyByte(0x01, M.AddressFamilyIPv4),
	M.AddressFamilyByte(0x03, M.AddressFamilyIPv6),
	M.AddressFamilyByte(0x02, M.AddressFamilyFqdn),
	M.PortThenAddress(),
)

func rsTakeBytes(b C.HiddifyBuf) []byte {
	if b.ptr == nil || b.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(b)
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func rsTakeError(b C.HiddifyBuf, fallback string) error {
	msg := string(rsTakeBytes(b))
	if msg == "" {
		msg = fallback
	}
	return errors.New(msg)
}

func rsBytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// --- KDF, Key, AlterId, AuthID, ChaCha20 Key ---

func KDF(key []byte, salt string, path ...[]byte) []byte {
	kp, kl := rsBytesPtr(key)
	saltBytes := []byte(salt)
	sp, sl := rsBytesPtr(saltBytes)
	var packed []byte
	if len(path) > 0 {
		total := 4
		for _, p := range path {
			total += 4 + len(p)
		}
		packed = make([]byte, 0, total)
		packed = binary.LittleEndian.AppendUint32(packed, uint32(len(path)))
		for _, p := range path {
			packed = binary.LittleEndian.AppendUint32(packed, uint32(len(p)))
			packed = append(packed, p...)
		}
	}
	pp, pl := rsBytesPtr(packed)
	out := make([]byte, 32)
	C.hiddify_vmess_kdf(kp, kl, sp, sl, pp, pl, (*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}

func Key(user uuid.UUID) (key [16]byte) {
	C.hiddify_vmess_key(
		(*C.uint8_t)(unsafe.Pointer(&user[0])),
		(*C.uint8_t)(unsafe.Pointer(&key[0])),
	)
	return
}

func AlterId(user uuid.UUID) uuid.UUID {
	var out uuid.UUID
	C.hiddify_vmess_alter_id(
		(*C.uint8_t)(unsafe.Pointer(&user[0])),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

func AuthID(key [16]byte, ts time.Time, buffer *buf.Buffer) {
	var out [16]byte
	C.hiddify_vmess_auth_id(
		(*C.uint8_t)(unsafe.Pointer(&key[0])),
		C.int64_t(ts.Unix()),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	common.Must1(buffer.Write(out[:]))
}

func AutoSecurityType() byte {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "s390x" || runtime.GOARCH == "arm64" {
		return SecurityTypeAes128Gcm
	}
	return SecurityTypeChacha20Poly1305
}

func GenerateChacha20Poly1305Key(b []byte) []byte {
	bp, bl := rsBytesPtr(b)
	key := make([]byte, 32)
	C.hiddify_vmess_chacha20_key(bp, bl, (*C.uint8_t)(unsafe.Pointer(&key[0])))
	return key
}

func ReaderOverhead(security byte, option byte) int {
	switch security {
	case SecurityTypeNone:
		if option&RequestOptionChunkStream != 0 && option&RequestOptionAuthenticatedLength != 0 {
			return 2 + CipherOverhead
		}
	case SecurityTypeLegacy:
		if option&RequestOptionChunkStream != 0 {
			return 4
		}
	case SecurityTypeAes128Gcm, SecurityTypeChacha20Poly1305:
		return CipherOverhead
	}
	return 0
}

// --- Rust handle wrappers ---

type rsAeadHandle struct {
	h C.uintptr_t
}

func newRsAeadHandle(kind uint8, key, nonce []byte) *rsAeadHandle {
	kp, kl := rsBytesPtr(key)
	np, nl := rsBytesPtr(nonce)
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_vmess_aead_new(C.uint8_t(kind), kp, kl, np, nl, &handle, &oErr) != 0 {
		panic(rsTakeError(oErr, "vmess aead init failed"))
	}
	r := &rsAeadHandle{h: handle}
	runtime.SetFinalizer(r, func(x *rsAeadHandle) {
		if x.h != 0 {
			C.hiddify_vmess_aead_free(x.h)
			x.h = 0
		}
	})
	return r
}

type rsAeadLenHandle struct {
	h C.uintptr_t
}

func newRsAeadLenHandle(kind uint8, reqKey, reqNonce []byte, usePadding bool, padNonce []byte) *rsAeadLenHandle {
	rkp, rkl := rsBytesPtr(reqKey)
	rnp, rnl := rsBytesPtr(reqNonce)
	pnp, pnl := rsBytesPtr(padNonce)
	var padFlag C.uint8_t
	if usePadding {
		padFlag = 1
	}
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_vmess_aead_len_new(C.uint8_t(kind), rkp, rkl, rnp, rnl, padFlag, pnp, pnl, &handle, &oErr) != 0 {
		panic(rsTakeError(oErr, "vmess aead len init failed"))
	}
	r := &rsAeadLenHandle{h: handle}
	runtime.SetFinalizer(r, func(x *rsAeadLenHandle) {
		if x.h != 0 {
			C.hiddify_vmess_aead_len_free(x.h)
			x.h = 0
		}
	})
	return r
}

type rsStreamLenHandle struct {
	h C.uintptr_t
}

func newRsStreamLenHandle(useMasking, usePadding bool, nonce []byte) *rsStreamLenHandle {
	np, nl := rsBytesPtr(nonce)
	var mFlag, pFlag C.uint8_t
	if useMasking {
		mFlag = 1
	}
	if usePadding {
		pFlag = 1
	}
	handle := C.hiddify_vmess_stream_len_new(mFlag, pFlag, np, nl)
	r := &rsStreamLenHandle{h: handle}
	runtime.SetFinalizer(r, func(x *rsStreamLenHandle) {
		if x.h != 0 {
			C.hiddify_vmess_stream_len_free(x.h)
			x.h = 0
		}
	})
	return r
}

type rsCfbHandle struct {
	h C.uintptr_t
}

func newRsCfbHandle(key, iv []byte, decrypt bool) *rsCfbHandle {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(iv)
	var dFlag C.uint8_t
	if decrypt {
		dFlag = 1
	}
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_vmess_cfb_new(kp, kl, ip, il, dFlag, &handle, &oErr) != 0 {
		panic(rsTakeError(oErr, "vmess cfb init failed"))
	}
	r := &rsCfbHandle{h: handle}
	runtime.SetFinalizer(r, func(x *rsCfbHandle) {
		if x.h != 0 {
			C.hiddify_vmess_cfb_free(x.h)
			x.h = 0
		}
	})
	return r
}

// --- AEADReader & AEADWriter (replaces chunk_aead.go) ---

type AEADReader struct {
	upstream   N.ExtendedReader
	rs         *rsAeadHandle
	cipher     cipher.AEAD
	nonce      []byte
	nonceCount uint16
}

func NewAEADReader(upstream io.Reader, c cipher.AEAD, nonce []byte) *AEADReader {
	readNonce := make([]byte, c.NonceSize())
	copy(readNonce, nonce)
	return &AEADReader{
		upstream: bufio.NewExtendedReader(upstream),
		cipher:   c,
		nonce:    readNonce,
	}
}

func NewAes128GcmReader(upstream io.Reader, key []byte, nonce []byte) *AEADReader {
	return &AEADReader{
		upstream: bufio.NewExtendedReader(upstream),
		rs:       newRsAeadHandle(rsAeadAes128Gcm, key, nonce),
	}
}

func NewChacha20Poly1305Reader(upstream io.Reader, key []byte, nonce []byte) *AEADReader {
	return &AEADReader{
		upstream: bufio.NewExtendedReader(upstream),
		rs:       newRsAeadHandle(rsAeadChacha20Poly1305, key, nonce),
	}
}

func (r *AEADReader) Read(p []byte) (n int, err error) {
	n, err = r.upstream.Read(p)
	if err != nil {
		return
	}
	if r.rs != nil {
		var ptr *C.uint8_t
		if n > 0 {
			ptr = (*C.uint8_t)(unsafe.Pointer(&p[0]))
		}
		plainLen := int(C.hiddify_vmess_aead_open(r.rs.h, ptr, C.size_t(n)))
		runtime.KeepAlive(r.rs)
		if plainLen < 0 {
			return 0, errAeadOpenFailed
		}
		return plainLen, nil
	}
	binary.BigEndian.PutUint16(r.nonce, r.nonceCount)
	r.nonceCount += 1
	_, err = r.cipher.Open(p[:0], r.nonce, p[:n], nil)
	if err != nil {
		return
	}
	n -= CipherOverhead
	return
}

func (r *AEADReader) ReadBuffer(buffer *buf.Buffer) error {
	err := r.upstream.ReadBuffer(buffer)
	if err != nil {
		return err
	}
	if r.rs != nil {
		b := buffer.Bytes()
		var ptr *C.uint8_t
		if len(b) > 0 {
			ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
		}
		plainLen := int(C.hiddify_vmess_aead_open(r.rs.h, ptr, C.size_t(len(b))))
		runtime.KeepAlive(r.rs)
		if plainLen < 0 {
			return errAeadOpenFailed
		}
		buffer.Truncate(plainLen)
		return nil
	}
	binary.BigEndian.PutUint16(r.nonce, r.nonceCount)
	r.nonceCount += 1
	_, err = r.cipher.Open(buffer.Index(0), r.nonce, buffer.Bytes(), nil)
	if err != nil {
		return err
	}
	buffer.Truncate(buffer.Len() - CipherOverhead)
	return nil
}

func (r *AEADReader) Upstream() any {
	return r.upstream
}

type AEADWriter struct {
	upstream   N.ExtendedWriter
	rs         *rsAeadHandle
	cipher     cipher.AEAD
	nonce      []byte
	nonceCount uint16
}

func NewAEADWriter(upstream io.Writer, c cipher.AEAD, nonce []byte) *AEADWriter {
	writeNonce := make([]byte, c.NonceSize())
	copy(writeNonce, nonce)
	return &AEADWriter{
		upstream: bufio.NewExtendedWriter(upstream),
		cipher:   c,
		nonce:    writeNonce,
	}
}

func NewAes128GcmWriter(upstream io.Writer, key []byte, nonce []byte) *AEADWriter {
	return &AEADWriter{
		upstream: bufio.NewExtendedWriter(upstream),
		rs:       newRsAeadHandle(rsAeadAes128Gcm, key, nonce),
	}
}

func NewChacha20Poly1305Writer(upstream io.Writer, key []byte, nonce []byte) *AEADWriter {
	return &AEADWriter{
		upstream: bufio.NewExtendedWriter(upstream),
		rs:       newRsAeadHandle(rsAeadChacha20Poly1305, key, nonce),
	}
}

func (w *AEADWriter) Write(p []byte) (n int, err error) {
	return bufio.WriteBuffer(w, buf.As(p))
}

func (w *AEADWriter) WriteBuffer(buffer *buf.Buffer) error {
	if w.rs != nil {
		plainLen := buffer.Len()
		buffer.Extend(CipherOverhead)
		b := buffer.Bytes()
		res := int(C.hiddify_vmess_aead_seal(w.rs.h, (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b)), C.size_t(plainLen)))
		runtime.KeepAlive(w.rs)
		if res < 0 {
			buffer.Release()
			return errors.New("vmess aead seal failed")
		}
		return w.upstream.WriteBuffer(buffer)
	}
	binary.BigEndian.PutUint16(w.nonce, w.nonceCount)
	w.nonceCount += 1
	w.cipher.Seal(buffer.Index(0), w.nonce, buffer.Bytes(), nil)
	buffer.Extend(CipherOverhead)
	return w.upstream.WriteBuffer(buffer)
}

func (w *AEADWriter) RearHeadroom() int {
	return CipherOverhead
}

func (w *AEADWriter) Upstream() any {
	return w.upstream
}

// --- AEADChunkReader & AEADChunkWriter (replaces chunk_length_aead.go) ---

type AEADChunkReader struct {
	upstream      io.Reader
	rs            *rsAeadLenHandle
	hasPadding    bool
	cipher        cipher.AEAD
	globalPadding sha3.ShakeHash
	nonce         []byte
	nonceCount    uint16
}

func NewAEADChunkReader(upstream io.Reader, c cipher.AEAD, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkReader {
	readNonce := make([]byte, c.NonceSize())
	copy(readNonce, nonce)
	return &AEADChunkReader{
		upstream:      upstream,
		cipher:        c,
		nonce:         readNonce,
		globalPadding: globalPadding,
		hasPadding:    globalPadding != nil,
	}
}

func newRsAEADChunkReader(upstream io.Reader, kind uint8, key, nonce []byte, usePadding bool, padNonce []byte) *AEADChunkReader {
	return &AEADChunkReader{
		upstream:   upstream,
		rs:         newRsAeadLenHandle(kind, key, nonce, usePadding, padNonce),
		hasPadding: usePadding,
	}
}

func NewAes128GcmChunkReader(upstream io.Reader, key []byte, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkReader {
	if globalPadding == nil {
		return newRsAEADChunkReader(upstream, rsAeadAes128Gcm, key, nonce, false, nil)
	}
	return &AEADChunkReader{
		upstream:      upstream,
		rs:            newRsAeadLenHandle(rsAeadAes128Gcm, key, nonce, false, nil),
		globalPadding: globalPadding,
		hasPadding:    true,
	}
}

func NewChacha20Poly1305ChunkReader(upstream io.Reader, key []byte, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkReader {
	if globalPadding == nil {
		return newRsAEADChunkReader(upstream, rsAeadChacha20Poly1305, key, nonce, false, nil)
	}
	return &AEADChunkReader{
		upstream:      upstream,
		rs:            newRsAeadLenHandle(rsAeadChacha20Poly1305, key, nonce, false, nil),
		globalPadding: globalPadding,
		hasPadding:    true,
	}
}

func (r *AEADChunkReader) Read(p []byte) (n int, err error) {
	if cap(p) < 2+CipherOverhead {
		return 0, E.Extend(io.ErrShortBuffer, "AEAD chunk need ", 2+CipherOverhead)
	}
	_, err = io.ReadFull(r.upstream, p[:2+CipherOverhead])
	if err != nil {
		return
	}
	var length uint16
	var dataLen int
	var paddingLen int
	if r.rs != nil {
		var cDataLen C.int32_t
		var cPad C.size_t
		var cRaw C.uint16_t
		rc := C.hiddify_vmess_aead_len_decode(r.rs.h, (*C.uint8_t)(unsafe.Pointer(&p[0])), &cDataLen, &cPad, &cRaw)
		runtime.KeepAlive(r.rs)
		if rc != 0 {
			return 0, errAeadOpenFailed
		}
		length = uint16(cRaw)
		dataLen = int(cDataLen)
		paddingLen = int(cPad)
		if r.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(r.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = int(hashCode % 64)
			dataLen -= paddingLen
		}
	} else {
		binary.BigEndian.PutUint16(r.nonce, r.nonceCount)
		r.nonceCount += 1
		_, err = r.cipher.Open(p[:0], r.nonce, p[:2+CipherOverhead], nil)
		if err != nil {
			return
		}
		length = binary.BigEndian.Uint16(p[:2]) + CipherOverhead
		dataLen = int(length)
		if r.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(r.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = int(hashCode % 64)
			dataLen -= paddingLen
		}
	}
	if dataLen < 0 {
		err = E.Extend(ErrBadLengthChunk, "length=", length, ", padding=", paddingLen)
		return
	}
	if dataLen == 0 {
		err = io.EOF
		return
	}
	readLen := len(p)
	if readLen > dataLen {
		readLen = dataLen
	} else if readLen < dataLen {
		return 0, E.Extend(io.ErrShortBuffer, "AEAD chunk need ", dataLen)
	}
	n, err = io.ReadFull(r.upstream, p[:readLen])
	if err != nil {
		return
	}
	_, err = io.CopyN(io.Discard, r.upstream, int64(paddingLen))
	return
}

func (r *AEADChunkReader) Upstream() any {
	return r.upstream
}

type AEADChunkWriter struct {
	upstream      N.ExtendedWriter
	rs            *rsAeadLenHandle
	hasPadding    bool
	cipher        cipher.AEAD
	globalPadding sha3.ShakeHash
	nonce         []byte
	nonceCount    uint16
}

func NewAEADChunkWriter(upstream io.Writer, c cipher.AEAD, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkWriter {
	writeNonce := make([]byte, c.NonceSize())
	copy(writeNonce, nonce)
	return &AEADChunkWriter{
		upstream:      bufio.NewExtendedWriter(upstream),
		cipher:        c,
		nonce:         writeNonce,
		globalPadding: globalPadding,
		hasPadding:    globalPadding != nil,
	}
}

func newRsAEADChunkWriter(upstream io.Writer, kind uint8, key, nonce []byte, usePadding bool, padNonce []byte) *AEADChunkWriter {
	return &AEADChunkWriter{
		upstream:   bufio.NewExtendedWriter(upstream),
		rs:         newRsAeadLenHandle(kind, key, nonce, usePadding, padNonce),
		hasPadding: usePadding,
	}
}

func NewAes128GcmChunkWriter(upstream io.Writer, key []byte, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkWriter {
	if globalPadding == nil {
		return newRsAEADChunkWriter(upstream, rsAeadAes128Gcm, key, nonce, false, nil)
	}
	return &AEADChunkWriter{
		upstream:      bufio.NewExtendedWriter(upstream),
		rs:            newRsAeadLenHandle(rsAeadAes128Gcm, key, nonce, false, nil),
		globalPadding: globalPadding,
		hasPadding:    true,
	}
}

func NewChacha20Poly1305ChunkWriter(upstream io.Writer, key []byte, nonce []byte, globalPadding sha3.ShakeHash) *AEADChunkWriter {
	if globalPadding == nil {
		return newRsAEADChunkWriter(upstream, rsAeadChacha20Poly1305, key, nonce, false, nil)
	}
	return &AEADChunkWriter{
		upstream:      bufio.NewExtendedWriter(upstream),
		rs:            newRsAeadLenHandle(rsAeadChacha20Poly1305, key, nonce, false, nil),
		globalPadding: globalPadding,
		hasPadding:    true,
	}
}

func (w *AEADChunkWriter) Write(p []byte) (n int, err error) {
	return bufio.WriteBuffer(w, buf.As(p))
}

func (w *AEADChunkWriter) WriteBuffer(buffer *buf.Buffer) error {
	if buffer.IsEmpty() {
		buffer.Release()
		return nil
	}
	dataLength := uint16(buffer.Len())
	var paddingLen uint16
	lengthBuffer := buffer.ExtendHeader(2 + CipherOverhead)
	if w.rs != nil {
		if w.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(w.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = hashCode % MaxPaddingSize
			dataLength += paddingLen
		}
		var cPad C.uint16_t
		rc := C.hiddify_vmess_aead_len_encode(w.rs.h, C.uint16_t(dataLength), (*C.uint8_t)(unsafe.Pointer(&lengthBuffer[0])), &cPad)
		runtime.KeepAlive(w.rs)
		if rc != 0 {
			buffer.Release()
			return errors.New("vmess aead len encode failed")
		}
		if w.globalPadding == nil {
			paddingLen = uint16(cPad)
		}
	} else {
		if w.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(w.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = hashCode % MaxPaddingSize
			dataLength += paddingLen
		}
		dataLength -= CipherOverhead
		binary.BigEndian.PutUint16(lengthBuffer, dataLength)
		binary.BigEndian.PutUint16(w.nonce, w.nonceCount)
		w.nonceCount += 1
		w.cipher.Seal(lengthBuffer[:0], w.nonce, lengthBuffer[:2], nil)
	}
	if paddingLen > 0 {
		_, err := buffer.ReadFullFrom(rand.Reader, int(paddingLen))
		if err != nil {
			buffer.Release()
			return err
		}
	}
	return w.upstream.WriteBuffer(buffer)
}

func (w *AEADChunkWriter) FrontHeadroom() int {
	return 2 + CipherOverhead
}

func (w *AEADChunkWriter) RearHeadroom() int {
	if w.hasPadding {
		return CipherOverhead + MaxPaddingSize
	}
	return CipherOverhead
}

func (w *AEADChunkWriter) Upstream() any {
	return w.upstream
}

// --- StreamChunkReader & StreamChunkWriter (replaces chunk_length_stream.go) ---

type StreamChunkReader struct {
	upstream      io.Reader
	rs            *rsStreamLenHandle
	chunkMasking  sha3.ShakeHash
	globalPadding sha3.ShakeHash
}

func NewStreamChunkReader(upstream io.Reader, chunkMasking sha3.ShakeHash, globalPadding sha3.ShakeHash) *StreamChunkReader {
	return &StreamChunkReader{
		upstream:      upstream,
		chunkMasking:  chunkMasking,
		globalPadding: globalPadding,
	}
}

func newRsStreamChunkReader(upstream io.Reader, useMasking, usePadding bool, nonce []byte) *StreamChunkReader {
	return &StreamChunkReader{
		upstream: upstream,
		rs:       newRsStreamLenHandle(useMasking, usePadding, nonce),
	}
}

func (r *StreamChunkReader) Read(p []byte) (n int, err error) {
	var length uint16
	err = binary.Read(r.upstream, binary.BigEndian, &length)
	if err != nil {
		return
	}
	var dataLen int
	var paddingLen int
	if r.rs != nil {
		var cDataLen C.int32_t
		var cPad C.size_t
		var cUnmasked C.uint16_t
		C.hiddify_vmess_stream_len_decode(r.rs.h, C.uint16_t(length), &cDataLen, &cPad, &cUnmasked)
		runtime.KeepAlive(r.rs)
		dataLen = int(cDataLen)
		paddingLen = int(cPad)
		length = uint16(cUnmasked)
	} else {
		if r.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(r.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = int(hashCode % 64)
		}
		if r.chunkMasking != nil {
			var hashCode uint16
			common.Must(binary.Read(r.chunkMasking, binary.BigEndian, &hashCode))
			length ^= hashCode
		}
		dataLen = int(length) - paddingLen
	}
	if dataLen < 0 {
		err = E.Extend(ErrBadLengthChunk, "length=", length, ", padding=", paddingLen)
		return
	}
	if dataLen == 0 {
		err = io.EOF
		return
	}
	readLen := len(p)
	if readLen > dataLen {
		readLen = dataLen
	} else if readLen < dataLen {
		return 0, E.Extend(io.ErrShortBuffer, "stream chunk need ", dataLen)
	}
	n, err = io.ReadFull(r.upstream, p[:readLen])
	if err != nil {
		return
	}
	_, err = io.CopyN(io.Discard, r.upstream, int64(paddingLen))
	return
}

func (r *StreamChunkReader) Upstream() any {
	return r.upstream
}

type StreamChunkWriter struct {
	upstream      N.ExtendedWriter
	rs            *rsStreamLenHandle
	hasPadding    bool
	chunkMasking  sha3.ShakeHash
	globalPadding sha3.ShakeHash
}

func NewStreamChunkWriter(upstream io.Writer, chunkMasking sha3.ShakeHash, globalPadding sha3.ShakeHash) *StreamChunkWriter {
	return &StreamChunkWriter{
		upstream:      bufio.NewExtendedWriter(upstream),
		chunkMasking:  chunkMasking,
		globalPadding: globalPadding,
		hasPadding:    globalPadding != nil,
	}
}

func newRsStreamChunkWriter(upstream io.Writer, useMasking, usePadding bool, nonce []byte) *StreamChunkWriter {
	return &StreamChunkWriter{
		upstream:   bufio.NewExtendedWriter(upstream),
		rs:         newRsStreamLenHandle(useMasking, usePadding, nonce),
		hasPadding: usePadding,
	}
}

func (w *StreamChunkWriter) Write(p []byte) (n int, err error) {
	return bufio.WriteBuffer(w, buf.As(p))
}

func (w *StreamChunkWriter) WriteBuffer(buffer *buf.Buffer) error {
	if buffer.IsEmpty() {
		buffer.Release()
		return nil
	}
	dataLen := uint16(buffer.Len())
	var paddingLen uint16
	if w.rs != nil {
		var cWire C.uint16_t
		var cPad C.uint16_t
		C.hiddify_vmess_stream_len_encode(w.rs.h, C.uint16_t(dataLen), &cWire, &cPad)
		runtime.KeepAlive(w.rs)
		dataLen = uint16(cWire)
		paddingLen = uint16(cPad)
	} else {
		if w.globalPadding != nil {
			var hashCode uint16
			common.Must(binary.Read(w.globalPadding, binary.BigEndian, &hashCode))
			paddingLen = hashCode % MaxPaddingSize
			dataLen += paddingLen
		}
		if w.chunkMasking != nil {
			var hashCode uint16
			common.Must(binary.Read(w.chunkMasking, binary.BigEndian, &hashCode))
			dataLen ^= hashCode
		}
	}
	binary.BigEndian.PutUint16(buffer.ExtendHeader(2), dataLen)
	if paddingLen > 0 {
		_, err := buffer.ReadFullFrom(rand.Reader, int(paddingLen))
		if err != nil {
			buffer.Release()
			return err
		}
	}
	return w.upstream.WriteBuffer(buffer)
}

func (w *StreamChunkWriter) FrontHeadroom() int {
	return 2
}

func (w *StreamChunkWriter) RearHeadroom() int {
	if w.hasPadding {
		return MaxPaddingSize
	}
	return 0
}

func (w *StreamChunkWriter) Upstream() any {
	return w.upstream
}

// --- StreamReader & StreamWriter (AES-128-CFB, replaces chunk_stream.go) ---

type StreamReader struct {
	upstream N.ExtendedReader
	rs       *rsCfbHandle
}

func NewStreamReader(upstream io.Reader, key []byte, iv []byte) *StreamReader {
	return &StreamReader{
		upstream: bufio.NewExtendedReader(upstream),
		rs:       newRsCfbHandle(key, iv, true),
	}
}

func (r *StreamReader) Read(p []byte) (n int, err error) {
	n, err = r.upstream.Read(p)
	if err != nil {
		return
	}
	if n > 0 {
		C.hiddify_vmess_cfb_xor(r.rs.h, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.size_t(n))
		runtime.KeepAlive(r.rs)
	}
	return
}

func (r *StreamReader) ReadBuffer(buffer *buf.Buffer) error {
	err := r.upstream.ReadBuffer(buffer)
	if err != nil {
		return err
	}
	b := buffer.Bytes()
	if len(b) > 0 {
		C.hiddify_vmess_cfb_xor(r.rs.h, (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b)))
		runtime.KeepAlive(r.rs)
	}
	return nil
}

func (r *StreamReader) Upstream() any {
	return r.upstream
}

type StreamWriter struct {
	upstream N.ExtendedWriter
	rs       *rsCfbHandle
}

func NewStreamWriter(upstream io.Writer, key []byte, iv []byte) *StreamWriter {
	return &StreamWriter{
		upstream: bufio.NewExtendedWriter(upstream),
		rs:       newRsCfbHandle(key, iv, false),
	}
}

func (w *StreamWriter) Write(p []byte) (n int, err error) {
	if len(p) > 0 {
		C.hiddify_vmess_cfb_xor(w.rs.h, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.size_t(len(p)))
		runtime.KeepAlive(w.rs)
	}
	return w.upstream.Write(p)
}

func (w *StreamWriter) WriteBuffer(buffer *buf.Buffer) error {
	b := buffer.Bytes()
	if len(b) > 0 {
		C.hiddify_vmess_cfb_xor(w.rs.h, (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b)))
		runtime.KeepAlive(w.rs)
	}
	return w.upstream.WriteBuffer(buffer)
}

func (w *StreamWriter) Upstream() any {
	return w.upstream
}

// --- StreamChecksumReader & StreamChecksumWriter (FNV1a-32, replaces chunk_stream_checksum.go) ---

func rsFnv1a32(data []byte) uint32 {
	p, l := rsBytesPtr(data)
	return uint32(C.hiddify_vmess_fnv1a_32(p, l))
}

type StreamChecksumReader struct {
	upstream N.ExtendedReader
}

func NewStreamChecksumReader(reader io.Reader) *StreamChecksumReader {
	return &StreamChecksumReader{bufio.NewExtendedReader(reader)}
}

func (r *StreamChecksumReader) Read(p []byte) (n int, err error) {
	n, err = r.upstream.Read(p)
	if err != nil {
		return
	}
	if n < 4 {
		return 0, ErrInvalidChecksum
	}
	if rsFnv1a32(p[4:n]) != binary.BigEndian.Uint32(p) {
		return 0, ErrInvalidChecksum
	}
	n = copy(p, p[4:n])
	return
}

func (r *StreamChecksumReader) ReadBuffer(buffer *buf.Buffer) error {
	err := r.upstream.ReadBuffer(buffer)
	if err != nil {
		return err
	}
	if buffer.Len() < 4 {
		return ErrInvalidChecksum
	}
	if rsFnv1a32(buffer.From(4)) != binary.BigEndian.Uint32(buffer.To(4)) {
		return ErrInvalidChecksum
	}
	buffer.Advance(4)
	return nil
}

func (r *StreamChecksumReader) Upstream() any {
	return r.upstream
}

type StreamChecksumWriter struct {
	upstream *StreamChunkWriter
}

func NewStreamChecksumWriter(upstream *StreamChunkWriter) *StreamChecksumWriter {
	return &StreamChecksumWriter{upstream}
}

func (w *StreamChecksumWriter) Write(p []byte) (n int, err error) {
	return bufio.WriteBuffer(w, buf.As(p))
}

func (w *StreamChecksumWriter) WriteBuffer(buffer *buf.Buffer) error {
	sum := rsFnv1a32(buffer.Bytes())
	binary.BigEndian.PutUint32(buffer.ExtendHeader(4), sum)
	return w.upstream.WriteBuffer(buffer)
}

func (w *StreamChecksumWriter) FrontHeadroom() int {
	return 4
}

func (w *StreamChecksumWriter) Upstream() any {
	return w.upstream
}

// --- CreateReader & CreateWriter (replaces protocol.go factories) ---

func CreateReader(upstream io.Reader, streamReader io.Reader, requestKey []byte, requestNonce []byte, key []byte, nonce []byte, security byte, option byte) io.Reader {
	usePadding := option&RequestOptionGlobalPadding != 0
	useMasking := option&RequestOptionChunkMasking != 0
	useAuthLen := option&RequestOptionAuthenticatedLength != 0

	switch security {
	case SecurityTypeNone:
		if option&RequestOptionChunkStream != 0 {
			if useAuthLen {
				return newRsAEADChunkReader(upstream, rsAeadAes128Gcm, requestKey, requestNonce, usePadding, nonce)
			}
			return newRsStreamChunkReader(upstream, useMasking, usePadding, nonce)
		}
		return upstream
	case SecurityTypeLegacy:
		if streamReader == nil {
			streamReader = NewStreamReader(upstream, key, nonce)
		}
		if option&RequestOptionChunkStream != 0 {
			return NewStreamChecksumReader(newRsStreamChunkReader(streamReader, useMasking, usePadding, nonce))
		}
		return streamReader
	case SecurityTypeAes128Gcm:
		var chunkReader io.Reader
		if useAuthLen {
			chunkReader = newRsAEADChunkReader(upstream, rsAeadAes128Gcm, requestKey, requestNonce, usePadding, nonce)
		} else {
			chunkReader = newRsStreamChunkReader(upstream, useMasking, usePadding, nonce)
		}
		return NewAes128GcmReader(chunkReader, key, nonce)
	case SecurityTypeChacha20Poly1305:
		var chunkReader io.Reader
		if useAuthLen {
			chunkReader = newRsAEADChunkReader(upstream, rsAeadChacha20Poly1305, requestKey, requestNonce, usePadding, nonce)
		} else {
			chunkReader = newRsStreamChunkReader(upstream, useMasking, usePadding, nonce)
		}
		return NewChacha20Poly1305Reader(chunkReader, key, nonce)
	default:
		panic("unexpected security type")
	}
}

func CreateWriter(upstream io.Writer, streamWriter io.Writer, requestKey []byte, requestNonce []byte, key []byte, nonce []byte, security byte, option byte) io.Writer {
	usePadding := option&RequestOptionGlobalPadding != 0
	useMasking := option&RequestOptionChunkMasking != 0
	useAuthLen := option&RequestOptionAuthenticatedLength != 0

	switch security {
	case SecurityTypeNone:
		if option&RequestOptionChunkStream != 0 {
			if useAuthLen {
				return newRsAEADChunkWriter(upstream, rsAeadAes128Gcm, requestKey, requestNonce, usePadding, nonce)
			}
			return newRsStreamChunkWriter(upstream, useMasking, usePadding, nonce)
		}
		return upstream
	case SecurityTypeLegacy:
		if streamWriter == nil {
			streamWriter = NewStreamWriter(upstream, key, nonce)
		}
		if option&RequestOptionChunkStream != 0 {
			return bufio.NewChunkWriter(NewStreamChecksumWriter(newRsStreamChunkWriter(streamWriter, useMasking, usePadding, nonce)), WriteChunkSize)
		}
		return NewStreamWriter(upstream, key, nonce)
	case SecurityTypeAes128Gcm:
		var writer io.Writer
		if useAuthLen {
			writer = newRsAEADChunkWriter(upstream, rsAeadAes128Gcm, requestKey, requestNonce, usePadding, nonce)
		} else {
			writer = newRsStreamChunkWriter(upstream, useMasking, usePadding, nonce)
		}
		return bufio.NewChunkWriter(NewAes128GcmWriter(writer, key, nonce), WriteChunkSize)
	case SecurityTypeChacha20Poly1305:
		var chunkWriter io.Writer
		if useAuthLen {
			chunkWriter = newRsAEADChunkWriter(upstream, rsAeadChacha20Poly1305, requestKey, requestNonce, usePadding, nonce)
		} else {
			chunkWriter = newRsStreamChunkWriter(upstream, useMasking, usePadding, nonce)
		}
		return bufio.NewChunkWriter(NewChacha20Poly1305Writer(chunkWriter, key, nonce), WriteChunkSize)
	default:
		panic("unexpected security type")
	}
}

// --- XUDPConn (replaces xudp.go) ---

var _ N.EarlyWriter = (*XUDPConn)(nil)

type XUDPConn struct {
	net.Conn
	writer         N.ExtendedWriter
	destination    M.Socksaddr
	requestWritten bool
}

func NewXUDPConn(conn net.Conn, destination M.Socksaddr) *XUDPConn {
	return &XUDPConn{
		Conn:        conn,
		writer:      bufio.NewExtendedWriter(conn),
		destination: destination,
	}
}

func (c *XUDPConn) Read(p []byte) (n int, err error) {
	n, _, err = c.ReadFrom(p)
	return
}

func (c *XUDPConn) Write(p []byte) (n int, err error) {
	return c.WriteTo(p, c.destination)
}

func (c *XUDPConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *XUDPConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	var destination M.Socksaddr
	destination, err = c.ReadPacket(buffer)
	if err != nil {
		return
	}
	if destination.IsFqdn() {
		addr = destination
	} else {
		addr = destination.UDPAddr()
	}
	n = buffer.Len()
	return
}

func (c *XUDPConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	start := buffer.Start()
	var length uint16
	var payloadLen uint16
	var havePayloadLen bool
	for {
		havePayloadLen = false
		_, err = buffer.ReadFullFrom(c.Conn, 6)
		if err != nil {
			return
		}
		err = binary.Read(buffer, binary.BigEndian, &length)
		if err != nil {
			return
		}
		if length < 4 {
			return M.Socksaddr{}, E.New("invalid frame length: ", length)
		}
		var header []byte
		header, err = buffer.ReadBytes(4)
		if err != nil {
			return
		}
		switch header[2] {
		case StatusNew:
			return M.Socksaddr{}, E.New("unexpected frame new")
		case StatusKeep:
			if length != 4 {
				_, err = buffer.ReadFullFrom(c.Conn, int(length)-2)
				if err != nil {
					return
				}
				tail := buffer.Bytes()
				tp, tl := rsBytesPtr(tail)
				var addrType C.uint8_t
				var port C.uint16_t
				var cPayloadLen C.uint16_t
				var outAddr, outErr C.HiddifyBuf
				rc := C.hiddify_vmess_xudp_parse_keep_tail(tp, tl, &addrType, &port, &cPayloadLen, &outAddr, &outErr)
				if rc != 0 {
					return M.Socksaddr{}, rsTakeError(outErr, "invalid xudp keep frame")
				}
				addrBytes := rsTakeBytes(outAddr)
				switch addrType {
				case 1:
					var b [4]byte
					copy(b[:], addrBytes)
					destination = M.Socksaddr{Addr: netip.AddrFrom4(b), Port: uint16(port)}
				case 3:
					var b [16]byte
					copy(b[:], addrBytes)
					destination = M.Socksaddr{Addr: netip.AddrFrom16(b), Port: uint16(port)}
				case 2:
					destination = M.Socksaddr{Fqdn: string(addrBytes), Port: uint16(port)}
				}
				destination = destination.Unwrap()
				payloadLen = uint16(cPayloadLen)
				havePayloadLen = true
			} else {
				_, err = buffer.ReadFullFrom(c.Conn, 2)
				if err != nil {
					return
				}
				destination = c.destination
			}
		case StatusEnd:
			return M.Socksaddr{}, io.EOF
		case StatusKeepAlive:
		default:
			return M.Socksaddr{}, E.New("unexpected frame: ", header[2])
		}
		if header[3]&2 == 2 {
			return M.Socksaddr{}, E.Cause(net.ErrClosed, "remote closed")
		}
		if header[3]&1 == 1 {
			break
		}
		buffer.Resize(start, 0)
	}
	if !havePayloadLen {
		err = binary.Read(buffer, binary.BigEndian, &payloadLen)
		if err != nil {
			return
		}
	}
	buffer.Resize(start, 0)
	_, err = buffer.ReadFullFrom(c.Conn, int(payloadLen))
	return
}

func (c *XUDPConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return bufio.WritePacketBuffer(c, buf.As(p), M.SocksaddrFromNet(addr))
}

func (c *XUDPConn) frontHeadroom(addrLen int) int {
	return 7 + addrLen + 2
}

func (c *XUDPConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	dataLen := buffer.Len()
	var addrType uint8
	var addrBytes []byte
	if destination.IsFqdn() {
		addrType = 2
		addrBytes = []byte(destination.Fqdn)
	} else if destination.Addr.Is4() {
		addrType = 1
		a := destination.Addr.As4()
		addrBytes = a[:]
	} else if destination.Addr.Is4In6() {
		addrType = 1
		a := destination.Addr.Unmap().As4()
		addrBytes = a[:]
	} else {
		addrType = 3
		a := destination.Addr.As16()
		addrBytes = a[:]
	}
	var isNew C.uint8_t
	if !c.requestWritten {
		isNew = 1
	}
	ap, al := rsBytesPtr(addrBytes)
	var outHdr, outErr C.HiddifyBuf
	rc := C.hiddify_vmess_xudp_encode_header(isNew, C.uint8_t(addrType), ap, al, C.uint16_t(destination.Port), C.uint16_t(dataLen), &outHdr, &outErr)
	if rc != 0 {
		buffer.Release()
		return rsTakeError(outErr, "xudp encode header failed")
	}
	hdr := rsTakeBytes(outHdr)
	copy(buffer.ExtendHeader(len(hdr)), hdr)
	c.requestWritten = true
	return c.writer.WriteBuffer(buffer)
}

func (c *XUDPConn) FrontHeadroom() int {
	return c.frontHeadroom(M.MaxSocksaddrLength)
}

func (c *XUDPConn) NeedHandshakeForWrite() bool {
	return !c.requestWritten
}

func (c *XUDPConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *XUDPConn) Upstream() any {
	return c.Conn
}

func newAesGcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	common.Must(err)
	outCipher, err := cipher.NewGCM(block)
	common.Must(err)
	return outCipher
}

func newAesStream(key []byte, iv []byte, stream func(block cipher.Block, iv []byte) cipher.Stream) cipher.Stream {
	block, err := aes.NewCipher(key)
	common.Must(err)
	return stream(block, iv)
}

func newChacha20Poly1305(key []byte) cipher.AEAD {
	outCipher, err := chacha20poly1305.New(key)
	common.Must(err)
	return outCipher
}
