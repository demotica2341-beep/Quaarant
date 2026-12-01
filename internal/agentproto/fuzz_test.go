package agentproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// frame builds one wire frame (the fuzzers' seeds).
func frame(t FrameType, payload []byte) []byte {
	var b bytes.Buffer
	_ = WriteFrame(&b, t, payload)
	return b.Bytes()
}

// FuzzReadFrame: any bytes from the other side (a guest, for qtd) are read as frames without
// panicking, and no frame is ever longer than the limit asked for, whatever its header says.
func FuzzReadFrame(f *testing.F) {
	f.Add(frame(FrameResult, []byte(`{"version":"v1"}`)))
	f.Add(append(frame(FrameData, []byte("abc")), frame(FrameEOF, nil)...))
	huge := []byte{byte(FrameData), 0xff, 0xff, 0xff, 0xff} // claims 4 GiB
	f.Add(huge)
	f.Add([]byte{byte(FrameData), 0, 0, 4, 1, 'x'}) // claims 1025, has 1
	f.Fuzz(func(t *testing.T, data []byte) {
		const max = 1024
		if len(data) >= 5 && binary.BigEndian.Uint32(data[1:5]) > max {
			if _, _, err := ReadFrame(bytes.NewReader(data), max); !errors.Is(err, ErrFrameTooLarge) {
				t.Fatalf("a header claiming %d bytes gave %v, want ErrFrameTooLarge (before allocating)", binary.BigEndian.Uint32(data[1:5]), err)
			}
		}
		r := bytes.NewReader(data)
		for range 4096 {
			_, p, err := ReadFrame(r, max)
			if err != nil {
				return
			}
			if len(p) > max {
				t.Fatalf("frame of %d bytes, limit %d", len(p), max)
			}
		}
	})
}

// FuzzFrameRoundTrip: what WriteFrame writes, ReadFrame reads back exactly.
func FuzzFrameRoundTrip(f *testing.F) {
	f.Add(byte(FrameData), []byte("hello"))
	f.Add(byte(FrameEOF), []byte{})
	f.Fuzz(func(t *testing.T, typ byte, payload []byte) {
		var b bytes.Buffer
		if err := WriteFrame(&b, FrameType(typ), payload); err != nil {
			if len(payload) <= MaxFrame {
				t.Fatalf("write %d bytes: %v", len(payload), err)
			}
			return
		}
		got, p, err := ReadFrame(&b, MaxFrame)
		if err != nil || got != FrameType(typ) || !bytes.Equal(p, payload) {
			t.Fatalf("round trip: type %d->%d, %d->%d bytes, %v", typ, got, len(payload), len(p), err)
		}
	})
}

// FuzzDataReader: a data stream (copy-out tar, exec output) ends in data, EOF or an error:
// never a panic, a hang on finite input, or more bytes than its Data frames carried.
func FuzzDataReader(f *testing.F) {
	f.Add(append(frame(FrameData, []byte("tar bytes")), frame(FrameEOF, nil)...))
	f.Add(append(frame(FrameData, []byte("x")), frame(FrameError, []byte(`{"message":"boom"}`))...))
	f.Add(frame(FrameResult, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		n, err := io.Copy(io.Discard, DataReader(bytes.NewReader(data)))
		if n > int64(len(data)) {
			t.Fatalf("read %d bytes out of a %d-byte stream", n, len(data))
		}
		_ = err
	})
}

// FuzzDecode: every message type either side decodes, from any payload.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{
		`{"op":"exec","exec":{"argv":["sh"]}}`, `{"op":"configure","configure":{"hostname":"x","net":{"addr":"10.0.0.2/30"}}}`,
		`{"version":"v1","resets":1}`, `{"message":"boom"}`, `{"kind":"exec","data":{"pid":1}}`,
		`[{"p":"/a","t":"f","m":420,"s":1,"h":"ab"}]`, `{"code":0}`, `null`, `[`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(_ *testing.T, payload []byte) {
		var req Request
		_ = Decode(payload, &req)
		var res Result
		_ = Decode(payload, &res)
		var e Error
		_ = Decode(payload, &e)
		var ev Event
		_ = Decode(payload, &ev)
		var es []Entry
		_ = Decode(payload, &es)
		var x Exit
		_ = Decode(payload, &x)
	})
}
