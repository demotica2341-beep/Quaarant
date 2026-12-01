package firecracker

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/demotica2341-beep/Quaarant/internal/agentproto"
	"github.com/demotica2341-beep/Quaarant/internal/events"
)

// The guest is untrusted (invariant 3): everything qtd parses from its agent is fuzzed here.

func wire(frames ...[]byte) []byte { return bytes.Join(frames, nil) }

func fr(t agentproto.FrameType, payload string) []byte {
	var b bytes.Buffer
	_ = agentproto.WriteFrame(&b, t, []byte(payload))
	return b.Bytes()
}

// FuzzReadResult: the agent's answer to configure, sync, copy-in, ping.
func FuzzReadResult(f *testing.F) {
	f.Add(fr(agentproto.FrameResult, `{"version":"v1","kernel":"6.18","resets":1}`))
	f.Add(fr(agentproto.FrameError, `{"message":"`+strings.Repeat("A", 5000)+`"}`))
	f.Add(fr(agentproto.FrameData, `x`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := readResult(bytes.NewReader(data))
		if err != nil && len(err.Error()) > 1024 {
			t.Fatalf("an error of %d bytes: the guest's message must be truncated", len(err.Error()))
		}
	})
}

// FuzzReadManifest: the guest's file list for `qt diff A B`. Whatever it sends, qtd keeps only
// bounded, absolute paths, and stops reading.
func FuzzReadManifest(f *testing.F) {
	f.Add(wire(fr(agentproto.FrameEntries, `[{"p":"/etc/x","t":"f","m":420,"s":3,"h":"ab"}]`), fr(agentproto.FrameResult, `{}`)))
	f.Add(wire(fr(agentproto.FrameEntries, `[{"p":"relative"},{"p":"/ok","l":"`+strings.Repeat("l", 5000)+`"}]`), fr(agentproto.FrameResult, `{}`)))
	f.Add(wire(fr(agentproto.FrameEntries, `[]`), fr(agentproto.FrameEntries, `[]`), fr(agentproto.FrameError, `{"message":"no"}`)))
	f.Add(fr(agentproto.FrameEvent, `{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		es, err := readManifest(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(es) > agentproto.MaxEntries {
			t.Fatalf("%d entries, limit %d", len(es), agentproto.MaxEntries)
		}
		for _, e := range es {
			if !strings.HasPrefix(e.Path, "/") || len(e.Path) > 4096 || len(e.SHA256) > 64 || len(e.Link) > 4096 {
				t.Fatalf("kept an entry that fails the checks: %+v", e)
			}
		}
	})
}

// FuzzGuestEvent: an event the guest claims, through the same path the event log takes:
// decode strictly, accept only exec and file kinds, build the event, validate it against the
// schema. No panic, and nothing else gets in.
func FuzzGuestEvent(f *testing.F) {
	f.Add("exec", []byte(`{"pid":5,"ppid":1,"uid":65534,"path":"/bin/sh","argv":["sh","-c","x"]}`))
	f.Add("file", []byte(`{"op":"write","path":"/tmp/f","pid":5,"bytes":5}`))
	f.Add("net", []byte(`{"op":"connect","dst_ip":"1.2.3.4","dst_port":443,"allowed":true}`))
	f.Add("honeytoken", []byte(`{}`))
	f.Add("exec", []byte(`{"pid":1,"unknown_field":true}`))
	f.Fuzz(func(t *testing.T, kind string, data []byte) {
		p, err := guestPayload(agentproto.Event{Kind: kind, Data: data})
		if err != nil {
			return
		}
		if k := p.Kind(); k != events.KindExec && k != events.KindFile {
			t.Fatalf("accepted a %q event from a guest", k)
		}
		ev, err := events.New("0123456789ab", events.SourceGuest, time.Unix(1_800_000_000, 0).UTC(), p)
		if err != nil {
			return
		}
		line, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		_, _ = events.Validate(line)
	})
}

// A guest that keeps sending entries qtd drops (or empty frames) is cut off, not read forever.
func TestReadManifestBoundsWhatTheGuestSends(t *testing.T) {
	for name, payload := range map[string]string{
		"empty frames":    `[]`,
		"skipped entries": `[{"p":"relative"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			one := fr(agentproto.FrameEntries, payload)
			stream := bytes.Repeat(one, agentproto.MaxEntries+1)
			stream = append(stream, fr(agentproto.FrameResult, `{}`)...)
			if _, err := readManifest(bytes.NewReader(stream)); err == nil || !strings.Contains(err.Error(), "too many entries") {
				t.Fatalf("%d frames of %s: %v, want too many entries", agentproto.MaxEntries+1, payload, err)
			}
		})
	}
}
