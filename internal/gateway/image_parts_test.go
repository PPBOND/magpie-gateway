package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"github.com/yetone/magpie/internal/access"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestImageBatch(t *testing.T) {
	freshDicts(t)
	s, err := openParts(filepath.Join(t.TempDir(), "parts"), make([]byte, 32), 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	call := func(kind string, data []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/magpie/image-cache", bytes.NewReader(data))
		r = r.WithContext(access.WithIdentity(r.Context(), access.Identity{KeyID: "k"}))
		r.Header.Set("User-Agent", "magpie/test")
		r.Header.Set(dictSessionHeader, "00000000000000000000000000000000")
		r.Header.Set(BodyDigestHeader, sfBinary(sha256.Sum256(data)))
		r.Header.Set("X-Magpie-Images", kind)
		w := httptest.NewRecorder()
		s.serve(w, r)
		return w
	}
	var list, batch, encoded []byte
	for i := range batchParts {
		part := bytes.Repeat([]byte{byte(i)}, partLimit-i)
		sum := sha256.Sum256(part)
		list = append(list, sum[:]...)
		batch = binary.BigEndian.AppendUint32(batch, uint32(len(part)))
		batch = append(batch, part...)
		encoded = base64.StdEncoding.AppendEncode(encoded, part)
	}
	for _, bad := range [][]byte{batch[:len(batch)-1], append(batch, 0, 0, 0, 1, 1), {0, 0, 0, 0}, {255, 255, 255, 255}} {
		if call("batch-v1", bad).Code != 400 || s.used != 0 {
			t.Fatal("invalid batch")
		}
	}
	w := call("prepare-v1", list)
	if w.Code != 200 || w.Header().Get("X-Magpie-Image-Batch") != "8" {
		t.Fatal("missing capability")
	}
	if call("batch-v1", batch).Code != 204 || call("batch-v1", batch).Code != 204 {
		t.Fatal("batch retry")
	}
	w = call("prepare-v1", list)
	if w.Code != 204 || w.Header().Get(KeptBodyHeader) != sfBinary(sha256.Sum256(encoded)) {
		t.Fatal("wrong reconstructed dictionary")
	}
}

func TestImagePartsRestart(t *testing.T) {
	freshDicts(t)
	path := filepath.Join(t.TempDir(), "parts")
	key := bytes.Repeat([]byte{31}, 32)
	open := func() *imageParts {
		s, err := openParts(path, key, 128<<10)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	const session = "00000000000000000000000000000000"
	raw := bytes.Repeat([]byte("private screenshot"), 2100)
	sum := sha256.Sum256(raw)
	call := func(id, sid, kind string, data []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/magpie/image-cache", bytes.NewReader(data))
		r = r.WithContext(access.WithIdentity(r.Context(), access.Identity{KeyID: id}))
		r.Header.Set("User-Agent", "magpie/test")
		r.Header.Set(dictSessionHeader, sid)
		r.Header.Set(BodyDigestHeader, sfBinary(sum))
		r.Header.Set("X-Magpie-Images", kind+"-v1")
		w := httptest.NewRecorder()
		s.serve(w, r)
		return w
	}
	if call("", session, "put", raw).Code != 403 || call("k", session, "put", raw[1:]).Code != 400 || call("k", session, "put", raw).Code != 204 {
		t.Fatal("write or authorization")
	}
	s = open()
	list := append(sum[:], sum[:]...)
	for _, w := range []*httptest.ResponseRecorder{call("k2", session, "prepare", list), call("k", "1"+session[1:], "prepare", list)} {
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), []byte{1, 1}) {
			t.Fatal("scope")
		}
	}
	w := call("k", session, "prepare", list)
	want := bytes.Repeat([]byte(base64.StdEncoding.EncodeToString(raw)), 2)
	if w.Code != 204 || w.Header().Get(KeptBodyHeader) != sfBinary(sha256.Sum256(want)) {
		t.Fatalf("restart: %v", w)
	}
	files, err := os.ReadDir(path)
	if err != nil || len(files) != 1 {
		t.Fatal("file count")
	}
	file := filepath.Join(path, files[0].Name())
	b, err := os.ReadFile(file)
	if err != nil || bytes.Contains(b, raw[:100]) {
		t.Fatal("plaintext")
	}
	b[40] ^= 1
	if os.WriteFile(file, b, 0600) != nil || call("k", session, "prepare", list).Code != 200 {
		t.Fatal("tamper")
	}
	if call("k", session, "put", raw).Code != 204 {
		t.Fatal("repair")
	}
	s.now = func() time.Time { return time.Now().Add(partLife) }
	if call("k", session, "prepare", list).Code != 200 || !s.sweep(0) || s.used != 0 {
		t.Fatal("expiry")
	}
	s.now = time.Now
	for i := range 10 {
		raw[0] = byte(i)
		if !s.save("k", raw) || s.used > s.limit {
			t.Fatal("cap")
		}
	}
}
