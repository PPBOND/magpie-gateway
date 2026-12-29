package gateway

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/access"
)

// The optional side channel prepares an ordinary DCZ dictionary. It cannot run a model.
const partLimit = 96 << 10
const batchParts = 8
const imagePartCount = 512
const partLife = 24 * time.Hour

type imageParts struct {
	mu          sync.Mutex
	dir         string
	aead        cipher.AEAD
	used, limit int64
	now         func() time.Time
}

var imageStore = sync.OnceValue(func() *imageParts {
	key, err := os.ReadFile("/config/state/image-cache.key")
	if err != nil || len(key) != 32 {
		return nil
	}
	s, err := openParts("/config/cache/image-parts", key, 512<<20)
	if err != nil {
		return nil
	}
	go func() {
		for range time.Tick(time.Minute) {
			s.mu.Lock()
			s.sweep(0)
			s.mu.Unlock()
		}
	}()
	return s
})

func openParts(dir string, key []byte, limit int64) (*imageParts, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe image cache directory")
	}
	s := &imageParts{dir: dir, aead: a, limit: limit, now: time.Now}
	if !s.sweep(0) {
		return nil, errors.New("image cache unavailable")
	}
	return s, nil
}

// Bound both allocated space and file count even for many short final blocks.
func partCost(n int64) int64 { return max(16384, (n+4095)&^4095) }
func (s *imageParts) sweep(reserve int64) bool {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return false
	}
	var entries []os.FileInfo
	var used int64
	for _, f := range files {
		st, err := f.Info()
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
		entries = append(entries, st)
		used += partCost(st.Size())
	}
	slices.SortFunc(entries, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	now := s.now()
	for _, f := range entries {
		if used+reserve <= s.limit && now.Sub(f.ModTime()) < partLife-time.Minute && !f.ModTime().After(now) {
			break
		}
		if err := os.Remove(filepath.Join(s.dir, f.Name())); err != nil {
			return false
		}
		used -= partCost(f.Size())
	}
	s.used = used
	return used+reserve <= s.limit
}

func partName(scope string, sum []byte) string {
	h := sha256.New()
	h.Write([]byte(scope))
	h.Write(sum)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *imageParts) read(name string, sum []byte) []byte {
	path := filepath.Join(s.dir, name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > partLimit+64 || st.Size() < int64(8+s.aead.Overhead()) {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 8 {
		return nil
	}
	plain, err := s.aead.Open(nil, nil, data[8:], append([]byte(name), data[:8]...))
	age := s.now().Sub(time.Unix(int64(binary.BigEndian.Uint64(data[:8])), 0))
	if err != nil || age < 0 || age >= partLife || len(plain) > partLimit || sha256.Sum256(plain) != [32]byte(sum) {
		return nil
	}
	return plain
}
func (s *imageParts) save(scope string, raw []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := sha256.Sum256(raw)
	name := partName(scope, sum[:])
	if s.read(name, sum[:]) != nil {
		return true
	}
	path := filepath.Join(s.dir, name)
	if err := os.Remove(path); err == nil {
		if !s.sweep(0) {
			return false
		}
	} else if !os.IsNotExist(err) {
		return false
	}
	stamp := binary.BigEndian.AppendUint64(nil, uint64(s.now().Unix()))
	data := s.aead.Seal(stamp, nil, raw, append([]byte(name), stamp...))
	size := partCost(int64(len(data)))
	if s.used+size > s.limit && !s.sweep(size) {
		return false
	}
	s.used += size
	return os.WriteFile(path, data, 0600) == nil
}

// Each digest identifies a binary piece. Independently re-encoding it preserves
// the original base64 when all non-final pieces are a multiple of three bytes.
func (s *imageParts) assemble(scope string, list []byte) ([]byte, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	missing := make([]byte, len(list)/32)
	var dict []byte
	for i := range missing {
		sum := list[i*32 : (i+1)*32]
		b := s.read(partName(scope, sum), sum)
		if b == nil {
			missing[i] = 1
			dict = nil
			continue
		}
		if i == 0 || dict != nil {
			if i == 0 {
				dict = make([]byte, 0, min(dictMax, len(missing)*128<<10))
			}
			if len(dict)+base64.StdEncoding.EncodedLen(len(b)) > dictMax {
				return nil, nil
			}
			dict = base64.StdEncoding.AppendEncode(dict, b)
		}
	}
	return dict, missing
}
func (s *imageParts) serve(w http.ResponseWriter, r *http.Request) {
	who := access.Caller(r.Context())
	session := r.Header.Get(dictSessionHeader)
	if s == nil || !magpieAsks(r) || who.KeyID == "" || who.ModelsOff() || who.ReadOnly || who.Browser ||
		len(session) != 32 || strings.Trim(session, "0123456789abcdef") != "" || r.Method != "POST" {
		w.WriteHeader(403)
		return
	}
	scope := dictScope(r)
	user := scope + "\x00" + session
	kind := r.Header.Get("X-Magpie-Images")
	limit := imagePartCount * 32
	if kind == "batch-v1" {
		limit = batchParts * (partLimit + 4)
	} else if kind == "put-v1" {
		limit = partLimit
	}
	if r.ContentLength <= 0 || r.ContentLength > int64(limit) {
		w.WriteHeader(413)
		return
	}
	b, status, err := readBoundedRequestBody(w, r, requestLimits{body: int64(limit)})
	if err != nil {
		w.WriteHeader(status)
		return
	}
	if len(b) == 0 || len(b) > limit {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch kind {
	case "put-v1", "batch-v1":
		sum, ok := parseSFBinary(r.Header.Get(BodyDigestHeader))
		if !ok || sha256.Sum256(b) != sum {
			w.WriteHeader(400)
			return
		}
		// Validate all lengths before publishing any chunk. A failed write
		// can be retried because each chunk is keyed by its own digest.
		var parts [batchParts][]byte
		n := 0
		if kind == "put-v1" {
			parts[0], n = b, 1
		} else {
			for len(b) > 0 {
				if len(b) < 4 || n == len(parts) {
					w.WriteHeader(400)
					return
				}
				size := binary.BigEndian.Uint32(b)
				b = b[4:]
				if size == 0 || size > partLimit || int(size) > len(b) {
					w.WriteHeader(400)
					return
				}
				parts[n], b = b[:size], b[size:]
				n++
			}
		}
		for _, part := range parts[:n] {
			if !s.save(user, part) {
				w.WriteHeader(507)
				return
			}
		}
		w.Header().Set("X-Magpie-Images", "v1")
		w.WriteHeader(204)
	case "prepare-v1":
		if len(b)%32 != 0 {
			w.WriteHeader(400)
			return
		}
		dict, missing := s.assemble(user, b)
		if missing == nil {
			w.WriteHeader(413)
			return
		}
		w.Header().Set("X-Magpie-Images", "v1")
		if len(dict) >= dictMin {
			w.Header().Set(KeptBodyHeader, sfBinary(heldDicts.put(scope, session, dict)))
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Magpie-Image-Batch", strconv.Itoa(batchParts))
		w.Write(missing)
	default:
		w.WriteHeader(400)
	}
}
