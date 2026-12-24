package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type obj = map[string]any

type box struct {
	t    *testing.T
	s    *store
	h    http.Handler
	path string
	now  time.Time
}

func newBox(t *testing.T) *box {
	b := &box{t: t, path: filepath.Join(t.TempDir(), "send.db"), now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	s, err := openStore(b.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	s.now = func() time.Time { return b.now }
	b.s, b.h = s, handler(s, false, false)
	return b
}

func (b *box) call(body obj, from string) (int, obj) {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/api/send", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = from
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	out := obj{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		b.t.Fatalf("not json: %s", w.Body)
	}
	return w.Code, out
}

func proof(c string) (p, hash string) {
	raw := []byte(strings.Repeat(c, 32))
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(raw), hex.EncodeToString(sum[:])
}

const me = "10.0.0.1:5000"

var text = strings.Repeat("SeCrEtTeXt", 1000)

func (b *box) create(more obj) string {
	_, h := proof("a")
	_, st := proof("s")
	body := obj{"op": "create", "data": text, "proofHash": h, "statusHash": st, "ttl": "hour"}
	for k, v := range more {
		body[k] = v
	}
	code, r := b.call(body, me)
	if code != 200 {
		b.t.Fatalf("create: %d %v", code, r)
	}
	return r["id"].(string)
}

func (b *box) do(op, id, with string, more obj) (int, obj) {
	p, _ := proof(with)
	body := obj{"op": op, "id": id, "proof": p}
	for k, v := range more {
		body[k] = v
	}
	return b.call(body, me)
}

func (b *box) onDisk() bool {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		b.t.Fatal(err)
	}
	return bytes.Contains(raw, []byte("SeCrEtTeXtSeCrEtTeXt"))
}

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

func TestOpensOnceAndLeavesNothingOnDisk(t *testing.T) {
	b := newBox(t)
	id := b.create(nil)
	expect(t, "stored", b.onDisk(), true)
	_, r := b.do("peek", id, "a", nil)
	expect(t, "peek", r["state"], "ready")
	code, r := b.do("open", id, "x", nil)
	expect(t, "wrong proof", code, 404)
	expect(t, "wrong proof", r["error"], "broken")
	_, r = b.do("open", id, "a", nil)
	expect(t, "data", r["data"], text)
	expect(t, "left", r["viewsLeft"], 0.0)
	_, r = b.do("open", id, "a", nil)
	expect(t, "second", r["state"], "opened")
	expect(t, "no second copy", r["data"], nil)
	expect(t, "wiped", b.onDisk(), false)
	if _, err := os.Stat(b.path + "-wal"); err == nil {
		t.Fatal("a write-ahead log would keep a copy")
	}
}

func TestManyClearedTextsLeaveNoPieces(t *testing.T) {
	b := newBox(t)
	ctx := t.Context()
	pr, h := proof("a")
	st, sh := proof("s")
	marks, ids := []string{}, []string{}
	for i := range 2000 {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		mark := hex.EncodeToString(sum[:16])
		id, _, err := b.s.create(ctx, newSecret{Data: mark + strings.Repeat("x", []int{347, 347, 347, 760, 4100}[i%5]), ProofHash: h, StatusHash: sh, TTL: "hour", Views: 2})
		if err != nil {
			t.Fatal(err)
		}
		marks, ids = append(marks, mark), append(ids, id)
	}
	left := func(from int) (n int) {
		raw, err := os.ReadFile(b.path)
		if err != nil {
			t.Fatal(err)
		}
		for i := from; i < len(marks); i += 2 {
			if bytes.Contains(raw, []byte(marks[i])) {
				n++
			}
		}
		return
	}
	expect(t, "stored", left(0)+left(1), 2000)
	// half of them, so that cleared rows share pages with live ones
	for i := 0; i < len(ids); i += 2 {
		if i%4 == 0 {
			if _, err := b.s.status(ctx, ids[i], st, true); err != nil {
				t.Fatal(err)
			}
			continue
		}
		for range 2 {
			data, _, _, err := b.s.open(ctx, ids[i], pr, "")
			if err != nil || !strings.HasPrefix(data, marks[i]) {
				t.Fatalf("open: %.40q %v", data, err)
			}
		}
	}
	expect(t, "pieces of cleared texts", left(0), 0)
	expect(t, "live texts", left(1), 1000)
}

func TestFullStoreSaysBusy(t *testing.T) {
	b := newBox(t)
	if _, err := b.s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		INSERT INTO secrets (id, proof_hash, data, created_at, expires_at, views_left, views_total) SELECT 'x'||i, '', 'x', 0, ?, 1, 1 FROM n`, maxTexts, b.now.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	_, h := proof("a")
	body := obj{"op": "create", "data": text, "proofHash": h, "ttl": "hour"}
	code, r := b.call(body, me)
	expect(t, "full", code, 503)
	expect(t, "full", r["error"], "busy")
	b.now = b.now.Add(2 * time.Hour)
	code, _ = b.call(body, me)
	expect(t, "room again", code, 200)
}

func TestLastViewGoesToOneOfMany(t *testing.T) {
	b := newBox(t)
	id := b.create(obj{"views": 3})
	var got sync.Map
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if _, r := b.do("open", id, "a", nil); r["data"] != nil {
				got.Store(i, r["viewsLeft"])
			}
		})
	}
	wg.Wait()
	n := 0
	got.Range(func(_, _ any) bool { n++; return true })
	expect(t, "views given", n, 3)
}

func TestFiveWrongPassphrasesDelete(t *testing.T) {
	b := newBox(t)
	good, h := proof("p")
	bad, _ := proof("q")
	pass := obj{"pass": obj{"salt": strings.Repeat("A", 22), "hash": h}}
	id := b.create(pass)
	_, r := b.do("open", id, "a", nil)
	expect(t, "without a passphrase", r["state"], "ready")
	for range 4 {
		code, r := b.do("open", id, "a", obj{"check": bad})
		expect(t, "wrong", code, 403)
		expect(t, "wrong", r["error"], "wrong_pass")
	}
	_, r = b.do("peek", id, "a", nil)
	expect(t, "tries", r["pass"].(obj)["triesLeft"], 1.0)
	_, r = b.do("open", id, "a", obj{"check": bad})
	expect(t, "fifth", r["state"], "locked")
	_, r = b.do("open", id, "a", obj{"check": good})
	expect(t, "too late", r["data"], nil)
	expect(t, "wiped", b.onDisk(), false)

	id = b.create(pass)
	_, r = b.do("open", id, "a", obj{"check": good})
	expect(t, "right passphrase", r["data"], text)
}

func TestNothingOfThePassphraseOutlivesTheText(t *testing.T) {
	good, h := proof("p")
	bad, _ := proof("q")
	for name, end := range map[string]func(b *box, id string){
		"last view": func(b *box, id string) { b.do("open", id, "a", obj{"check": good}) },
		"deleted":   func(b *box, id string) { b.do("destroy", id, "s", nil) },
		"locked": func(b *box, id string) {
			for range 5 {
				b.do("open", id, "a", obj{"check": bad})
			}
		},
	} {
		b := newBox(t)
		id := b.create(obj{"pass": obj{"salt": strings.Repeat("A", 22), "hash": h}})
		left := func() (n int) {
			if err := b.s.db.QueryRow("SELECT COUNT(pass_salt) + COUNT(pass_hash) FROM secrets WHERE id = ?", id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return
		}
		expect(t, name+": before", left(), 2)
		end(b, id)
		expect(t, name+": after", left(), 0)
	}
}

func TestStatusLinkSeesAndDeletesButNeverReads(t *testing.T) {
	b := newBox(t)
	id := b.create(nil)
	code, _ := b.do("status", id, "a", nil)
	expect(t, "open link is not a status link", code, 404)
	code, _ = b.do("open", id, "s", nil)
	expect(t, "status link cannot open", code, 404)
	_, r := b.do("destroy", id, "s", nil)
	expect(t, "destroy", r["state"], "destroyed")
	expect(t, "wiped", b.onDisk(), false)
	_, r = b.do("open", id, "a", nil)
	expect(t, "after", r["state"], "destroyed")
}

func TestTimeRunsOut(t *testing.T) {
	b := newBox(t)
	id := b.create(nil)
	b.now = b.now.Add(time.Hour)
	code, r := b.do("open", id, "a", nil)
	expect(t, "late", code, 404)
	expect(t, "late", r["error"], "gone")
	if err := b.s.purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, "wiped", b.onDisk(), false)
}

func TestRefusesBadInput(t *testing.T) {
	b := newBox(t)
	_, h := proof("a")
	for name, body := range map[string]obj{
		"short data": {"op": "create", "data": "abc", "proofHash": h, "ttl": "day"},
		"long data":  {"op": "create", "data": strings.Repeat("a", 14_201), "proofHash": h, "ttl": "day"},
		"ttl":        {"op": "create", "data": text, "proofHash": h, "ttl": "year"},
		"views":      {"op": "create", "data": text, "proofHash": h, "ttl": "day", "views": 0},
		"html":       {"op": "create", "data": text + "<script>", "proofHash": h, "ttl": "day"},
		"id":         {"op": "peek", "id": "' OR 1=1 --", "proof": strings.Repeat("a", 43)},
		"op":         {"op": "ask"},
	} {
		code, _ := b.call(body, me)
		expect(t, name, code, 400)
	}
	r := httptest.NewRequest("POST", "/api/send", strings.NewReader(`{"op":"peek"}`))
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	expect(t, "a form of another site", w.Code, 415)
}

func TestDailyLimitCoversTheWholeCustomer(t *testing.T) {
	b := newBox(t)
	_, h := proof("a")
	body := obj{"op": "create", "data": text, "proofHash": h, "ttl": "hour"}
	for i := range createPerDay * 3 {
		code, _ := b.call(body, fmt.Sprintf("[2001:db8:1:%x::1]:1", i))
		expect(t, "another /64", code, 200)
	}
	code, _ := b.call(body, "[2001:db8:1:ffff::1]:1")
	expect(t, "the same /48", code, 429)
	code, _ = b.call(body, "[2001:db8:2::1]:1")
	expect(t, "the next /48", code, 200)
	expect(t, "ipv4", site("203.0.113.7"), "203.0.113.7")
}

func TestLimitsCountTheNetwork(t *testing.T) {
	b := newBox(t)
	_, h := proof("a")
	body := obj{"op": "create", "data": text, "proofHash": h, "ttl": "hour"}
	for range 20 {
		code, _ := b.call(body, "[2001:db8:1:1::1]:1")
		expect(t, "within the limit", code, 200)
	}
	code, _ := b.call(body, "[2001:db8:1:1:ffff::2]:1")
	expect(t, "same /64", code, 429)
	code, _ = b.call(body, "[2001:db8:1:2::1]:1")
	expect(t, "next /64", code, 200)

	r := httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "10.0.0.9:1"
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 2.2.2.2")
	expect(t, "header without a proxy", (&api{}).network(r), "10.0.0.9")
	expect(t, "header with a proxy", (&api{proxy: true}).network(r), "2.2.2.2")
	r.Header.Add("X-Forwarded-For", "3.3.3.3")
	expect(t, "a line added by the proxy", (&api{proxy: true}).network(r), "3.3.3.3")
	r.Header.Del("X-Forwarded-For")
	expect(t, "a silent proxy", (&api{proxy: true}).network(r), "10.0.0.9")
}

func TestPages(t *testing.T) {
	b := newBox(t)
	for path, kind := range map[string]string{"/": "text/html", "/open": "text/html", "/status": "text/html", "/app.js": "text/javascript", "/send-crypto.mjs": "text/javascript", "/style.css": "text/css", "/healthz": "text/plain"} {
		w := httptest.NewRecorder()
		b.h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		expect(t, path, w.Code, 200)
		if !strings.HasPrefix(w.Header().Get("Content-Type"), kind) {
			t.Fatalf("%s: %s", path, w.Header().Get("Content-Type"))
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("%s: no policy", path)
		}
	}
	for _, path := range []string{"/send.db", "/main.go", "/web/page.html", "/nope"} {
		w := httptest.NewRecorder()
		b.h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		expect(t, path, w.Code, 404)
	}
}
