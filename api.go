package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	reID    = regexp.MustCompile(`^[\w-]{22}$`)
	reProof = regexp.MustCompile(`^[\w-]{43}$`)
	reHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reData  = regexp.MustCompile(`^[\w-]+$`)
	views   = []int{1, 2, 3, 5, 10}
	// per network and hour
	limits = map[string]int{"create": 20, "peek": 200, "open": 100, "status": 200, "destroy": 50}
)

const createPerDay = 60

type request struct {
	Op, ID, Proof, Check, Data, ProofHash, TTL, StatusHash string
	Views                                                  *int
	Pass                                                   *struct{ Salt, Hash string }
}

func optional(re *regexp.Regexp, s string) bool { return s == "" || re.MatchString(s) }

func (r *request) valid() bool {
	switch r.Op {
	case "create":
		if r.Views == nil {
			one := 1
			r.Views = &one
		}
		_, ttl := ttls[r.TTL]
		return ttl && len(r.Data) >= 300 && len(r.Data) <= 14_200 && reData.MatchString(r.Data) && reHash.MatchString(r.ProofHash) && optional(reHash, r.StatusHash) &&
			slices.Contains(views, *r.Views) && (r.Pass == nil || reID.MatchString(r.Pass.Salt) && reHash.MatchString(r.Pass.Hash))
	case "peek", "open", "status", "destroy":
		return reID.MatchString(r.ID) && reProof.MatchString(r.Proof) && optional(reProof, r.Check)
	}
	return false
}

type bucket struct {
	count int
	reset time.Time
}

type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

func (l *limiter) allow(key string, limit int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10_000 {
		for k, b := range l.m {
			if !now.Before(b.reset) {
				delete(l.m, k)
			}
		}
	}
	b := l.m[key]
	if b == nil || !now.Before(b.reset) {
		b = &bucket{reset: now.Add(window)}
		l.m[key] = b
	}
	b.count++
	return b.count <= limit
}

type api struct {
	store *store
	limit limiter
	proxy bool
}

// one IPv6 customer gets a whole /64 and can change address at will, so limits count the network
func (a *api) network(r *http.Request) string {
	from := r.RemoteAddr
	if a.proxy {
		// the left end of X-Forwarded-For is whatever the client sent; the last entry is the proxy's own
		// a proxy may add it as a header line of its own
		list := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if ip := strings.TrimSpace(list[len(list)-1]); ip != "" {
			from = ip
		}
	}
	ip, err := netip.ParseAddr(from)
	if err != nil {
		p, err := netip.ParseAddrPort(from)
		if err != nil {
			return "unknown"
		}
		ip = p.Addr()
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	n, _ := ip.Prefix(64)
	return n.String()
}

// a customer with a /48 has 65536 networks of /64, so links per day are also counted for all of them together
func site(net string) string {
	p, err := netip.ParsePrefix(net)
	if err != nil {
		return net
	}
	wide, _ := p.Addr().Prefix(48)
	return wide.String()
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, code int, name string) {
	reply(w, code, map[string]any{"ok": false, "error": name})
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// a page of another site can post a form here but not json, so nothing can be created or used up from there
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		fail(w, http.StatusUnsupportedMediaType, "invalid")
		return
	}
	var q request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 20_000)).Decode(&q); err != nil || !q.valid() {
		fail(w, http.StatusBadRequest, "invalid")
		return
	}
	now, net := time.Now(), a.network(r)
	if !a.limit.allow(q.Op+" "+net, limits[q.Op], time.Hour, now) ||
		q.Op == "create" && (!a.limit.allow("day "+net, createPerDay, 24*time.Hour, now) || !a.limit.allow("day-site "+site(net), createPerDay*3, 24*time.Hour, now)) {
		fail(w, http.StatusTooManyRequests, "rate_limited")
		return
	}

	ctx := r.Context()
	var p *peek
	var err error
	switch q.Op {
	case "create":
		n := newSecret{Data: q.Data, ProofHash: q.ProofHash, TTL: q.TTL, StatusHash: q.StatusHash, Views: *q.Views}
		if q.Pass != nil {
			n.Salt, n.PassHash = q.Pass.Salt, q.Pass.Hash
		}
		var id, until string
		if id, until, err = a.store.create(ctx, n); err == nil {
			reply(w, 200, map[string]any{"ok": true, "id": id, "expiresAt": until})
			return
		}
	case "peek":
		p, err = a.store.peek(ctx, q.ID, q.Proof)
	case "open":
		var data string
		var left int
		if data, left, p, err = a.store.open(ctx, q.ID, q.Proof, q.Check); err == nil && data != "" {
			reply(w, 200, map[string]any{"ok": true, "data": data, "viewsLeft": left})
			return
		}
	case "status", "destroy":
		p, err = a.store.status(ctx, q.ID, q.Proof, q.Op == "destroy")
	}
	switch {
	case err == nil:
		reply(w, 200, struct {
			OK bool `json:"ok"`
			*peek
		}{true, p})
	case errors.Is(err, errGone), errors.Is(err, errBroken):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errPass):
		fail(w, http.StatusForbidden, err.Error())
	case errors.Is(err, errBusy):
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		log.Printf("%s failed: %v", q.Op, err)
		fail(w, http.StatusInternalServerError, "server")
	}
}
