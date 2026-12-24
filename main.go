// Send: a password as a link that opens once. One file, no other services.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

//go:embed web send-crypto.mjs
var files embed.FS

var version = "dev"

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func handler(s *store, proxy, https bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /api/send", &api{store: s, limit: limiter{m: map[string]*bucket{}}, proxy: proxy})
	page := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, files, name) }
	}
	// every page is the same shell: app.js looks at the path
	for _, p := range []string{"/{$}", "/open", "/status"} {
		mux.HandleFunc("GET "+p, page("web/page.html"))
	}
	mux.HandleFunc("GET /send-crypto.mjs", page("send-crypto.mjs"))
	web, _ := fs.Sub(files, "web")
	for _, f := range []string{"app.js", "style.css", "icon.svg"} {
		mux.Handle("GET /"+f, http.FileServerFS(web))
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.PingContext(r.Context()); err != nil {
			http.Error(w, "storage", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Cache-Control", "no-cache")
		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(w, r)
	})
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

func main() {
	log.SetFlags(0)
	domain := flag.String("domain", "", "public host name; the server then listens on 80 and 443 and gets its own certificate from Let's Encrypt")
	listen := flag.String("listen", "127.0.0.1:8080", "address for plain http, used without -domain")
	data := flag.String("data", "data", "folder for the database and certificates")
	proxy := flag.Bool("trust-proxy", false, "take the visitor address from the last X-Forwarded-For entry; only behind your own proxy")
	show := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *show {
		log.SetOutput(os.Stdout)
		log.Println(version)
		return
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		log.Fatal(err)
	}
	s, err := openStore(filepath.Join(*data, "send.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer s.db.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// a text whose time has run out is deleted even if nobody creates a new one
	go func() {
		for t := time.NewTicker(time.Minute); ; {
			if err := s.purge(ctx); err != nil && ctx.Err() == nil {
				log.Print("purge: ", err)
			}
			select {
			case <-t.C:
			case <-ctx.Done():
				return
			}
		}
	}()

	h := handler(s, *proxy, *domain != "")
	fatal := make(chan error, 2)
	run := func(f func() error) {
		go func() {
			if err := f(); !errors.Is(err, http.ErrServerClosed) {
				fatal <- err
			}
		}()
	}
	var servers []*http.Server
	if *domain != "" {
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(*domain), Cache: autocert.DirCache(filepath.Join(*data, "certs"))}
		plain, tls := server(":80", m.HTTPHandler(nil)), server(":443", h)
		tls.TLSConfig = m.TLSConfig()
		run(plain.ListenAndServe)
		run(func() error { return tls.ListenAndServeTLS("", "") })
		servers = append(servers, plain, tls)
		log.Printf("send %s: https://%s", version, *domain)
	} else {
		plain := server(*listen, h)
		run(plain.ListenAndServe)
		servers = append(servers, plain)
		log.Printf("send %s: http://%s", version, *listen)
	}
	select {
	case err := <-fatal:
		s.db.Close()
		log.Fatal(err)
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, x := range servers {
		x.Shutdown(end)
	}
}
