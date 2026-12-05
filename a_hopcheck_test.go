package rp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// ⛔ https -> http -> https ends on https, so a check of the LAST url passes it
// while whoever answered on the cleartext hop chose the document. Every hop is
// refused before any cleartext request is made, on discovery and on the key
// set, for the default client and for a caller's.
func TestAChainThroughCleartextIsRefusedAtTheHop(t *testing.T) {
	var cleartextHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleartextHits.Add(1)
		http.Redirect(w, r, "https://issuer.example/good", http.StatusFound)
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/good" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/good","authorization_endpoint":"https://issuer.example/a","token_endpoint":"https://issuer.example/t","keys":[]}`))
			return
		}
		http.Redirect(w, r, "http://keys.attacker.test/hop", http.StatusFound)
	}))
	defer tlsSrv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test CA only; the https leg is not under test
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(addr); port == "443" {
				return net.Dial(network, tlsSrv.Listener.Addr().String())
			}
			return net.Dial(network, plain.Listener.Addr().String())
		},
	}

	t.Run("discovery with a caller's client", func(t *testing.T) {
		cleartextHits.Store(0)
		caller := &http.Client{Transport: tr}
		if _, err := Discover(context.Background(), caller, "https://issuer.example"); err == nil {
			t.Fatal("a chain through http:// was accepted")
		}
		if n := cleartextHits.Load(); n != 0 {
			t.Errorf("%d cleartext request(s) were made", n)
		}
		if caller.CheckRedirect != nil {
			t.Error("the caller's client was modified")
		}
	})

	t.Run("key set with a caller's client", func(t *testing.T) {
		cleartextHits.Store(0)
		p := &Provider{Issuer: "https://issuer.example", AuthURL: "https://issuer.example/a", TokenURL: "https://issuer.example/t", client: &http.Client{Transport: tr}}
		if _, err := NewClient(context.Background(), p, Config{ClientID: "app", RedirectURI: "https://app.example/cb"}); err == nil {
			t.Fatal("a key set reached through http:// was accepted")
		}
		if n := cleartextHits.Load(); n != 0 {
			t.Errorf("%d cleartext request(s) were made", n)
		}
	})

	t.Run("the default client", func(t *testing.T) {
		if defaultClient.CheckRedirect == nil {
			t.Fatal("the default client has no per-hop redirect check")
		}
		prev, _ := http.NewRequest(http.MethodGet, "https://issuer.example/", nil)
		hop, _ := http.NewRequest(http.MethodGet, "http://keys.attacker.test/hop", nil)
		if err := defaultClient.CheckRedirect(hop, []*http.Request{prev}); err == nil {
			t.Error("the default client accepted a cleartext hop")
		}
		ok, _ := http.NewRequest(http.MethodGet, "https://issuer.example/next", nil)
		if err := defaultClient.CheckRedirect(ok, []*http.Request{prev}); err != nil {
			t.Errorf("the default client refused an https hop: %v", err)
		}
	})

	t.Run("a caller's own policy runs after ours, on an https hop only", func(t *testing.T) {
		var calls atomic.Int32
		c := withHopCheck(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			calls.Add(1)
			return nil
		}})
		prev, _ := http.NewRequest(http.MethodGet, "https://issuer.example/", nil)
		hop, _ := http.NewRequest(http.MethodGet, "http://keys.attacker.test/hop", nil)
		if err := c.CheckRedirect(hop, []*http.Request{prev}); err == nil || calls.Load() != 0 {
			t.Errorf("cleartext hop: err=%v own calls=%d", err, calls.Load())
		}
		ok, _ := http.NewRequest(http.MethodGet, "https://issuer.example/next", nil)
		if err := c.CheckRedirect(ok, []*http.Request{prev}); err != nil || calls.Load() != 1 {
			t.Errorf("https hop: err=%v own calls=%d", err, calls.Load())
		}
		if err := withHopCheck(&http.Client{}).CheckRedirect(ok, []*http.Request{prev}); err != nil {
			t.Errorf("a client with no policy refused an https hop: %v", err)
		}
	})
}
