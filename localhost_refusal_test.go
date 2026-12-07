package rp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// serveDiscovery answers the discovery document of the server it runs on, with
// the given endpoints; its own URL (http://127.0.0.1:port) is a valid issuer.
func serveDiscovery(auth, token, endSession, revoke string) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"end_session_endpoint":%q,"revocation_endpoint":%q}`,
			srv.URL, auth, token, endSession, revoke)
	}))
	return srv
}

// v0.8.0: only an IP literal is loopback. An http://localhost or
// http://*.localhost issuer is refused before any request (RFC 8252 section
// 8.3 asks for the literal; RFC 6761 section 6.3 only lets an application
// recognize the name).
func TestDiscoverRefusesLocalhostIssuerOverHTTP(t *testing.T) {
	for _, iss := range []string{
		"http://localhost:8080",
		"http://LOCALHOST:8080",
		"http://localhost.:8080",
		"http://idp.localhost",
		"http://a.b.localhost:9000/realm",
	} {
		_, err := Discover(context.Background(), nil, iss)
		if err == nil || !strings.Contains(err.Error(), "not an https URL") {
			t.Errorf("issuer %q: want the not-https refusal, got %v", iss, err)
		}
	}
}

// The same rule on the discovered endpoints: http://localhost authorization or
// token endpoints fail discovery, end-session and revocation are dropped. The
// 127.0.0.1 endpoints of the control are kept, and so is https://localhost.
func TestDiscoverEndpointsOnHTTPLocalhost(t *testing.T) {
	for _, bad := range []string{"http://localhost:1/x", "http://idp.localhost/x"} {
		for i, name := range []string{"authorization", "token"} {
			ep := [2]string{"http://127.0.0.1:1/a", "http://127.0.0.1:1/t"}
			ep[i] = bad
			srv := serveDiscovery(ep[0], ep[1], "", "")
			_, err := Discover(context.Background(), nil, srv.URL)
			srv.Close()
			if err == nil || !strings.Contains(err.Error(), "not an https URL") {
				t.Errorf("%s endpoint %q: want the not-https refusal, got %v", name, bad, err)
			}
		}
		srv := serveDiscovery("http://127.0.0.1:1/a", "http://127.0.0.1:1/t", bad, bad)
		p, err := Discover(context.Background(), nil, srv.URL)
		srv.Close()
		if err != nil {
			t.Fatalf("end-session and revocation %q must be dropped, not fail discovery: %v", bad, err)
		}
		if p.EndSessionURL != "" || p.RevocationURL != "" {
			t.Errorf("%q kept: end-session %q, revocation %q", bad, p.EndSessionURL, p.RevocationURL)
		}
	}

	srv := serveDiscovery("http://127.0.0.1:1/a", "http://127.0.0.1:1/t", "http://127.0.0.1:1/e", "https://localhost/r")
	defer srv.Close()
	p, err := Discover(context.Background(), nil, srv.URL)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if p.EndSessionURL == "" || p.RevocationURL == "" {
		t.Errorf("control: 127.0.0.1 and https://localhost endpoints were dropped: %q, %q", p.EndSessionURL, p.RevocationURL)
	}
}

// v0.8.0: a redirect from https to http is refused even to the loopback IP
// literal, and the cleartext request is never made.
func TestDiscoverRefusesHTTPSToHTTPRedirectToLoopback(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{}`))
	}))
	defer plain.Close() // http://127.0.0.1:port
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/.well-known/openid-configuration", http.StatusFound)
	}))
	defer secure.Close()

	_, err := Discover(context.Background(), secure.Client(), secure.URL)
	if err == nil {
		t.Error("an https -> http redirect to 127.0.0.1 was followed")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the cleartext hop was requested %d times", n)
	}
}
