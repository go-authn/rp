// SPDX-License-Identifier: BSD-3-Clause

package rp

import (
	"net/http"
	"testing"
	"time"
)

// A nil client is the bounded default, never http.DefaultClient (no timeout).
// This file sorts first so that, were the rule broken, this assertion fails
// before any test that would crash on a nil client.
func TestNilClientIsTheBoundedDefault(t *testing.T) {
	c := (&Provider{}).httpClient()
	if c == nil {
		t.Fatal("a Provider without a client has no client")
	}
	if c == http.DefaultClient || c.Timeout != 30*time.Second {
		t.Errorf("default client %p with timeout %v, want a 30 s one", c, c.Timeout)
	}
	own := &http.Client{}
	if (&Provider{client: own}).httpClient() != own {
		t.Error("a client given by the caller is not used as given")
	}
}
