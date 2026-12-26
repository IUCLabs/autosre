package wiki

import (
	"net/http"
	"testing"
	"time"
)

func TestClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	c, err := NewClient("https://autosre.example/", "0123456789abcdef-wiki", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport %T would use a proxy", c.http.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("client shares and would mutate the default transport")
	}
}
