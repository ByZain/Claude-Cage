package cage

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sylvinus/agent-vm/internal/exitpolicy"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
)

func TestAccountRouteRequiresBothGateAndNodeEvidence(t *testing.T) {
	g := fixtureGate(t)
	verified := 0
	accepted := true
	h := nodeHandler{parent: g, life: t.Context(), fingerprint: g.Status().Configuration, verify: func(context.Context) error {
		verified++
		if !accepted {
			return errors.New("exit changed")
		}
		return nil
	}}
	reject := func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/dns", nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("closed gate served request: %d", w.Code)
		}
	}
	reject()
	if verified != 0 {
		t.Fatal("closed gate sent probes")
	}
	fixtureGrant(t, g)
	permit, err := h.check(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	accepted = false
	h.checked = time.Now().Add(-time.Minute)
	reject()
	select {
	case <-permit.Done():
	default:
		t.Fatal("active connections retained node permission")
	}
	g.Close("offline")
	accepted = true
	h.checked = time.Time{}
	reject()
	if verified != 2 {
		t.Fatal("unexpected verification count", verified)
	}
}

func TestAccountRouteDialsItsOwnAssignedDNSAddress(t *testing.T) {
	const fixedTarget = "account-routing.example.com"
	proxyDestination := make(chan string, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyDestination <- r.Host
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(proxy.Close)

	gate := fixtureGate(t)
	fixtureGrant(t, gate)
	newHandler := func() *nodeHandler {
		cfg := DefaultConfig()
		cfg.ProxyURL, cfg.localProxyDNS = proxy.URL, true
		raw, err := NewEgress(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return &nodeHandler{parent: gate, life: t.Context(), raw: raw, fingerprint: gate.Status().Configuration,
			verify: func(context.Context) error { return nil }}
	}
	owner, other := newHandler(), newHandler()
	q := new(dns.Msg).SetQuestion(dns.Fqdn(fixedTarget), dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	owner.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/dns", bytes.NewReader(wire)))
	var answer dns.Msg
	if err := answer.Unpack(response.Body.Bytes()); err != nil || response.Code != http.StatusOK || len(answer.Answer) != 1 {
		t.Fatalf("DNS response: status %d, answer %v, error %v", response.Code, answer.Answer, err)
	}
	address, ok := answer.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("DNS response did not include IPv4: %v", answer.Answer)
	}
	dst := net.JoinHostPort(address.A.String(), "443")
	response = httptest.NewRecorder()
	other.ServeHTTP(response, httptest.NewRequest(http.MethodConnect, dst, nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("unissued address on another account: status %d", response.Code)
	}
	ownerServer := httptest.NewServer(owner)
	t.Cleanup(ownerServer.Close)
	conn, err := net.DialTimeout("tcp", ownerServer.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst); err != nil {
		t.Fatal(err)
	}
	result, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != http.StatusOK {
		t.Fatalf("issued address on owning account: status %d", result.StatusCode)
	}
	select {
	case got := <-proxyDestination:
		if got != net.JoinHostPort(fixedTarget, "443") {
			t.Fatalf("upstream saw %q instead of the queried name", got)
		}
	default:
		t.Fatal("assigned address never reached the proxy")
	}
}

func TestLocationLookupOptionsFollowWorkbenchPreference(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if LocationLookupOptions(configPath).IPInfoFallback {
		t.Fatal("missing preferences must keep the ipinfo.io fallback off")
	}
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"reuse_claude_login":true}`, false},
		{`{"location_ipinfo_fallback":false}`, false},
		{`not json`, false},
		{`{"location_ipinfo_fallback":true}`, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LocationLookupOptions(configPath).IPInfoFallback; got != tc.want {
			t.Fatalf("%s: IPInfoFallback = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func TestSaveAndLoadNodeLocation(t *testing.T) {
	profile := t.TempDir()
	nodeID := strings.Repeat("a", 24)
	if _, ok := LoadNodeLocation(profile, nodeID); ok {
		t.Fatal("missing node location reported ok")
	}
	if _, ok := LoadNodeLocation(profile, "not-a-valid-node-id"); ok {
		t.Fatal("invalid node id reported ok")
	}
	policyFile := filepath.Join(managedproxy.Dir(profile), "account-policy", nodeID+".json")
	saveNodeLocation(policyFile, exitpolicy.Location{CountryCode: "jp", Timezone: "Asia/Tokyo"})
	got, ok := LoadNodeLocation(profile, nodeID)
	if !ok || got.CountryCode != "JP" || got.Timezone != "Asia/Tokyo" {
		t.Fatalf("LoadNodeLocation = (%+v, %v), want ({JP Asia/Tokyo}, true)", got, ok)
	}
}
