package amberbusconnector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSottoBridgePushBatch(t *testing.T) {
	var mu sync.Mutex
	var received []DNSPushEvent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Schema string         `json:"schema"`
			Events []DNSPushEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Schema != "amber.adguard.dns_push.v1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, body.Events...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	b := NewSottoBridge(srv.URL)
	defer b.Close()

	b.ObserveQuery("192.168.0.105", "api.example.com.", []string{"93.184.216.34"}, 300, false, "")
	b.ObserveQuery("192.168.0.164", "evil.example.net.", nil, 0, true, "FilteredBlockList")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 pushed events, got %d", len(received))
	}
	if received[0].Domain != "api.example.com" || len(received[0].IPs) != 1 || received[0].Blocked {
		t.Fatalf("unexpected resolved event: %+v", received[0])
	}
	if received[1].Domain != "evil.example.net" || !received[1].Blocked {
		t.Fatalf("unexpected blocked event: %+v", received[1])
	}
}

func TestSottoBridgeSinkhole(t *testing.T) {
	b := NewSottoBridge("off")
	defer b.Close()

	// Protected estate domains must be refused.
	if _, err := b.AddSinkhole("concierge.thethornfamily.co.uk", "test", 300); err == nil {
		t.Fatal("expected estate domain to be rejected")
	}
	if _, err := b.AddSinkhole("adguard.amber.com", "test", 300); err == nil {
		t.Fatal("expected amber.com domain to be rejected")
	}

	entry, err := b.AddSinkhole("Malware.Test.", "phish_smtp", 120)
	if err != nil {
		t.Fatalf("unexpected add error: %v", err)
	}
	if entry.Domain != "malware.test" {
		t.Fatalf("expected normalized domain, got %q", entry.Domain)
	}

	if hit, ok := b.MatchSinkhole("malware.test"); !ok || hit.Hits != 1 {
		t.Fatalf("expected exact sinkhole match, got ok=%v hit=%+v", ok, hit)
	}
	if hit, ok := b.MatchSinkhole("c2.sub.malware.test."); !ok || hit.Hits != 2 {
		t.Fatalf("expected subdomain sinkhole match, got ok=%v hit=%+v", ok, hit)
	}
	if _, ok := b.MatchSinkhole("good.test"); ok {
		t.Fatal("unexpected match for non-sinkholed domain")
	}
	if !b.RemoveSinkhole("malware.test") {
		t.Fatal("expected removal to return true")
	}
	if _, ok := b.MatchSinkhole("malware.test"); ok {
		t.Fatal("expected removed domain not to match")
	}

	// AdGuard #1 & #3: bypass client and beacon tracking
	bp := b.RecordBypass("192.168.0.164", "1.1.1.1", 853, "", "outbound_dns_bypass_attempt")
	if bp.Count != 1 || len(b.ListBypassClients()) != 1 {
		t.Fatalf("expected bypass client tracked, got %+v", bp)
	}
	bc := b.RecordBeacon("192.168.0.120", "c2.beacon.test", "203.0.113.55", 443, 60, "periodic_outbound_beacon")
	if bc.Count != 1 || bc.IntervalS != 60 || len(b.ListBeacons()) != 1 {
		t.Fatalf("expected beacon tracked, got %+v", bc)
	}
}
