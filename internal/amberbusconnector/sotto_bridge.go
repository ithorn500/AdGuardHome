package amberbusconnector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultSottoPushURL is Sotto's management-NIC DNS push receiver (enp6s20).
	DefaultSottoPushURL = "http://192.168.0.35:9136/api/sotto/dns-push"

	// SottoPushURLEnv overrides DefaultSottoPushURL ("off" disables pushing).
	SottoPushURLEnv = "ADGUARDHOME_SOTTO_URL"

	sottoQueueCapacity = 2048
	sottoBatchMax      = 32
	sottoFlushInterval = 50 * time.Millisecond
)

// DNSPushEvent is a single real-time DNS observation sent from AdGuardHome to Sotto.
type DNSPushEvent struct {
	TS      int64    `json:"ts"`
	Client  string   `json:"client"`
	Domain  string   `json:"domain"`
	IPs     []string `json:"ips,omitempty"`
	TTL     uint32   `json:"ttl"`
	Blocked bool     `json:"blocked"`
	Reason  string   `json:"reason,omitempty"`
}

// SinkholeEntry is an auto-expiring in-memory domain sinkhole installed via Sotto/Amber Bus.
type SinkholeEntry struct {
	Domain     string `json:"domain"`
	Reason     string `json:"reason"`
	ExpiresAt  int64  `json:"expires_at"`
	RemainingS int64  `json:"remaining_s"`
	Hits       uint64 `json:"hits"`
}

type sinkholeRecord struct {
	domain    string
	reason    string
	expiresAt time.Time
	hits      atomic.Uint64
}

// SottoBridge connects AdGuardHome's live DNS path with Sotto without blocking DNS.
type SottoBridge struct {
	endpoint string
	client   *http.Client
	ch       chan DNSPushEvent
	stopCh   chan struct{}
	stopOnce sync.Once

	mu       sync.RWMutex
	sinkhole map[string]*sinkholeRecord

	pushedEvents  atomic.Uint64
	pushedBlocked atomic.Uint64
	droppedEvents atomic.Uint64
	pushErrors    atomic.Uint64
	sinkholeHits  atomic.Uint64
}

var (
	defaultSottoOnce   sync.Once
	defaultSottoBridge *SottoBridge
)

// DefaultSottoBridge returns the process-wide AdGuard <-> Sotto bridge singleton.
func DefaultSottoBridge() *SottoBridge {
	defaultSottoOnce.Do(func() {
		endpoint := strings.TrimSpace(os.Getenv(SottoPushURLEnv))
		if endpoint == "" {
			endpoint = DefaultSottoPushURL
		}
		defaultSottoBridge = NewSottoBridge(endpoint)
	})
	return defaultSottoBridge
}

// NewSottoBridge creates a SottoBridge pushing to endpoint (pass "off" or "" to disable HTTP pushes).
func NewSottoBridge(endpoint string) *SottoBridge {
	b := &SottoBridge{
		endpoint: endpoint,
		client:   &http.Client{Timeout: 1500 * time.Millisecond},
		ch:       make(chan DNSPushEvent, sottoQueueCapacity),
		stopCh:   make(chan struct{}),
		sinkhole: make(map[string]*sinkholeRecord),
	}
	if endpoint != "" && !strings.EqualFold(endpoint, "off") {
		go b.runLoop()
	}
	return b
}

// Close stops the background push goroutine.
func (b *SottoBridge) Close() {
	b.stopOnce.Do(func() {
		close(b.stopCh)
	})
}

// ObserveQuery enqueues a resolved or blocked DNS query for immediate async push to Sotto.
// It is strictly non-blocking so DNS resolution is never delayed if Sotto is down.
func (b *SottoBridge) ObserveQuery(
	clientIP string,
	domain string,
	ips []string,
	ttl uint32,
	blocked bool,
	reason string,
) {
	if b == nil || b.endpoint == "" || strings.EqualFold(b.endpoint, "off") {
		return
	}
	if !blocked && len(ips) == 0 {
		return
	}
	ev := DNSPushEvent{
		TS:      time.Now().Unix(),
		Client:  clientIP,
		Domain:  strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")),
		IPs:     ips,
		TTL:     ttl,
		Blocked: blocked,
		Reason:  reason,
	}
	select {
	case b.ch <- ev:
	default:
		b.droppedEvents.Add(1)
	}
}

func (b *SottoBridge) runLoop() {
	ticker := time.NewTicker(sottoFlushInterval)
	defer ticker.Stop()

	batch := make([]DNSPushEvent, 0, sottoBatchMax)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		b.sendBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-b.stopCh:
			flush()
			return
		case ev := <-b.ch:
			batch = append(batch, ev)
			if len(batch) >= sottoBatchMax {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (b *SottoBridge) sendBatch(events []DNSPushEvent) {
	payload := struct {
		Schema string         `json:"schema"`
		Events []DNSPushEvent `json:"events"`
	}{
		Schema: "amber.adguard.dns_push.v1",
		Events: events,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		b.pushErrors.Add(1)
		return
	}
	req, err := http.NewRequest(http.MethodPost, b.endpoint, bytes.NewReader(body))
	if err != nil {
		b.pushErrors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		b.pushErrors.Add(1)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b.pushErrors.Add(1)
		return
	}
	var blockedCnt uint64
	for _, ev := range events {
		if ev.Blocked {
			blockedCnt++
		}
	}
	b.pushedEvents.Add(uint64(len(events)))
	if blockedCnt > 0 {
		b.pushedBlocked.Add(blockedCnt)
	}
}

func normalizeSinkholeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	if net.ParseIP(d) != nil {
		return "", fmt.Errorf("ip literal %q is not a domain", raw)
	}
	for _, r := range d {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.') {
			return "", fmt.Errorf("invalid domain character in %q", raw)
		}
	}
	// Guard against self-lockout of core estate domains.
	protected := []string{
		"amber.com",
		"thethornfamily.co.uk",
		"localhost",
		"local",
	}
	for _, p := range protected {
		if d == p || strings.HasSuffix(d, "."+p) {
			return "", fmt.Errorf("domain %q is estate-protected and cannot be sinkholed", d)
		}
	}
	return d, nil
}

// AddSinkhole adds or refreshes a TTL-bounded in-memory domain sinkhole.
func (b *SottoBridge) AddSinkhole(domain, reason string, ttlSec int) (SinkholeEntry, error) {
	norm, err := normalizeSinkholeDomain(domain)
	if err != nil {
		return SinkholeEntry{}, err
	}
	if ttlSec < 60 {
		ttlSec = 60
	}
	if ttlSec > 86400 {
		ttlSec = 86400
	}
	if strings.TrimSpace(reason) == "" {
		reason = "sotto_threat_reflex"
	}
	now := time.Now()
	exp := now.Add(time.Duration(ttlSec) * time.Second)

	b.mu.Lock()
	rec := &sinkholeRecord{
		domain:    norm,
		reason:    reason,
		expiresAt: exp,
	}
	b.sinkhole[norm] = rec
	b.mu.Unlock()

	return SinkholeEntry{
		Domain:     norm,
		Reason:     reason,
		ExpiresAt:  exp.Unix(),
		RemainingS: int64(ttlSec),
		Hits:       0,
	}, nil
}

// RemoveSinkhole removes an active sinkhole entry immediately.
func (b *SottoBridge) RemoveSinkhole(domain string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.sinkhole[norm]; ok {
		delete(b.sinkhole, norm)
		return true
	}
	return false
}

// MatchSinkhole checks whether host (exact or subdomain) is currently sinkholed.
func (b *SottoBridge) MatchSinkhole(host string) (SinkholeEntry, bool) {
	if b == nil {
		return SinkholeEntry{}, false
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if norm == "" {
		return SinkholeEntry{}, false
	}

	now := time.Now()
	b.mu.RLock()
	if len(b.sinkhole) == 0 {
		b.mu.RUnlock()
		return SinkholeEntry{}, false
	}
	candidate := norm
	for {
		if rec, ok := b.sinkhole[candidate]; ok {
			if now.Before(rec.expiresAt) {
				hits := rec.hits.Add(1)
				b.sinkholeHits.Add(1)
				entry := SinkholeEntry{
					Domain:     rec.domain,
					Reason:     rec.reason,
					ExpiresAt:  rec.expiresAt.Unix(),
					RemainingS: int64(rec.expiresAt.Sub(now).Seconds()),
					Hits:       hits,
				}
				b.mu.RUnlock()
				return entry, true
			}
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 || dot+1 >= len(candidate) {
			break
		}
		candidate = candidate[dot+1:]
	}
	b.mu.RUnlock()
	return SinkholeEntry{}, false
}

// ListSinkholes returns all active (non-expired) sinkhole entries and prunes expired ones.
func (b *SottoBridge) ListSinkholes() []SinkholeEntry {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]SinkholeEntry, 0, len(b.sinkhole))
	for k, rec := range b.sinkhole {
		if !now.Before(rec.expiresAt) {
			delete(b.sinkhole, k)
			continue
		}
		out = append(out, SinkholeEntry{
			Domain:     rec.domain,
			Reason:     rec.reason,
			ExpiresAt:  rec.expiresAt.Unix(),
			RemainingS: int64(rec.expiresAt.Sub(now).Seconds()),
			Hits:       rec.hits.Load(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// Snapshot returns telemetry for adguard.security.summary.
func (b *SottoBridge) Snapshot() map[string]any {
	sinkholes := b.ListSinkholes()
	return map[string]any{
		"endpoint":       b.endpoint,
		"pushed_events":  b.pushedEvents.Load(),
		"pushed_blocked": b.pushedBlocked.Load(),
		"dropped_events": b.droppedEvents.Load(),
		"push_errors":    b.pushErrors.Load(),
		"sinkhole_count": len(sinkholes),
		"sinkhole_hits":  b.sinkholeHits.Load(),
		"sinkholes":      sinkholes,
	}
}
