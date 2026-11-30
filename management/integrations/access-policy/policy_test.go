package main

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestAutoBanThresholdScopeReplayAndExpiry(t *testing.T) {
	now := time.Unix(2000000000, 0)
	cfg := defaultConfig()
	cfg.Auto.Mode = "enforce"
	cfg.Auto.Threshold = 2
	cfg.Auto.BanSeconds = 5
	cfg.Auto.TriggerRules = []string{"/manual-test"}
	s := blankState()
	first := event{ID: "a", IP: "8.8.8.8", Site: "10", Stream: "detect", Time: now.Unix()}
	second := first
	second.ID = "b"
	if b := s.accept(cfg, []event{first, first}, now); len(b) != 0 {
		t.Fatal("replayed event reached threshold", b)
	}
	if b := s.accept(cfg, []event{second}, now); len(b) != 1 || b[0].Site != "10" || b[0].Expires != now.Unix()+5 {
		t.Fatal("threshold did not create the expected site ban", b)
	}
	next := s.fresh(cfg, now.Unix()+5)
	if len(next.Bans) != 0 || len(next.accept(cfg, []event{first, second}, now.Add(5*time.Second))) != 0 {
		t.Fatal("ban did not expire or was extended by replay")
	}
	trigger := event{IP: "1.1.1.1", Site: "12", Stream: "rule", Time: now.Unix(), Rule: "/manual-test", ID: "x"}
	if b := next.accept(cfg, []event{trigger}, now); len(b) != 1 || b[0].Reason != "rule:/manual-test" {
		t.Fatal("selected rule did not trigger immediately", b)
	}
	delete(next.Bans, "12/1.1.1.1")
	next.Released["12/1.1.1.1"] = now.Unix()
	delete(next.Hits, "12/1.1.1.1/x")
	if b := next.accept(cfg, []event{trigger}, now.Add(time.Second)); len(b) != 0 {
		t.Fatal("manual unblock reprocessed a released event", b)
	}
}

func TestRegionAndBanDecision(t *testing.T) {
	cfg := defaultConfig()
	cfg.Geo["1"] = geoPolicy{Mode: "deny", Countries: []string{"US"}, Enforce: true}
	cfg.Geo["2"] = geoPolicy{Mode: "allow", Countries: []string{"CN"}, Enforce: false}
	cfg.Exempt = []string{"8.8.4.0/24"}
	cfg.Auto.Mode = "enforce"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	s := service{config: cfg, state: blankState(), lookup: func(ip netip.Addr) string {
		if ip.String() == "9.9.9.9" {
			return ""
		}
		return "US"
	}}
	s.state.Bans["3/1.1.1.1"] = ban{Expires: time.Now().Add(time.Minute).Unix()}
	s.state.Bans["*/8.8.8.8"] = ban{Expires: time.Now().Add(-time.Minute).Unix()}
	for _, tc := range []struct {
		site, ip, reason string
		code             int
	}{
		{"1", "8.8.8.8", "country", 403}, {"2", "8.8.8.8", "country-observe", 204},
		{"1", "192.168.1.5", "", 204}, {"1", "8.8.4.4", "", 204}, {"1", "9.9.9.9", "", 204},
		{"3", "1.1.1.1", "ip-ban", 403}, {"4", "1.1.1.1", "", 204},
		{"3", "8.8.8.8", "", 204},
	} {
		t.Run(tc.site+"/"+tc.ip, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/check", nil)
			req.Header.Set("X-SafeLine-Source", tc.ip)
			req.Header.Set("X-SafeLine-Site", tc.site)
			w := httptest.NewRecorder()
			s.check(w, req)
			if w.Code != tc.code || w.Header().Get("X-SafeLine-Policy") != tc.reason {
				t.Fatalf("status=%d, headers=%v", w.Code, w.Header())
			}
		})
	}
}
