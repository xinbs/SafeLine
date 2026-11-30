package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxWindow = 86400

var sitePattern = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

type geoPolicy struct {
	Mode      string   `json:"mode"` // allow or deny listed countries
	Countries []string `json:"countries"`
	Enforce   bool     `json:"enforce"`
}

type autoPolicy struct {
	Mode          string   `json:"mode"`  // off, observe, enforce
	Scope         string   `json:"scope"` // site or global
	Threshold     int      `json:"threshold"`
	WindowSeconds int64    `json:"window_seconds"`
	BanSeconds    int64    `json:"ban_seconds"`
	CountStreams  []string `json:"count_streams"`
	TriggerRules  []string `json:"trigger_rules"`
}

type config struct {
	Geo        map[string]geoPolicy `json:"geo"`
	Auto       autoPolicy           `json:"auto_ban"`
	Exempt     []string             `json:"exempt_cidrs"`
	ValidSince int64                `json:"auto_ban_valid_since,omitempty"`
	prefixes   []netip.Prefix
}

func defaultConfig() config {
	return config{Geo: map[string]geoPolicy{}, Exempt: []string{}, Auto: autoPolicy{
		Mode: "observe", Scope: "site", Threshold: 5, WindowSeconds: 300, BanSeconds: 3600,
		CountStreams: []string{"detect"}, TriggerRules: []string{},
	}}
}

func (c *config) validate() error {
	c.prefixes = nil
	for site, p := range c.Geo {
		if !sitePattern.MatchString(site) || !oneOf(p.Mode, "allow", "deny") || len(p.Countries) == 0 {
			return fmt.Errorf("invalid region policy for site %q", site)
		}
		for _, country := range p.Countries {
			if !countryPattern.MatchString(country) {
				return fmt.Errorf("expected two-letter country codes for site %s", site)
			}
		}
	}
	for _, cidr := range c.Exempt {
		addr, err := netip.ParsePrefix(cidr)
		if err != nil || addr.Addr().Is4In6() {
			return fmt.Errorf("invalid exempt CIDR %q", cidr)
		}
		c.prefixes = append(c.prefixes, addr.Masked())
	}
	a := c.Auto
	if !oneOf(a.Mode, "off", "observe", "enforce") || !oneOf(a.Scope, "site", "global") {
		return errors.New("invalid automatic ban mode or scope")
	}
	if a.Threshold < 1 || a.Threshold > 1000 || a.WindowSeconds < 1 ||
		a.WindowSeconds > maxWindow || a.BanSeconds < 1 || a.BanSeconds > 30*maxWindow {
		return errors.New("invalid automatic ban threshold, window or duration")
	}
	for _, stream := range a.CountStreams {
		if !oneOf(stream, "detect", "rule") {
			return errors.New("count_streams accepts detect or rule")
		}
	}
	for _, rule := range a.TriggerRules {
		if strings.TrimSpace(rule) != rule || rule == "" || len(rule) > 128 {
			return errors.New("invalid automatic ban rule ID")
		}
	}
	return nil
}

func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}

func (c config) exempt(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return true
	}
	for _, p := range c.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type event struct {
	ID     string `json:"event_id"`
	IP     string `json:"socket_ip"`
	Site   string `json:"site_uuid"`
	Stream string `json:"stream"`
	Rule   string `json:"rule_id"`
	Time   int64  `json:"event_time"`
}

type ban struct {
	Site     string `json:"site"`
	IP       string `json:"ip"`
	Expires  int64  `json:"expires"`
	Reason   string `json:"reason"`
	Observed bool   `json:"observed"`
}

type hit struct {
	Scope     string `json:"scope"`
	Time      int64  `json:"time"`
	Triggered bool   `json:"triggered"`
}

type state struct {
	Bans     map[string]ban   `json:"bans"`
	Hits     map[string]hit   `json:"hits"`
	Released map[string]int64 `json:"released"`
}

func blankState() state {
	return state{Bans: map[string]ban{}, Hits: map[string]hit{}, Released: map[string]int64{}}
}

func (s state) fresh(config config, now int64) state {
	keep := blankState()
	for k, b := range s.Bans {
		if b.Expires > now {
			keep.Bans[k] = b
		}
	}
	for k, h := range s.Hits {
		if h.Time > now-config.Auto.WindowSeconds && h.Time <= now && h.Time >= config.ValidSince {
			keep.Hits[k] = h
		}
	}
	for k, at := range s.Released {
		if at > now-maxWindow {
			keep.Released[k] = at
		}
	}
	return keep
}

func key(site string, ip netip.Addr) string { return site + "/" + ip.String() }

func (s state) accept(cfg config, events []event, now time.Time) []ban {
	a := cfg.Auto
	if a.Mode == "off" {
		return nil
	}
	var created []ban
	counts := map[string]int{}
	for _, h := range s.Hits {
		counts[h.Scope]++
	}
	for _, event := range events {
		ip, err := netip.ParseAddr(event.IP)
		if err != nil || event.ID == "" || len(event.ID) > 160 || !sitePattern.MatchString(event.Site) ||
			!oneOf(event.Stream, "rule", "detect") || event.Time <= now.Unix()-a.WindowSeconds ||
			event.Time > now.Unix() || event.Time < cfg.ValidSince {
			continue
		}
		ip = ip.Unmap()
		if cfg.exempt(ip) {
			continue
		}
		onRule := event.Rule != "" && oneOf(event.Rule, a.TriggerRules...)
		if !onRule && !oneOf(event.Stream, a.CountStreams...) {
			continue
		}
		site := event.Site
		if a.Scope == "global" {
			site = "*"
		}
		scope := key(site, ip)
		if event.Time <= s.Released[scope] {
			continue
		}
		seen := key(event.Site, ip) + "/" + event.ID
		previous, already := s.Hits[seen]
		if already && (!onRule || previous.Triggered) {
			continue
		}
		if !already {
			counts[scope]++
		}
		s.Hits[seen] = hit{Scope: scope, Time: event.Time, Triggered: onRule}
		if _, active := s.Bans[scope]; active {
			continue
		}
		if !onRule && counts[scope] < a.Threshold {
			continue
		}
		reason := "threshold"
		if onRule {
			reason = "rule:" + event.Rule
		}
		b := ban{Site: site, IP: ip.String(), Expires: now.Unix() + a.BanSeconds,
			Reason: reason, Observed: a.Mode == "observe"}
		s.Bans[scope] = b
		created = append(created, b)
	}
	return created
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func writeJSON(path string, value any) error {
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := json.NewEncoder(temp).Encode(value); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
