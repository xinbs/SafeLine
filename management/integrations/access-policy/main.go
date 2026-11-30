package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

type service struct {
	lock       sync.RWMutex
	config     config
	state      state
	configFile string
	stateFile  string
	lookup     func(netip.Addr) string
}

func (s *service) check(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.Header.Get("X-SafeLine-Source"))
	site := r.Header.Get("X-SafeLine-Site")
	if err != nil || !sitePattern.MatchString(site) {
		http.Error(w, "invalid internal request", http.StatusBadRequest)
		return
	}
	ip = ip.Unmap()

	s.lock.RLock()
	cfg := s.config
	exempt := cfg.exempt(ip)
	block := false
	now := time.Now().Unix()
	if !exempt && cfg.Auto.Mode == "enforce" {
		b := s.state.Bans[key(site, ip)]
		all := s.state.Bans[key("*", ip)]
		block = (b.Expires > now && !b.Observed) || (all.Expires > now && !all.Observed)
	}
	s.lock.RUnlock()

	if block {
		w.Header().Set("X-SafeLine-Policy", "ip-ban")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if p, enabled := cfg.Geo[site]; enabled && !exempt {
		if country := s.lookup(ip); country != "" {
			match := oneOf(country, p.Countries...)
			if (p.Mode == "deny" && match) || (p.Mode == "allow" && !match) {
				if p.Enforce {
					w.Header().Set("X-SafeLine-Policy", "country")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("X-SafeLine-Policy", "country-observe")
				log.Printf("region observation: site=%s ip=%s country=%s mode=%s", site, ip, country, p.Mode)
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func readBody(w http.ResponseWriter, r *http.Request, dest any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write response: %v", err)
	}
}

func (s *service) getConfig(w http.ResponseWriter, _ *http.Request) {
	s.lock.RLock()
	defer s.lock.RUnlock()
	reply(w, s.config)
}

func (s *service) setConfig(w http.ResponseWriter, r *http.Request) {
	var cfg config
	if !readBody(w, r, &cfg) {
		return
	}
	if err := cfg.validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	cfg.ValidSince = s.config.ValidSince
	if !reflect.DeepEqual(cfg.Auto, s.config.Auto) {
		cfg.ValidSince = time.Now().Unix()
	}
	if err := writeJSON(s.configFile, cfg); err != nil {
		http.Error(w, "could not persist policy", http.StatusInternalServerError)
		log.Printf("write policy: %v", err)
		return
	}
	s.config = cfg
	s.state = s.state.fresh(cfg, time.Now().Unix())
	reply(w, cfg)
}

func (s *service) ingest(w http.ResponseWriter, r *http.Request) {
	var events []event
	if !readBody(w, r, &events) {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	now := time.Now()
	next := s.state.fresh(s.config, now.Unix())
	created := next.accept(s.config, events, now)
	if len(s.state.Bans) == len(next.Bans) && len(s.state.Hits) == len(next.Hits) &&
		len(s.state.Released) == len(next.Released) && len(events) == 0 {
		reply(w, map[string]int{"created": 0})
		return
	}
	if err := writeJSON(s.stateFile, next); err != nil {
		http.Error(w, "could not persist events", http.StatusInternalServerError)
		log.Printf("write state: %v", err)
		return
	}
	s.state = next
	for _, b := range created {
		log.Printf("ban ip=%s site=%s until=%s reason=%q observe=%t",
			b.IP, b.Site, time.Unix(b.Expires, 0).UTC().Format(time.RFC3339), b.Reason, b.Observed)
	}
	reply(w, map[string]int{"created": len(created)})
}

func (s *service) getBans(w http.ResponseWriter, _ *http.Request) {
	s.lock.RLock()
	defer s.lock.RUnlock()
	bans := make([]ban, 0, len(s.state.Bans))
	now := time.Now().Unix()
	for _, b := range s.state.Bans {
		if b.Expires > now {
			bans = append(bans, b)
		}
	}
	reply(w, bans)
}

func (s *service) unban(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Site string `json:"site"`
		IP   string `json:"ip"`
	}
	if !readBody(w, r, &request) {
		return
	}
	ip, err := netip.ParseAddr(request.IP)
	if err != nil || (request.Site != "*" && !sitePattern.MatchString(request.Site)) {
		http.Error(w, "invalid site or IP", http.StatusBadRequest)
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	now := time.Now().Unix()
	next := s.state.fresh(s.config, now)
	k := key(request.Site, ip.Unmap())
	delete(next.Bans, k)
	next.Released[k] = now
	for id, hit := range next.Hits {
		if hit.Scope == k {
			delete(next.Hits, id)
		}
	}
	if err := writeJSON(s.stateFile, next); err != nil {
		http.Error(w, "could not persist unban", http.StatusInternalServerError)
		log.Printf("write state: %v", err)
		return
	}
	s.state = next
	w.WriteHeader(http.StatusNoContent)
}

func unixListener(path string, permissions os.FileMode) (net.Listener, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("listener path is not a socket")
		}
		conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil, errors.New("listener already in use")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, permissions); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func main() {
	checkPath := flag.String("check", "", "Unix socket read by Tengine")
	adminPath := flag.String("admin", "", "root-only Unix socket for configuration and events")
	dbPath := flag.String("mmdb", "", "local MMDB file")
	data := flag.String("state-dir", "", "directory for policy and ban state")
	flag.Parse()
	if *checkPath == "" || *adminPath == "" || *dbPath == "" || *data == "" {
		flag.Usage()
		os.Exit(2)
	}
	db, err := maxminddb.Open(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	s := service{
		config: defaultConfig(), state: blankState(),
		configFile: filepath.Join(*data, "policy.json"), stateFile: filepath.Join(*data, "bans.json"),
		lookup: func(addr netip.Addr) string {
			var loc struct {
				Country struct {
					Code string `maxminddb:"iso_code"`
				} `maxminddb:"country"`
			}
			if db.Lookup(net.IP(addr.AsSlice()), &loc) != nil {
				return ""
			}
			return loc.Country.Code
		},
	}
	if err := readJSON(s.configFile, &s.config); err != nil && !os.IsNotExist(err) {
		log.Fatal(err)
	}
	if err := s.config.validate(); err != nil {
		log.Fatal(err)
	}
	if err := readJSON(s.stateFile, &s.state); err != nil && !os.IsNotExist(err) {
		log.Fatal(err)
	}
	checks := http.NewServeMux()
	checks.HandleFunc("GET /check", s.check)
	admin := http.NewServeMux()
	admin.HandleFunc("GET /config", s.getConfig)
	admin.HandleFunc("PUT /config", s.setConfig)
	admin.HandleFunc("POST /events", s.ingest)
	admin.HandleFunc("GET /bans", s.getBans)
	admin.HandleFunc("DELETE /bans", s.unban)
	checkSock, err := unixListener(*checkPath, 0666)
	if err != nil {
		log.Fatal(fmt.Errorf("request socket: %w", err))
	}
	defer checkSock.Close()
	adminSock, err := unixListener(*adminPath, 0600)
	if err != nil {
		log.Fatal(fmt.Errorf("control socket: %w", err))
	}
	defer adminSock.Close()
	errors := make(chan error, 2)
	go func() {
		api := http.Server{Handler: checks, ReadHeaderTimeout: time.Second, WriteTimeout: 2 * time.Second}
		errors <- api.Serve(checkSock)
	}()
	go func() {
		api := http.Server{Handler: admin, ReadHeaderTimeout: time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		errors <- api.Serve(adminSock)
	}()
	log.Fatal(<-errors)
}
