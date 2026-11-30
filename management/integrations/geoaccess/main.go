// geoaccess adds local IP lookups for existing SafeLine access records.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const sources = `_time:30d {app="safeline_access"} NOT event_kind:="detail" NOT src_ip:="" |
	uniq by (src_ip) |
	filter NOT src_ip:in(_time:24h {app="safeline_geo"} | fields src_ip)`

type location struct {
	City    struct{ Names map[string]string } `maxminddb:"city"`
	Country struct {
		Code string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

type geoEntry struct {
	IP        string  `json:"src_ip"`
	City      string  `json:"city"`
	Country   string  `json:"country"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

func collect(client *http.Client, db *maxminddb.Reader, base string) error {
	endpoint := base + "/select/logsql/query?" + url.Values{"query": {sources}}.Encode()
	res, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("VictoriaLogs query returned %s", res.Status)
	}

	updated := 0
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	var batch bytes.Buffer
	encode := json.NewEncoder(&batch)
	flush := func() error {
		if batch.Len() == 0 {
			return nil
		}
		endpoint := base + "/insert/jsonline?_stream_fields=app"
		res, err := client.Post(endpoint, "application/stream+json", &batch)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode/100 != 2 {
			return fmt.Errorf("VictoriaLogs ingestion returned %s", res.Status)
		}
		_, err = io.Copy(io.Discard, res.Body)
		batch.Reset()
		return err
	}

	rows := bufio.NewScanner(res.Body)
	for rows.Scan() {
		var source geoEntry
		if err := json.Unmarshal(rows.Bytes(), &source); err != nil {
			return err
		}
		addr, err := netip.ParseAddr(source.IP)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || cgnat.Contains(addr) {
			continue
		}
		var loc location
		if err := db.Lookup(net.IP(addr.AsSlice()), &loc); err != nil {
			return err
		}
		if loc.Country.Code == "" || loc.Location.Latitude == nil || loc.Location.Longitude == nil {
			continue
		}
		entry := geoEntry{IP: source.IP, City: loc.City.Names["en"], Country: loc.Country.Code,
			Latitude: *loc.Location.Latitude, Longitude: *loc.Location.Longitude}
		if err := encode.Encode(struct {
			App string `json:"app"`
			geoEntry
		}{"safeline_geo", entry}); err != nil {
			return err
		}
		updated++
		if updated%500 == 0 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	log.Printf("Updated %d GeoIP lookup records", updated)
	return nil
}

func main() {
	dbFile := flag.String("db", "", "local IP geolocation MMDB database")
	base := flag.String("victorialogs", "http://127.0.0.1:9428", "VictoriaLogs base URL")
	flag.Parse()
	db, err := maxminddb.Open(*dbFile)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	if err := collect(client, db, *base); err != nil {
		log.Fatal(err)
	}
}
