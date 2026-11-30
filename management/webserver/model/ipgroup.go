package model

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"gorm.io/datatypes"
)

// IPGroup preserves the member data from the management database. Built-in
// groups may store the JSON array only in IPText, with comments between ranges.
type IPGroup struct {
	Base
	Comment   string         `json:"comment"`
	IPs       datatypes.JSON `json:"ips"`
	IPText    string         `json:"ip_text"`
	Reference string         `json:"reference"`
	Builtin   bool           `json:"builtin"`
}

func (IPGroup) TableName() string {
	return "mgt_ip_group"
}

func ParseIPGroupID(value string) (uint, error) {
	id, err := strconv.ParseUint(value, 10, min(strconv.IntSize, 63))
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != value {
		return 0, fmt.Errorf("IP group reference must be a positive decimal ID")
	}
	return uint(id), nil
}

func (group IPGroup) Addresses() ([]string, error) {
	if strings.TrimSpace(group.Reference) != "" {
		return nil, fmt.Errorf("IP group %d has an unsupported dynamic reference", group.ID)
	}

	raw := strings.TrimSpace(group.IPText)
	if raw == "" {
		raw = string(group.IPs)
	}
	var entries []string
	if raw == "" || json.Unmarshal([]byte(raw), &entries) != nil || entries == nil {
		return nil, fmt.Errorf("IP group %d has no valid member array", group.ID)
	}

	addresses := make([]string, 0, len(entries))
	for index, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		addr, addrErr := netip.ParseAddr(entry)
		_, prefixErr := netip.ParsePrefix(entry)
		if (addrErr != nil || addr.Zone() != "") && prefixErr != nil {
			return nil, fmt.Errorf("IP group %d member %d is not an IP address or CIDR", group.ID, index+1)
		}
		addresses = append(addresses, entry)
	}
	return addresses, nil
}
