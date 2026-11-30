package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestIPGroupRequestPreservesCommentsAndValidatesMembers(t *testing.T) {
	entries := []string{"# office", "192.0.2.1", "", "2001:db8::/32"}
	group, addrs, err := newIPGroup(ipGroupRequest{Comment: " Office ", Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	if group.Comment != "Office" || !slices.Equal(addrs, []string{"192.0.2.1", "2001:db8::/32"}) {
		t.Fatalf("unexpected group or members: %v %v", group.Comment, addrs)
	}
	var text, parsed []string
	if err := json.Unmarshal([]byte(group.IPText), &text); err != nil || !slices.Equal(text, entries) {
		t.Fatalf("IPText no longer preserves editable text: %v, %v", text, err)
	}
	if err := json.Unmarshal(group.IPs, &parsed); err != nil || !slices.Equal(parsed, addrs) {
		t.Fatalf("IPs no longer agrees with compiler input: %v, %v", parsed, err)
	}
	if _, _, err := newIPGroup(ipGroupRequest{Comment: "Office", Entries: []string{"# no members"}}); err == nil {
		t.Fatal("expected comments without members to be rejected")
	}
	if _, _, err := newIPGroup(ipGroupRequest{Comment: "Office", Entries: []string{"192.0.2.1", "not an IP"}}); err == nil || !strings.Contains(err.Error(), "member 2") {
		t.Fatalf("expected a line-specific validation error, got %v", err)
	}
}
