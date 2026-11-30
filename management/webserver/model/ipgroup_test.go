package model

import (
	"reflect"
	"testing"

	"gorm.io/datatypes"
)

func TestIPGroupAddresses(t *testing.T) {
	for _, test := range []struct {
		name string
		row  IPGroup
		want []string
	}{
		{
			name: "built-in JSON text and comment",
			row:  IPGroup{Builtin: true, IPText: `["# IPv4 and IPv6","192.0.2.0/24","2001:db8::1"]`},
			want: []string{"192.0.2.0/24", "2001:db8::1"},
		},
		{
			name: "custom JSON members without legacy text",
			row:  IPGroup{IPs: datatypes.JSON(`["192.0.2.1"]`)},
			want: []string{"192.0.2.1"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.row.Addresses()
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("Addresses() = %v, %v; want %v", got, err, test.want)
			}
		})
	}
}

func TestIPGroupRejectsUnsupportedMembership(t *testing.T) {
	for _, row := range []IPGroup{
		{IPText: `["198.51.100.9-198.51.100.14"]`},
		{IPText: `["fe80::1%eth0"]`},
		{IPText: `"198.51.100.9"`},
		{Reference: "not-a-static-membership-snapshot", IPText: `["198.51.100.9"]`},
	} {
		if _, err := row.Addresses(); err == nil {
			t.Fatal("accepted unsupported group membership")
		}
	}
}
