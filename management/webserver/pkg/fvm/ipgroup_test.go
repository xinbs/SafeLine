package fvm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"chaitin.cn/patronus/safeline-2/management/webserver/model"
	"chaitin.cn/patronus/safeline-2/management/webserver/pkg/fvm/fsl"
)

func TestIPGroupFSLCompilesTrie(t *testing.T) {
	entries := []string{"# IPv6", "2001:db8::/32", "# IPv4"}
	for i := 0; i < 1000; i++ {
		entries = append(entries, fmt.Sprintf("198.18.%d.%d", i/256, i%256))
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	table, lookup, err := ipGroupFSL(model.IPGroup{Base: model.Base{ID: 2}, IPText: string(raw)})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(table, "APPEND INTO ip_match_2 "); got != 1001 {
		t.Fatalf("expected all membership entries, got %d", got)
	}
	program := table + fsl.CreateTable(PolicyIPGroups, nil) + lookup +
		fsl.CreateTable("test_main", nil) +
		fsl.AppendInto("test_main", "parse_source", "", fsl.Set("@src_ip", INET, "socket.src_ip")) +
		fsl.AppendInto("test_main", "match_groups", "", fsl.Goto(PolicyIPGroups)) +
		fsl.AppendInto("test_main", "allow_group", "@ip_2::BOOLEAN", "ACCEPT") +
		"ENTRYPOINT TABLE test_main;"
	output, _, err := GlobalFVM.Compile(program, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ReleaseOutput(output)
	update := Serialize(output, false, 0, 1)
	if update == nil {
		t.Fatal("FVM did not serialize compiled membership")
	}
	defer update.Release()
	if len(update.ToBytes()) == 0 {
		t.Fatal("FVM serialized an empty membership update")
	}
}
