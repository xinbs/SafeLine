package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestNativeLogQueriesAgainstStagedDatabase(t *testing.T) {
	source := os.Getenv("SAFELINE_NATIVE_LOGS_INTEGRATION_DSN_FILE")
	if source == "" {
		t.Skip("staged read-only Luigi database is not configured")
	}
	t.Setenv(nativeLogsFileName, source)
	t.Setenv(nativeLogsName, "")

	router := gin.New()
	enabled, err := RegisterNativeLogs(router.Group("/api"))
	if err != nil || !enabled {
		t.Fatalf("register native logs: enabled=%t, error=%v", enabled, err)
	}

	call := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		result := httptest.NewRecorder()
		router.ServeHTTP(result, httptest.NewRequest(http.MethodGet, path, nil))
		if result.Code != http.StatusOK {
			t.Fatalf("native route returned HTTP %d", result.Code)
		}
		return result
	}
	list := call("/api/NativeLogs?stream=rule&hours=1&page_size=10")
	var records struct {
		Data struct {
			Events []struct {
				EventID string `json:"event_id"`
				Action  int    `json:"action"`
			} `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	for _, record := range records.Data.Events {
		if record.Action == 1 && record.EventID != "" {
			call("/api/NativeLogs/Detail?stream=rule&event_id=" + url.QueryEscape(record.EventID))
			return
		}
	}
	t.Fatal("no synthetic blocked event was available to the reader")
}
