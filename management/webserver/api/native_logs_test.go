package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestNativeLogRoutesRequireConfiguredReaderAndAuthenticatedGroup(t *testing.T) {
	t.Setenv(nativeLogsName, "")
	t.Setenv(nativeLogsFileName, "")
	r := gin.New()
	enabled, err := RegisterNativeLogs(r.Group("/api"))
	if err != nil || enabled || len(r.Routes()) != 0 {
		t.Fatalf("unconfigured logger exposed routes: %t %v %d", enabled, err, len(r.Routes()))
	}

	t.Setenv(nativeLogsName, "postgres://reader@127.0.0.1:5432/native_events")
	authenticated := r.Group("/api", func(c *gin.Context) {
		if c.GetHeader("X-Test-Session") != "authenticated" {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	})
	enabled, err = RegisterNativeLogs(authenticated)
	if err != nil || !enabled {
		t.Fatalf("could not register native logs: %t %v", enabled, err)
	}
	for _, tc := range []struct {
		path    string
		session string
		status  int
	}{
		{"/api/NativeLogs?stream=rule", "", http.StatusUnauthorized},
		{"/api/NativeLogs/Detail?stream=rule&event_id=probe", "", http.StatusUnauthorized},
		{"/api/NativeLogs?stream=unknown", "authenticated", http.StatusBadRequest},
		{"/api/NativeLogs?hours=169", "authenticated", http.StatusBadRequest},
		{"/api/NativeLogs/Detail?event_id=bad%20id", "authenticated", http.StatusBadRequest},
	} {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("X-Test-Session", tc.session)
		r.ServeHTTP(recorder, req)
		if recorder.Code != tc.status {
			t.Errorf("%s: got HTTP %d, wanted %d", tc.path, recorder.Code, tc.status)
		}
	}

	t.Setenv(nativeLogsName, "postgres://secret:password-value-that-must-not-leak@[invalid")
	if _, err := RegisterNativeLogs(r.Group("/other")); err == nil || strings.Contains(err.Error(), "password-value-that-must-not-leak") {
		t.Fatalf("malformed DSN error was missing or insecure")
	}
}
