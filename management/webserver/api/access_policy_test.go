package api

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAccessPolicyProxy(t *testing.T) {
	tmp, err := os.MkdirTemp("", "sl-policy")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	socket := filepath.Join(tmp, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	local := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /config":
			io.WriteString(w, `{"geo":{}}`)
		case "DELETE /bans":
			data, _ := io.ReadAll(r.Body)
			if string(data) != `{"site":"1","ip":"8.8.8.8"}` {
				t.Errorf("unexpected unban body: %s", data)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected local route %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	defer local.Close()
	go local.Serve(listener)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	auth := router.Group("/api")
	auth.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Session") == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	})
	RegisterAccessPolicy(auth, socket)

	request := func(method, path, body string, authorized bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api"+path, strings.NewReader(body))
		if authorized {
			req.Header.Set("X-Test-Session", "fixture")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	if response := request("GET", "/AccessPolicy", "", false); response.Code != 401 {
		t.Fatalf("unauthenticated status %d", response.Code)
	}
	if response := request("GET", "/AccessPolicy", "", true); response.Code != 200 ||
		!strings.Contains(response.Body.String(), `"data":{"geo":{}}`) {
		t.Fatalf("GET status %d: %s", response.Code, response.Body.String())
	}
	if response := request("DELETE", "/AccessPolicy/Bans", `{"site":"1","ip":"8.8.8.8"}`, true); response.Code != 200 {
		t.Fatalf("unban status %d", response.Code)
	}
	if response := request("POST", "/AccessPolicy/Events", "[]", true); response.Code != 404 {
		t.Fatalf("ingestion was exposed (status %d)", response.Code)
	}
}
