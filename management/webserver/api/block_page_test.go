package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBlockPageOverride(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	group := router.Group("/api")
	group.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Session") != "authorized" {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	})
	filename := filepath.Join(t.TempDir(), "custom_forbidden_page.html")
	RegisterBlockPage(group, filename)

	request := func(verb, body string, auth bool, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(verb, "/api/BlockPage", strings.NewReader(body))
		if auth {
			req.Header.Set("X-Test-Session", "authorized")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s: got %d, want %d (%s)", verb, rec.Code, status, rec.Body.String())
		}
		return rec
	}
	request("GET", "", false, 401)
	request("PUT", `{"title":"ignored","message":"ignored"}`, false, 401)
	if got := request("GET", "", true, 200).Body.String(); !strings.Contains(got, `"enabled":false`) {
		t.Fatal(got)
	}
	request("PUT", `{"title":" ","message":"Missing title"}`, true, 400)
	request("PUT", `{"title":"自定义","message":"示例 <script>alert(1)</script>"}`, true, 200)

	page, err := readBlockPage(filename)
	if err != nil || !page.Enabled || page.Title != "自定义" {
		t.Fatalf("readback: %+v, %v", page, err)
	}
	f, err := os.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	content, err := io.ReadAll(f)
	if err != nil || strings.Contains(string(content), "<script>") ||
		!strings.Contains(string(content), "&lt;script&gt;") {
		t.Fatalf("unexpected output, err = %v", err)
	}
	request("DELETE", "", true, 200)
	request("DELETE", "", true, 200)
	if restored, err := readBlockPage(filename); err != nil || restored.Enabled {
		t.Fatalf("restore: %+v, %v", restored, err)
	}
}
