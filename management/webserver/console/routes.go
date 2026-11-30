package console

import (
	"embed"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

//go:embed static/index.html static/console.js static/console.css
var assets embed.FS

// Register serves the same-origin console. It uses the existing authenticated
// APIs, and the console config lists which optional log views are enabled.
func Register(r *gin.Engine, authenticated *gin.RouterGroup, logsURL string, nativeLogsEnabled, blockPageEnabled, accessPolicyEnabled bool) {
	r.GET("/", serve("index.html", "text/html; charset=utf-8"))
	r.GET("/console/console.js", serve("console.js", "text/javascript; charset=utf-8"))
	r.GET("/console/console.css", serve("console.css", "text/css; charset=utf-8"))

	logsURL = validLogsURL(logsURL)
	authenticated.GET("/Console", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"logs_url": logsURL, "native_logs_enabled": nativeLogsEnabled,
			"block_page_enabled": blockPageEnabled, "access_policy_enabled": accessPolicyEnabled}})
	})
}

func validLogsURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	return parsed.String()
}

func serve(name, contentType string) gin.HandlerFunc {
	body, err := assets.ReadFile("static/" + name)
	if err != nil {
		panic(err)
	}
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		c.Data(http.StatusOK, contentType, body)
	}
}
