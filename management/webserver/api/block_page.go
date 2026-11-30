package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"

	"chaitin.cn/patronus/safeline-2/management/webserver/api/response"
	"chaitin.cn/patronus/safeline-2/management/webserver/utils"
)

const blockPagePrefix = "<!-- safeline-block-page:"

type blockPage struct {
	Title   string `json:"title" binding:"required,max=80"`
	Message string `json:"message" binding:"required,max=300"`
	Enabled bool   `json:"enabled"`
}

var defaultBlockPage = blockPage{
	Title: "访问被拦截", Message: "请求未通过安全检查。若你认为这是误拦截，请联系站点管理员。",
}

var blockPageTemplate = template.Must(template.New("block").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{{.Title}}</title>
<style>
html{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f5f7f9;color:#192331;font:1rem/1.6 system-ui,sans-serif}
main{width:min(32rem,calc(100% - 5rem));padding:1.7rem 2rem;border:1px solid #d9e0e8;border-radius:8px;background:#fff;overflow-wrap:anywhere}
h1{font-size:1.5rem;line-height:1.3;margin:0 0 .7rem}
p{margin:0;color:#526073;white-space:pre-wrap}
@media(prefers-color-scheme:dark){body{background:#12171f;color:#e8eef5}main{background:#1c2633;border-color:#3a495b}p{color:#bcc8d6}}
</style>
</head>
<body><main><h1>{{.Title}}</h1><p>{{.Message}}</p></main></body>
</html>
`))

// RegisterBlockPage exposes a global text-only override to authenticated admins.
func RegisterBlockPage(authenticated *gin.RouterGroup, filename string) bool {
	if filename == "" {
		return false
	}
	endpoint := authenticated.Group("/BlockPage")
	endpoint.Use(func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
	})
	endpoint.GET("", func(c *gin.Context) {
		page, err := readBlockPage(filename)
		if err != nil {
			response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
			return
		}
		response.Success(c, page)
	})
	endpoint.PUT("", func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
		var page blockPage
		if c.ShouldBindJSON(&page) != nil ||
			strings.TrimSpace(page.Title) == "" || strings.TrimSpace(page.Message) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"err": "invalid_block_page", "msg": "请填写标题和提示文字。"})
			return
		}
		page.Title = strings.TrimSpace(page.Title)
		page.Message = strings.TrimSpace(page.Message)
		page.Enabled = true
		if err := writeBlockPage(filename, page); err != nil {
			response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
			return
		}
		response.Success(c, page)
	})
	endpoint.DELETE("", func(c *gin.Context) {
		if err := os.Remove(filename); err != nil && !errors.Is(err, os.ErrNotExist) {
			response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
			return
		}
		response.Success(c, defaultBlockPage)
	})
	return true
}

// Keep the editor values and rendered HTML in the same atomic on-disk update.
func writeBlockPage(filename string, page blockPage) error {
	settings, err := json.Marshal(page)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	if err := blockPageTemplate.Execute(&output, page); err != nil {
		return err
	}
	output.WriteString(blockPagePrefix)
	output.WriteString(base64.StdEncoding.EncodeToString(settings))
	output.WriteString(" -->\n")
	return utils.EnsureWriteFile(filename, output.Bytes(), 0644)
}

func readBlockPage(filename string) (blockPage, error) {
	f, err := os.Open(filename)
	if errors.Is(err, os.ErrNotExist) {
		return defaultBlockPage, nil
	}
	if err != nil {
		return blockPage{}, err
	}
	defer f.Close()
	lines := bufio.NewScanner(io.LimitReader(f, 16384))
	for lines.Scan() {
		value, ok := strings.CutPrefix(lines.Text(), blockPagePrefix)
		if !ok {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(value, " -->"))
		if err != nil {
			return blockPage{}, err
		}
		var page blockPage
		err = json.Unmarshal(data, &page)
		return page, err
	}
	return blockPage{}, errors.New("block page settings missing")
}
