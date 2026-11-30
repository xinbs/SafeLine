package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"chaitin.cn/patronus/safeline-2/management/webserver/api/response"
)

// RegisterAccessPolicy exposes selected local operator calls to authenticated
// administrators. The native event-ingestion path remains local to the VM.
func RegisterAccessPolicy(authenticated *gin.RouterGroup, socket string) bool {
	if socket == "" {
		return false
	}
	dial := &net.Dialer{Timeout: time.Second}
	client := &http.Client{Timeout: 7 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial.DialContext(ctx, "unix", socket)
		},
	}}
	handler := func(path string) gin.HandlerFunc {
		return func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			var body io.Reader
			if c.Request.Method == http.MethodPut || c.Request.Method == http.MethodDelete {
				body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
			}
			req, err := http.NewRequestWithContext(c.Request.Context(), c.Request.Method, "http://localhost"+path, body)
			if err != nil {
				response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			result, err := client.Do(req)
			if err != nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"err": "access_policy_unavailable", "msg": "访问策略服务暂不可用。"})
				return
			}
			defer result.Body.Close()
			raw, err := io.ReadAll(io.LimitReader(result.Body, 2<<20))
			if err != nil {
				response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
				return
			}
			switch result.StatusCode {
			case http.StatusOK:
				if !json.Valid(raw) {
					response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
					return
				}
				response.Success(c, json.RawMessage(raw))
			case http.StatusNoContent:
				response.Success(c, nil)
			case http.StatusBadRequest:
				c.JSON(http.StatusBadRequest, gin.H{"err": "access_policy_invalid", "msg": string(raw)})
			default:
				response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
			}
		}
	}
	control := authenticated.Group("/AccessPolicy")
	control.GET("", handler("/config"))
	control.PUT("", handler("/config"))
	control.GET("/Bans", handler("/bans"))
	control.DELETE("/Bans", handler("/bans"))
	return true
}
