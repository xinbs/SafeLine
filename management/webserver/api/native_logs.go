package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"chaitin.cn/patronus/safeline-2/management/webserver/api/response"
)

const nativeLogsName = "SAFELINE_NATIVE_LOGS_DSN"
const nativeLogsFileName = nativeLogsName + "_FILE"
const nativeQueryTimeout = 5 * time.Second

type nativeLogStream struct {
	basic, detail, policyRuleID string
}

var nativeLogStreams = map[string]nativeLogStream{
	"detect": {"public.mgt_detect_log_basic", "public.mgt_detect_log_detail", "NULL::bigint"},
	"rule":   {"public.mgt_rule_detect_log_basic", "public.mgt_rule_detect_log_detail", "basic.policy_rule_id"},
}

var nativeEventID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

type nativeLogQuery struct {
	Stream   string `form:"stream,default=detect"`
	Hours    int    `form:"hours,default=24" binding:"min=1,max=168"`
	Page     int    `form:"page,default=1" binding:"min=1,max=100"`
	PageSize int    `form:"page_size,default=25" binding:"min=1,max=100"`
}

type nativeLogEvent struct {
	EventID      string    `json:"event_id"`
	Time         time.Time `json:"time"`
	SiteUUID     string    `json:"site_uuid"`
	SourceIP     string    `json:"src_ip"`
	Host         string    `json:"host"`
	Path         string    `json:"path"`
	Port         int64     `json:"dst_port"`
	Action       int64     `json:"action"`
	AttackType   int64     `json:"attack_type"`
	RiskLevel    int64     `json:"risk_level"`
	RuleID       string    `json:"rule_id"`
	PolicyName   string    `json:"policy_name"`
	PolicyRuleID *int64    `json:"policy_rule_id,omitempty"`
}

type nativeLogDetail struct {
	Method        string `json:"method"`
	StatusCode    int64  `json:"status_code"`
	SourcePort    int64  `json:"src_port"`
	DestinationIP string `json:"dst_ip"`
}

type nativeLogs struct {
	db *sql.DB
}

// RegisterNativeLogs leaves the legacy event API untouched. It only mounts the
// native event routes when the separate Luigi database has been configured.
func RegisterNativeLogs(authenticated *gin.RouterGroup) (bool, error) {
	dsn := strings.TrimSpace(os.Getenv(nativeLogsName))
	file := strings.TrimSpace(os.Getenv(nativeLogsFileName))
	if dsn != "" && file != "" {
		return false, fmt.Errorf("set only one of %s and %s", nativeLogsName, nativeLogsFileName)
	}
	if file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			return false, fmt.Errorf("could not read %s", nativeLogsFileName)
		}
		dsn = strings.TrimSpace(string(content))
		if dsn == "" {
			return false, fmt.Errorf("%s is empty", nativeLogsFileName)
		}
	}
	if dsn == "" {
		return false, nil
	}

	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		// A parser error may repeat credentials from the connection string.
		return false, fmt.Errorf("invalid %s configuration", nativeLogsName)
	}
	config.ConnectTimeout = 3 * time.Second
	config.RuntimeParams["default_transaction_read_only"] = "on"
	config.RuntimeParams["statement_timeout"] = "4000"
	config.RuntimeParams["idle_in_transaction_session_timeout"] = "6000"

	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(2 * time.Minute)
	db.SetConnMaxLifetime(15 * time.Minute)

	handler := nativeLogs{db: db}
	authenticated.GET("/NativeLogs", handler.list)
	authenticated.GET("/NativeLogs/Detail", handler.detail)
	return true, nil
}

const nativeLogEventColumns = `
	COALESCE(left(basic.event_id, 128), ''), basic."timestamp", COALESCE(left(basic.site_uuid, 128), ''),
	COALESCE(left(basic.src_ip, 64), ''), COALESCE(left(basic.host, 255), ''),
	COALESCE(left(split_part(split_part(basic.url_path, '?', 1), '#', 1), 512), ''),
	COALESCE(basic.dst_port, 0), COALESCE(basic.action, -1), COALESCE(basic.attack_type, 0),
	COALESCE(basic.risk_level, 0), COALESCE(left(basic.rule_id, 128), ''),
	COALESCE(left(basic.policy_name, 160), ''), %s
`

func (logs nativeLogs) list(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var query nativeLogQuery
	if err := c.ShouldBindQuery(&query); err != nil {
		nativeLogError(c, http.StatusBadRequest, "查询时段或页码超出范围。")
		return
	}
	stream, ok := nativeLogStreams[query.Stream]
	if !ok {
		nativeLogError(c, http.StatusBadRequest, "不支持的事件类型。")
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), nativeQueryTimeout)
	defer cancel()
	tx, err := logs.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		nativeLogUnavailable(c)
		return
	}
	defer tx.Rollback()

	now := time.Now()
	cutoff := now.Add(-time.Duration(query.Hours) * time.Hour)
	// The relation and selected columns come from the static allowlist only.
	statement := fmt.Sprintf("SELECT "+nativeLogEventColumns+`
		FROM %s AS basic
		WHERE basic."timestamp" >= $1 AND basic."timestamp" <= $2
		ORDER BY basic."timestamp" DESC, basic.id DESC LIMIT $3 OFFSET $4
	`, stream.policyRuleID, stream.basic)
	rows, err := tx.QueryContext(ctx, statement, cutoff.Unix(), now.Unix()+60,
		query.PageSize+1, (query.Page-1)*query.PageSize)
	if err != nil {
		nativeLogUnavailable(c)
		return
	}
	defer rows.Close()

	events := make([]nativeLogEvent, 0, query.PageSize+1)
	for rows.Next() {
		var event nativeLogEvent
		var seconds int64
		if err := rows.Scan(&event.EventID, &seconds, &event.SiteUUID, &event.SourceIP,
			&event.Host, &event.Path, &event.Port, &event.Action, &event.AttackType,
			&event.RiskLevel, &event.RuleID, &event.PolicyName, &event.PolicyRuleID); err != nil {
			nativeLogUnavailable(c)
			return
		}
		event.Time = time.Unix(seconds, 0).UTC()
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		nativeLogUnavailable(c)
		return
	}

	hasMore := len(events) > query.PageSize
	if hasMore {
		events = events[:query.PageSize]
	}
	response.Success(c, gin.H{"data": events, "has_more": hasMore, "stream": query.Stream})
}

func (logs nativeLogs) detail(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	stream, ok := nativeLogStreams[c.DefaultQuery("stream", "detect")]
	id := c.Query("event_id")
	if !ok || !nativeEventID.MatchString(id) {
		nativeLogError(c, http.StatusBadRequest, "无效的事件编号或类型。")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), nativeQueryTimeout)
	defer cancel()
	tx, err := logs.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		nativeLogUnavailable(c)
		return
	}
	defer tx.Rollback()

	// Do not select query strings, bodies, headers, or match payloads.
	statement := fmt.Sprintf(`
		SELECT COALESCE(left(detail.method, 24), ''), COALESCE(detail.status_code, 0),
			COALESCE(detail.src_port, 0), COALESCE(left(detail.dst_ip, 64), '')
		FROM %s AS basic JOIN %s AS detail ON basic.event_id = detail.event_id
		WHERE basic.event_id = $1
	`, stream.basic, stream.detail)
	var result nativeLogDetail
	err = tx.QueryRowContext(ctx, statement, id).Scan(&result.Method, &result.StatusCode, &result.SourcePort, &result.DestinationIP)
	if err == sql.ErrNoRows {
		nativeLogError(c, http.StatusNotFound, "这条事件没有可用的明细。")
		return
	}
	if err != nil {
		nativeLogUnavailable(c)
		return
	}
	response.Success(c, result)
}

func nativeLogUnavailable(c *gin.Context) {
	// Connection or database errors can disclose a DSN, schema or arguments.
	logger.Warn("Could not read native WAF events")
	nativeLogError(c, http.StatusServiceUnavailable, "暂时无法读取防护事件，请稍后重试。")
}

func nativeLogError(c *gin.Context, status int, message string) {
	response.Error(c, response.JSONBody{Err: response.ErrInternalError, Msg: message}, status)
}
