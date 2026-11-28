package caddy_waf_t1k

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(WAFX{})
	httpcaddyfile.RegisterHandlerDirective("wafx", parseWAFX)
	httpcaddyfile.RegisterDirectiveOrder("wafx", httpcaddyfile.Before, "reverse_proxy")
}

// corazaRegistry shares one compiled Coraza WAF across handler instances and
// reloads that use the same directives.
var corazaRegistry = caddy.NewUsagePool()

type pooledCoraza struct {
	waf coraza.WAF
}

func (p *pooledCoraza) Destruct() error { return nil }

// decisionInfo is the engine-specific part of one access-log record.
type decisionInfo struct {
	EventID string
	RuleID  int
	Status  int
	Message string
}

// CorazaConfig is the coraza block of a wafx handler.
type CorazaConfig struct {
	// LoadOWASPCRS mounts the embedded OWASP CRS so directives can Include @ paths.
	LoadOWASPCRS bool `json:"load_owasp_crs,omitempty"`
	// Directives is a SecLang snippet. With LoadOWASPCRS, include the CRS from
	// here and end with SecRuleEngine On to actually deny.
	Directives string `json:"directives,omitempty"`
}

// WAFX is one HTTP handler that runs Coraza, the T1K client, or both.
// When both are configured, Coraza runs first and a Coraza deny does not
// call T1K.
type WAFX struct {
	// Mode is "block" (default) or "detect_only". detect_only logs matches
	// and still forwards the request.
	Mode string `json:"mode,omitempty"`
	// LogFile, when set, receives one JSON object per line for every decision.
	LogFile string        `json:"log_file,omitempty"`
	Coraza  *CorazaConfig `json:"coraza,omitempty"`
	T1K     *CaddyWAF     `json:"t1k,omitempty"`

	logger     *zap.Logger
	detectOnly bool
	waf        coraza.WAF
	poolKey    string
	logMu      sync.Mutex
	logf       *os.File
}

// CaddyModule returns the Caddy module information.
func (WAFX) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.wafx",
		New: func() caddy.Module { return new(WAFX) },
	}
}

// Provision compiles Coraza, acquires T1K engines, and opens the JSONL file.
func (m *WAFX) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger()
	m.detectOnly = m.Mode == "detect_only"
	if reg := ctx.GetMetricsRegistry(); reg != nil {
		initWAFMetrics(reg)
	}
	startGlobalMetricsUpdater(m.logger)

	if err := m.acquireCoraza(); err != nil {
		return err
	}
	if m.t1kEnabled() {
		if err := m.T1K.Provision(ctx); err != nil {
			m.releaseCoraza()
			return err
		}
		m.bindT1K()
	}
	if err := m.openLog(); err != nil {
		if m.t1kEnabled() && m.T1K.logger != nil {
			_ = m.T1K.Cleanup()
		}
		m.releaseCoraza()
		return fmt.Errorf("wafx log_file: %w", err)
	}
	return nil
}

// Validate checks that at least one engine is configured.
func (m *WAFX) Validate() error {
	switch m.Mode {
	case "", "block", "detect_only":
	default:
		return fmt.Errorf("wafx mode must be block or detect_only")
	}
	if m.Coraza == nil && m.T1K == nil {
		return fmt.Errorf("wafx requires a coraza block, a t1k block, or both")
	}
	if m.Coraza != nil && strings.TrimSpace(m.Coraza.Directives) == "" {
		return fmt.Errorf("wafx coraza requires directives")
	}
	if m.T1K != nil {
		if len(m.T1K.WafEngineAddrs) == 0 {
			return fmt.Errorf("wafx t1k requires waf_engine_addr")
		}
		if err := m.T1K.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Cleanup releases Coraza, T1K engines, and the JSONL file.
func (m *WAFX) Cleanup() error {
	var err error
	if m.t1kEnabled() && m.T1K.logger != nil {
		err = m.T1K.Cleanup()
	}
	m.releaseCoraza()
	m.closeLog()
	return err
}

func (m *WAFX) t1kEnabled() bool {
	return m.T1K != nil && len(m.T1K.WafEngineAddrs) > 0
}

func (m *WAFX) bindT1K() {
	if m.T1K == nil {
		return
	}
	m.T1K.detectOnly = m.detectOnly
	m.T1K.decisionHook = func(action string, r *http.Request, info decisionInfo) {
		m.writeEvent(newAccessEvent("t1k", action, r, info))
	}
}

func (m *WAFX) acquireCoraza() error {
	if m.Coraza == nil {
		return nil
	}
	key := m.Coraza.poolKey()
	value, _, err := corazaRegistry.LoadOrNew(key, func() (caddy.Destructor, error) {
		waf, err := m.Coraza.build(m.logger)
		if err != nil {
			return nil, err
		}
		return &pooledCoraza{waf: waf}, nil
	})
	if err != nil {
		return fmt.Errorf("coraza: %w", err)
	}
	m.poolKey = key
	m.waf = value.(*pooledCoraza).waf
	return nil
}

func (m *WAFX) releaseCoraza() {
	if m.poolKey == "" {
		return
	}
	_, _ = corazaRegistry.Delete(m.poolKey)
	m.poolKey = ""
	m.waf = nil
}

func (c *CorazaConfig) poolKey() string {
	sum := sha256.New()
	if c.LoadOWASPCRS {
		sum.Write([]byte{1})
	} else {
		sum.Write([]byte{0})
	}
	sum.Write([]byte(c.Directives))
	return hex.EncodeToString(sum.Sum(nil))
}

func (c *CorazaConfig) build(logger *zap.Logger) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig()
	if logger != nil {
		cfg = cfg.WithErrorCallback(func(mr types.MatchedRule) {
			logger.Debug("coraza rule match", zap.String("message", mr.ErrorLog()))
		})
	}
	if c.LoadOWASPCRS {
		cfg = cfg.WithRootFS(mergefs.Merge(coreruleset.FS, mergefsio.OSFS))
	}
	return coraza.NewWAF(cfg.WithDirectives(c.Directives))
}

func (m *WAFX) openLog() error {
	if m.LogFile == "" {
		return nil
	}
	f, err := os.OpenFile(m.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	m.logf = f
	return nil
}

func (m *WAFX) closeLog() {
	if m.logf == nil {
		return
	}
	_ = m.logf.Close()
	m.logf = nil
}

// ServeHTTP runs Coraza, then T1K, then the next handler.
// A Coraza deny in block mode is final. Engine errors fail open.
func (m *WAFX) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if m.waf != nil && m.inspectCoraza(w, r) {
		return nil
	}
	if m.t1kEnabled() {
		return m.T1K.ServeHTTP(w, r, next)
	}
	return next.ServeHTTP(w, r)
}

// inspectCoraza reports whether the response was already written.
// ponytail: request phases only. Response rules (CRS phase 3/4) need a
// wrapped ResponseWriter; add that when response inspection is in scope.
func (m *WAFX) inspectCoraza(w http.ResponseWriter, r *http.Request) bool {
	start := time.Now()
	tx := m.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if err := tx.Close(); err != nil && m.logger != nil {
			m.logger.Warn("closing coraza transaction", zap.String("tx_id", tx.ID()), zap.Error(err))
		}
	}()

	if tx.IsRuleEngineOff() {
		m.observe("passed", r, decisionInfo{EventID: tx.ID()}, time.Since(start))
		return false
	}

	it, err := processCorazaRequest(tx, r)
	elapsed := time.Since(start)
	if err != nil {
		if m.logger != nil {
			m.logger.Error("coraza inspect", zap.Error(err))
		}
		m.observe("error", r, decisionInfo{EventID: tx.ID(), Message: err.Error()}, elapsed)
		return false
	}
	if it == nil {
		m.observe("passed", r, decisionInfo{EventID: tx.ID()}, elapsed)
		return false
	}

	status := it.Status
	if status < 100 || status > 599 {
		status = http.StatusForbidden
	}
	info := decisionInfo{
		EventID: tx.ID(),
		RuleID:  it.RuleID,
		Status:  status,
		Message: ruleMessage(tx, it.RuleID),
	}
	if m.detectOnly {
		m.observe("detect_only", r, info, elapsed)
		return false
	}
	m.observe("blocked", r, info, elapsed)
	writeCorazaBlock(w, info)
	return true
}

func (m *WAFX) observe(action string, r *http.Request, info decisionInfo, elapsed time.Duration) {
	recordEngineDuration("coraza", elapsed.Seconds())
	recordEngineRequest("coraza", action)
	if action == "blocked" || !m.t1kEnabled() {
		wafMetrics.requestsTotal.WithLabelValues(action).Inc()
	}
	m.writeEvent(newAccessEvent("coraza", action, r, info))
}

func processCorazaRequest(tx types.Transaction, r *http.Request) (*types.Interruption, error) {
	client, cport := splitHostPort(r.RemoteAddr)
	tx.ProcessConnection(client, cport, "", 0)

	uri := r.RequestURI
	if uri == "" && r.URL != nil {
		uri = r.URL.RequestURI()
	}
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(uri, r.Method, proto)

	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(serverName(r.Host))
	}
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it, nil
	}

	if tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			return nil, fmt.Errorf("reading request body: %w", err)
		}
		reader, rerr := tx.RequestBodyReader()
		if rerr != nil {
			return nil, fmt.Errorf("request body reader: %w", rerr)
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(reader, r.Body), r.Body}
		if it != nil {
			return it, nil
		}
	}
	return tx.ProcessRequestBody()
}

func ruleMessage(tx types.Transaction, ruleID int) string {
	for _, mr := range tx.MatchedRules() {
		if mr.Rule().ID() == ruleID {
			if msg := mr.Message(); msg != "" {
				return msg
			}
		}
	}
	return ""
}

func writeCorazaBlock(w http.ResponseWriter, info decisionInfo) {
	payload := map[string]any{
		"message":  "Intercept illegal requests",
		"event_id": info.EventID,
		"engine":   "coraza",
		"rule_id":  info.RuleID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "Intercept illegal requests", info.Status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if info.EventID != "" {
		w.Header().Set("X-Event-ID", info.EventID)
	}
	w.WriteHeader(info.Status)
	_, _ = w.Write(body)
}

type accessEvent struct {
	Time    string `json:"ts"`
	Engine  string `json:"engine"`
	Action  string `json:"action"`
	Method  string `json:"method"`
	Host    string `json:"host"`
	URI     string `json:"uri"`
	Remote  string `json:"remote"`
	Status  int    `json:"status,omitempty"`
	RuleID  int    `json:"rule_id,omitempty"`
	EventID string `json:"event_id,omitempty"`
	Message string `json:"message,omitempty"`
}

func newAccessEvent(engine, action string, r *http.Request, info decisionInfo) accessEvent {
	ev := accessEvent{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Engine:  engine,
		Action:  action,
		Status:  info.Status,
		RuleID:  info.RuleID,
		EventID: info.EventID,
		Message: info.Message,
	}
	if r == nil {
		return ev
	}
	ev.Method = r.Method
	ev.Host = r.Host
	ev.Remote = r.RemoteAddr
	if r.RequestURI != "" {
		ev.URI = r.RequestURI
	} else if r.URL != nil {
		ev.URI = r.URL.RequestURI()
	}
	return ev
}

func (m *WAFX) writeEvent(ev accessEvent) {
	if m.logger != nil {
		level := zap.DebugLevel
		switch ev.Action {
		case "blocked", "detect_only":
			level = zap.WarnLevel
		case "error", "failopen":
			level = zap.ErrorLevel
		}
		if ce := m.logger.Check(level, "waf decision"); ce != nil {
			ce.Write(
				zap.String("engine", ev.Engine),
				zap.String("action", ev.Action),
				zap.String("method", ev.Method),
				zap.String("host", ev.Host),
				zap.String("uri", ev.URI),
				zap.String("remote", ev.Remote),
				zap.Int("status", ev.Status),
				zap.Int("rule_id", ev.RuleID),
				zap.String("event_id", ev.EventID),
				zap.String("message", ev.Message),
			)
		}
	}
	if m.logf == nil {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')
	m.logMu.Lock()
	_, err = m.logf.Write(line)
	m.logMu.Unlock()
	if err != nil && m.logger != nil {
		m.logger.Error("writing waf jsonl", zap.Error(err))
	}
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func serverName(host string) string {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	return name
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler.
func (m *WAFX) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.Err("expected tokens")
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "mode":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.Mode = d.Val()
			if m.Mode != "block" && m.Mode != "detect_only" {
				return d.Errf("mode must be block or detect_only")
			}
			if d.NextArg() {
				return d.ArgErr()
			}
		case "log_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.LogFile = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "coraza":
			if m.Coraza != nil {
				return d.Err("duplicate coraza block")
			}
			m.Coraza = &CorazaConfig{}
			if err := m.Coraza.unmarshalBlock(d); err != nil {
				return err
			}
		case "t1k":
			if m.T1K != nil {
				return d.Err("duplicate t1k block")
			}
			m.T1K = new(CaddyWAF)
			if err := m.T1K.unmarshalBlock(d); err != nil {
				return err
			}
		default:
			return d.Errf("unrecognized subdirective %s", d.Val())
		}
	}
	return nil
}

func (c *CorazaConfig) unmarshalBlock(d *caddyfile.Dispenser) error {
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "load_owasp_crs":
			if d.NextArg() {
				return d.ArgErr()
			}
			c.LoadOWASPCRS = true
		case "directives":
			if !d.NextArg() {
				return d.ArgErr()
			}
			c.Directives = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		default:
			return d.Errf("unrecognized coraza subdirective %s", d.Val())
		}
	}
	return nil
}

func parseWAFX(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m WAFX
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return &m, err
}

var (
	_ caddy.Provisioner           = (*WAFX)(nil)
	_ caddy.Validator             = (*WAFX)(nil)
	_ caddy.CleanerUpper          = (*WAFX)(nil)
	_ caddyhttp.MiddlewareHandler = (*WAFX)(nil)
	_ caddyfile.Unmarshaler       = (*WAFX)(nil)
)
