package caddy_waf_t1k

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	t1k "github.com/chaitin/t1k-go"
	"github.com/chaitin/t1k-go/detection"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
)

const fastDirectives = `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecAction "id:900000,phase:1,nolog,pass,ctl:requestBodyProcessor=URLENCODED"
SecRule ARGS "@detectSQLi" "id:100001,phase:1,deny,status:403,log,msg:'sqli'"
SecRule ARGS "@detectXSS" "id:100002,phase:1,deny,status:403,log,msg:'xss'"
SecRule ARGS|REQUEST_BODY "@detectSQLi" "id:100003,phase:2,deny,status:403,log,msg:'sqli-body'"
SecRule ARGS|REQUEST_BODY "@detectXSS" "id:100004,phase:2,deny,status:403,log,msg:'xss-body'"
`

const crsDirectives = `
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
SecRuleEngine On
`

func newTestWAFX(t *testing.T, directives string, crs bool) *WAFX {
	t.Helper()
	ensureWAFMetrics(t)
	m := &WAFX{
		Mode:   "block",
		logger: zap.NewNop(),
		Coraza: &CorazaConfig{Directives: directives, LoadOWASPCRS: crs},
	}
	if err := m.acquireCoraza(); err != nil {
		t.Fatalf("acquireCoraza: %v", err)
	}
	t.Cleanup(func() { _ = m.Cleanup() })
	return m
}

func newWAFXRequest(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; wafx-test)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Accept-Language", "en")
	return req
}

func doWAFX(t *testing.T, m *WAFX, req *http.Request) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	rr := httptest.NewRecorder()
	nextCalled := false
	err := m.ServeHTTP(rr, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return nil
	}))
	if err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	return rr, nextCalled
}

func TestCorazaBlocksSQLiAndXSS(t *testing.T) {
	m := newTestWAFX(t, fastDirectives, false)
	m.LogFile = filepath.Join(t.TempDir(), "waf.jsonl")
	if err := m.openLog(); err != nil {
		t.Fatal(err)
	}

	sqli := "/search?q=" + url.QueryEscape("1' UNION SELECT 1,2,3--")
	xss := "/search?q=" + url.QueryEscape("<script>alert(1)</script>")

	beforeBlocked := testutil.ToFloat64(wafMetrics.engineRequests.WithLabelValues("coraza", "blocked"))

	rr, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, sqli, nil))
	if next {
		t.Fatal("sqli reached the next handler")
	}
	if rr.Code != http.StatusForbidden {
		t.Fatalf("sqli status = %d, want 403", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"engine":"coraza"`) {
		t.Fatalf("sqli body = %s", rr.Body.String())
	}

	rr, next = doWAFX(t, m, newWAFXRequest(http.MethodGet, xss, nil))
	if next {
		t.Fatal("xss reached the next handler")
	}
	if rr.Code != http.StatusForbidden {
		t.Fatalf("xss status = %d, want 403", rr.Code)
	}

	form := url.Values{"q": {"1' UNION SELECT 1,2,3--"}}.Encode()
	req := newWAFXRequest(http.MethodPost, "/comment", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr, next = doWAFX(t, m, req)
	if next {
		t.Fatal("body sqli reached the next handler")
	}
	if rr.Code != http.StatusForbidden {
		t.Fatalf("body sqli status = %d, want 403", rr.Code)
	}

	rr, next = doWAFX(t, m, newWAFXRequest(http.MethodGet, "/search?q=hello", nil))
	if !next || rr.Code != http.StatusOK {
		t.Fatalf("benign next=%v status=%d", next, rr.Code)
	}

	got := testutil.ToFloat64(wafMetrics.engineRequests.WithLabelValues("coraza", "blocked"))
	if got != beforeBlocked+3 {
		t.Fatalf("coraza blocked = %v, want %v", got, beforeBlocked+3)
	}

	events := readJSONL(t, m.LogFile)
	var blocks int
	for _, ev := range events {
		if ev.Engine == "coraza" && ev.Action == "blocked" {
			blocks++
			if ev.RuleID == 0 || ev.EventID == "" || ev.URI == "" {
				t.Fatalf("incomplete block event: %+v", ev)
			}
		}
	}
	if blocks != 3 {
		t.Fatalf("jsonl blocks = %d, want 3", blocks)
	}
}

func TestCorazaCRSBlocksSQLiAndXSS(t *testing.T) {
	m := newTestWAFX(t, crsDirectives, true)

	benign, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, "/search?q=hello", nil))
	if !next || benign.Code != http.StatusOK {
		t.Fatalf("crs benign next=%v status=%d body=%s", next, benign.Code, benign.Body.String())
	}

	sqli := "/search?q=" + url.QueryEscape("1' UNION SELECT username,password FROM users--")
	rr, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, sqli, nil))
	if next || rr.Code != http.StatusForbidden {
		t.Fatalf("crs sqli next=%v status=%d body=%s", next, rr.Code, rr.Body.String())
	}

	xss := "/search?q=" + url.QueryEscape("<script>alert(1)</script>")
	rr, next = doWAFX(t, m, newWAFXRequest(http.MethodGet, xss, nil))
	if next || rr.Code != http.StatusForbidden {
		t.Fatalf("crs xss next=%v status=%d body=%s", next, rr.Code, rr.Body.String())
	}
}

func TestWAFXCorazaRunsBeforeT1K(t *testing.T) {
	ensureWAFMetrics(t)
	m := newTestWAFX(t, fastDirectives, false)
	var calls atomic.Int32
	m.T1K = newTestWAF(EnginePool{
		&Engine{addr: "192.0.2.9:8000", maxFails: 0, detectFn: func(*http.Request) (*detection.Result, error) {
			calls.Add(1)
			return &detection.Result{Head: '?'}, nil
		}},
	}, 0)
	m.T1K.WafEngineAddrs = []string{"192.0.2.9:8000"}
	m.bindT1K()

	sqli := "/search?q=" + url.QueryEscape("1' UNION SELECT 1,2,3--")
	rr, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, sqli, nil))
	if next || rr.Code != http.StatusForbidden {
		t.Fatalf("coraza block next=%v status=%d", next, rr.Code)
	}
	if calls.Load() != 0 {
		t.Fatalf("t1k calls after coraza deny = %d, want 0", calls.Load())
	}

	rr, next = doWAFX(t, m, newWAFXRequest(http.MethodGet, "/search?q=hello", nil))
	if next {
		t.Fatal("t1k block should not call next")
	}
	if calls.Load() != 1 {
		t.Fatalf("t1k calls = %d, want 1", calls.Load())
	}
	if rr.Code != http.StatusNotImplemented {
		t.Fatalf("t1k status = %d, want 501", rr.Code)
	}
}

func TestWAFXDetectOnlyContinues(t *testing.T) {
	m := newTestWAFX(t, fastDirectives, false)
	m.detectOnly = true
	sqli := "/search?q=" + url.QueryEscape("1' UNION SELECT 1,2,3--")
	before := testutil.ToFloat64(wafMetrics.engineRequests.WithLabelValues("coraza", "detect_only"))
	rr, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, sqli, nil))
	if !next || rr.Code != http.StatusOK {
		t.Fatalf("detect_only next=%v status=%d", next, rr.Code)
	}
	got := testutil.ToFloat64(wafMetrics.engineRequests.WithLabelValues("coraza", "detect_only"))
	if got != before+1 {
		t.Fatalf("detect_only = %v, want %v", got, before+1)
	}
}

func TestWAFXProvisionCoraza(t *testing.T) {
	ensureWAFMetrics(t)
	m := &WAFX{
		Coraza: &CorazaConfig{Directives: "SecRuleEngine On\n"},
		logger: zap.NewNop(),
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	m.logger = zap.NewNop()
	t.Cleanup(func() { _ = m.Cleanup() })
	if m.waf == nil {
		t.Fatal("coraza WAF was not built")
	}
	rr, next := doWAFX(t, m, newWAFXRequest(http.MethodGet, "/search?q=hello", nil))
	if !next || rr.Code != http.StatusOK {
		t.Fatalf("provisioned coraza next=%v status=%d", next, rr.Code)
	}
}

func TestWAFXT1KBlockAcquiresEngine(t *testing.T) {
	ensureWAFMetrics(t)
	input := "wafx {\n\tt1k {\n\t\twaf_engine_addr 203.0.113.50:8000\n\t\tmax_idle 1\n\t\tmax_cap 1\n\t}\n}\n"
	d := caddyfile.NewTestDispenser(input)
	var m WAFX
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	m.T1K.logger = zap.NewNop()
	m.T1K.poolFactory = func(*t1k.PoolConfig) (*t1k.ChannelPool, error) { return nil, nil }
	if err := m.T1K.acquireEngines(); err != nil {
		t.Fatalf("acquireEngines: %v", err)
	}
	if len(m.T1K.Engines) != 1 || m.T1K.Engines[0].addr != "203.0.113.50:8000" {
		t.Fatalf("engines = %+v", m.T1K.Engines)
	}
	key := m.T1K.acquiredKeys[0]
	if refs, ok := engineRegistry.References(key); !ok || refs != 1 {
		t.Fatalf("references = %d, exists = %v; want 1", refs, ok)
	}
	if err := m.T1K.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if refs, ok := engineRegistry.References(key); ok {
		t.Fatalf("engine still registered after cleanup (refs=%d)", refs)
	}
}

func TestUnmarshalWAFX(t *testing.T) {
	input := "wafx {\n\tmode detect_only\n\tlog_file /tmp/wafx.jsonl\n\tcoraza {\n\t\tload_owasp_crs\n\t\tdirectives `SecRuleEngine On\nInclude @owasp_crs/*.conf`\n\t}\n\tt1k {\n\t\twaf_engine_addr 192.0.2.1:8000\n\t\tlb_retries 2\n\t}\n}\n"
	d := caddyfile.NewTestDispenser(input)
	var m WAFX
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatal(err)
	}
	if m.Mode != "detect_only" || m.LogFile != "/tmp/wafx.jsonl" {
		t.Fatalf("mode=%q log=%q", m.Mode, m.LogFile)
	}
	if m.Coraza == nil || !m.Coraza.LoadOWASPCRS || !strings.Contains(m.Coraza.Directives, "SecRuleEngine On") {
		t.Fatalf("coraza = %+v", m.Coraza)
	}
	if m.T1K == nil || len(m.T1K.WafEngineAddrs) != 1 || m.T1K.LoadBalancing == nil || m.T1K.LoadBalancing.Retries != 2 {
		t.Fatalf("t1k = %+v", m.T1K)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUnmarshalWAFXRejectsEmptyAndBadMode(t *testing.T) {
	var empty WAFX
	if err := empty.UnmarshalCaddyfile(caddyfile.NewTestDispenser("wafx {\n}\n")); err != nil {
		t.Fatal(err)
	}
	if err := empty.Validate(); err == nil {
		t.Fatal("expected error for an empty wafx block")
	}

	var bad WAFX
	if err := bad.UnmarshalCaddyfile(caddyfile.NewTestDispenser("wafx {\n\tmode audit\n}\n")); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func readJSONL(t *testing.T, path string) []accessEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events []accessEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev accessEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("jsonl: %v", err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}
