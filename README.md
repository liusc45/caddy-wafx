# caddy-wafx

Apache-2.0 WAF handler for [Caddy](https://github.com/caddyserver/caddy) and Caddy-based servers such as FrankenPHP. This repository is a fork of [W0n9/caddy_waf_t1k](https://github.com/W0n9/caddy_waf_t1k). The Go module path is `github.com/liusc45/caddy-wafx`.

One handler can run [Coraza](https://github.com/corazawaf/coraza) with the [OWASP Core Rule Set](https://github.com/corazawaf/coraza-coreruleset), the existing T1K client that talks to a [Chaitin SafeLine](https://github.com/chaitin/SafeLine) detector, or both. Phase 0 does not include a web admin panel, a native detection engine, or any SafeLine proprietary binary. Coraza and CRS are pure Go (no cgo).

License: [Apache-2.0](License). Coraza and the embedded CRS are Apache-2.0 as well.

## Phase 0

- Directive `wafx` (`http.handlers.wafx`), ordered before `reverse_proxy`.
- Coraza only, T1K only, or both. **Order is fixed: Coraza request phases, then T1K.** A Coraza deny does not call T1K.
- `mode block` (default) or `mode detect_only` (log the match and continue). `detect_only` applies to both engines.
- JSONL decision log via `log_file`, plus the same fields on the Caddy logger.
- Prometheus metrics for both engines.
- The original `waf_chaitin` directive is unchanged.

Not in Phase 0: CRS response phases (phase 3/4), Unix-socket T1K addresses (use `IP:port`), and an admin UI. Engine errors fail open, matching the original plugin.

## Build

Caddy plugins are built with [xcaddy](https://github.com/caddyserver/xcaddy). The T1K client is the Apache-2.0 module `github.com/w0n9/t1k-go` (pinned in `go.mod` at v1.5.10).

```bash
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

xcaddy build \
  --with github.com/liusc45/caddy-wafx \
  --replace github.com/chaitin/t1k-go=github.com/w0n9/t1k-go@v1.5.10
```

From this checkout:

```bash
xcaddy build \
  --with github.com/liusc45/caddy-wafx=. \
  --replace github.com/chaitin/t1k-go=github.com/w0n9/t1k-go@v1.5.10 \
  --output ./build/caddy
```

FrankenPHP embeds Caddy. Pass the same `--with github.com/liusc45/caddy-wafx` and `--replace` to the xcaddy invocation that builds the FrankenPHP binary.

```bash
CGO_ENABLED=0 go test ./...
```

Unit tests do not need a running detector. Coraza tests block a SQLi sample and an XSS sample, including one run against the embedded CRS.

## Caddyfile

`wafx` runs before `reverse_proxy`. Inside a `route` block, put it first so it sees the request before the proxy.

### Coraza + OWASP CRS only

`load_owasp_crs` mounts the CRS files that ship inside the binary. `@` paths are not files on disk. `@coraza.conf-recommended` sets `SecRuleEngine DetectionOnly`, so **`SecRuleEngine On` has to come after the includes** or nothing is denied.

```caddyfile
example.com {
	wafx {
		log_file /var/log/caddy/wafx.jsonl
		coraza {
			load_owasp_crs
			directives `
				Include @coraza.conf-recommended
				Include @crs-setup.conf.example
				Include @owasp_crs/*.conf
				SecRuleEngine On
			`
		}
	}
	reverse_proxy 127.0.0.1:8080
}
```

To shadow the rules without blocking:

```caddyfile
wafx {
	mode detect_only
	coraza {
		load_owasp_crs
		directives `
			Include @coraza.conf-recommended
			Include @crs-setup.conf.example
			Include @owasp_crs/*.conf
			SecRuleEngine On
		`
	}
}
```

`SecRuleEngine On` is still required in `detect_only`. The handler logs the interruption and forwards the request. `SecRuleEngine DetectionOnly` inside the directives produces no interruption, so this handler has nothing to log.

### T1K / SafeLine only

Point `waf_engine_addr` at the SafeLine detector's T1K listener (TCP port 8000 in the stock compose file). This module is the client. It does not embed the detector and it does not call the management API.

```caddyfile
example.com {
	wafx {
		log_file /var/log/caddy/wafx.jsonl
		t1k {
			waf_engine_addr 169.254.0.5:8000 169.254.0.6:8000
			initial_cap 1
			max_idle 16
			max_cap 32
			idle_timeout 30s
			lb_policy round_robin
			lb_retries 1
			max_body_size 1MiB
			health_fail_duration 30s
			health_max_fails 3
		}
	}
	reverse_proxy 127.0.0.1:8080
}
```

Addresses are `IP:port`. Hostnames and Unix sockets are rejected.

### Coraza then T1K

```caddyfile
example.com {
	wafx {
		mode block
		log_file /var/log/caddy/wafx.jsonl
		coraza {
			load_owasp_crs
			directives `
				Include @coraza.conf-recommended
				Include @crs-setup.conf.example
				Include @owasp_crs/*.conf
				SecRuleEngine On
			`
		}
		t1k {
			waf_engine_addr 169.254.0.5:8000
		}
	}
	reverse_proxy 127.0.0.1:8080
}
```

A request Coraza denies is answered immediately. A request Coraza passes is sent to T1K. `detect_only` logs a Coraza match and still calls T1K.

### Legacy `waf_chaitin`

Existing configs keep working. Behavior, status code, and pool semantics are the same as upstream.

```caddyfile
(waf) {
	route {
		waf_chaitin {
			waf_engine_addr 169.254.0.5:8000 169.254.0.6:8000
			initial_cap 1
			max_idle 16
			max_cap 32
			idle_timeout 30s
			lb_policy round_robin
			lb_retries 1
			max_body_size 1MiB
			health_fail_duration 30s
			health_max_fails 3
		}
	}
}
```

## Block responses

| Engine | Status | Body |
|--------|--------|------|
| Coraza | status from the interrupting rule (CRS deny is 403) | `{"message":"Intercept illegal requests","event_id":"...","engine":"coraza","rule_id":942100}` |
| T1K | 501 | `{"message":"Intercept illegal requests","event_id":"..."}` |

Both set `Content-Type: application/json` and `X-Event-ID`.

## JSONL

`log_file` appends one JSON object per decision (Coraza and T1K). The line is a single `write`. Fields:

`ts`, `engine` (`coraza` or `t1k`), `action` (`passed`, `blocked`, `detect_only`, `error`, `failopen`), `method`, `host`, `uri`, `remote`, and when present `status`, `rule_id`, `event_id`, `message`.

The URI is the request target, including the query string. The log does not copy headers or the body. The same decision is also written to the site logger (`waf decision`).

## Request body

Coraza reads the body when `SecRequestBodyAccess` is on and puts it back on the request for the next handler. T1K's `max_body_size` still limits how many body bytes are sent to the detector; the full body is forwarded downstream. `0` means unlimited. Sizes accept `go-humanize` suffixes (`1MiB`, `1MB`).

T1K retries (`lb_retries`) apply only to engine errors. Client errors are not retried. `lb_retries 0` fail-opens on the first engine error.

## Shared T1K pools

Instances that use the same `waf_engine_addr` and the same pool and health settings share one connection pool. Pool and health series are labeled by address only. See `docs/adr/0001-shared-engine-pool.md`.

## Prometheus

Scrape Caddy's `metrics` handler or `GET http://localhost:2019/metrics`.

```caddyfile
:9090 {
	metrics /metrics
}
```

**Per engine** (`engine` is `coraza` or `t1k`):

| Metric | Labels | Description |
|--------|--------|-------------|
| `caddy_waf_engine_requests_total` | `engine`, `action` | Decision from that engine |
| `caddy_waf_engine_detect_duration_seconds` | `engine` | Time spent in that engine |

**Handler outcome** (one sample per request when the decision is final):

| Metric | Labels | Description |
|--------|--------|-------------|
| `caddy_waf_requests_total` | `action` | `blocked`, `passed`, `error`, `failopen`, `detect_only` |
| `caddy_waf_detect_duration_seconds` | `engine` | T1K latency, labeled by detector address |
| `caddy_waf_oversize_requests_total` | — | Bodies truncated before T1K detection |

When both engines run, a Coraza deny is the final action. A Coraza pass is counted on `caddy_waf_engine_requests_total{engine="coraza"}` and the final action comes from T1K.

**T1K pool and health** (gauges refreshed every 10s, label `engine` is the address):

| Metric | Description |
|--------|-------------|
| `caddy_waf_engines_healthy` | 1 healthy, 0 unhealthy |
| `caddy_waf_pool_idle_conns` | Idle TCP connections |
| `caddy_waf_pool_active_conns` | Active TCP connections |
| `caddy_waf_pool_max_conns` | Configured max connections |
| `caddy_waf_pool_waiting_requests` | Requests waiting for a connection |
| `caddy_waf_connection_errors_total` | `engine`, `reason`: connection_refused, dial_timeout, broken_pipe, max_active_reached, pool_closed, client_error, other |
| `caddy_waf_pool_events_total` | `engine`, `reason`: dial_failed, idle_expired, ping_failed, pool_full_close, max_active_hit |

```promql
sum by (engine, action) (rate(caddy_waf_engine_requests_total[5m]))
caddy_waf_engines_healthy == 0
```

## Module IDs

- `http.handlers.wafx`
- `http.handlers.waf_chaitin`
- `http.waf_chaitin.selection_policies.random`
- `http.waf_chaitin.selection_policies.round_robin`
