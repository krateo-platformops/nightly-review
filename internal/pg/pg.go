// Package pg is the one Postgres connection the service opens: kagent's database, read with a role
// granted SELECT on `session` and `event` and nothing else. It keeps pg8000.native's calling convention —
// conn.run(sql, **named) with :name placeholders, rows as tuples — because the queries are written that
// way and their tests assert the arguments by name.
package pg

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	_ "github.com/lib/pq" // pure Go, as pg8000 was pure Python: no libpq in the image
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/krateo-platformops/nightly-review/internal/tracing"
)

// Conn is pg8000.native.Connection as the service uses it.
type Conn interface {
	Run(ctx context.Context, query string, args map[string]any) ([][]any, error)
	Close() error
}

// Traced is c with a client span around every Run, whichever Conn it is (the callers wrap what Connect
// returns, so a stand-in is spanned too). The span names the system and counts the rows. NEVER the
// statement or its arguments: the statements read user-authored messages, and the arguments are windows
// and limits that say nothing a span needs. A failure is an Error status with no description.
func Traced(c Conn) Conn { return tracedConn{c} }

type tracedConn struct{ Conn }

func (c tracedConn) Run(ctx context.Context, query string, args map[string]any) (out [][]any, err error) {
	ctx, span := tracing.Start(ctx, "nightly-review.db.query", trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system", "postgresql")))
	defer func() {
		span.SetAttributes(attribute.Int("nightly_review.db.rows", len(out)))
		if err != nil {
			span.SetStatus(codes.Error, "")
		}
		span.End()
	}()
	return c.Conn.Run(ctx, query, args)
}

// Params are pg8000.native.Connection's keyword arguments.
type Params struct {
	User, Password, Host, Database string
	Port                           int
	Timeout                        time.Duration
	// SSLMode is libpq's name for how the connection is encrypted and what of the server is checked;
	// empty means "disable". SSLRootCert is the path of the CA file the server is checked against; empty
	// means the image's own CA certificates.
	SSLMode, SSLRootCert string
}

// Connect opens a connection. A variable so a test can stand in for the database.
var Connect = func(ctx context.Context, p Params) (Conn, error) {
	db, err := sql.Open("postgres", dsn(p))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	cctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	if err := db.PingContext(cctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &conn{db: db, timeout: p.Timeout}, nil
}

// Encrypted says whether a connection made with these parameters is encrypted: in every mode but "disable"
// the driver refuses to go on with a server that offers no TLS.
func (p Params) Encrypted() bool { return p.SSLMode != "" && p.SSLMode != "disable" }

func dsn(p Params) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(p.User, p.Password),
		Host: p.Host + ":" + strconv.Itoa(p.Port), Path: "/" + p.Database}
	q := url.Values{}
	// Always named: lib/pq's own default would be to require TLS.
	mode := p.SSLMode
	if mode == "" {
		mode = "disable"
	}
	q.Set("sslmode", mode)
	if p.SSLRootCert != "" && mode != "disable" {
		q.Set("sslrootcert", p.SSLRootCert)
	}
	q.Set("connect_timeout", strconv.Itoa(int(p.Timeout.Seconds())))
	u.RawQuery = q.Encode()
	return u.String()
}

type conn struct {
	db      *sql.DB
	timeout time.Duration
}

func (c *conn) Close() error { return c.db.Close() }

// Run executes one statement with pg8000's named placeholders and returns every row.
func (c *conn) Run(ctx context.Context, query string, args map[string]any) ([][]any, error) {
	stmt, names := ToStatement(query)
	vals := make([]any, len(names))
	for i, n := range names {
		v, ok := args[n]
		if !ok {
			return nil, fmt.Errorf("missing parameter %s", n)
		}
		vals[i] = v
	}
	qctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	rows, err := c.db.QueryContext(qctx, stmt, vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]any
	for rows.Next() {
		row := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range row {
			ptrs[i] = &row[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		for i, v := range row {
			if b, ok := v.([]byte); ok { // text columns arrive as bytes from lib/pq
				row[i] = string(b)
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ToStatement ports pg8000.native.to_statement: :name placeholders become $1, $2… (a repeated name
// reuses its number), except inside quotes, quoted identifiers, dollar quotes and -- comments, and
// except `::` casts and `:=`.
func ToStatement(query string) (string, []string) {
	const (
		out = iota
		inSQ
		inQI
		inES
		inPN
		inCO
		inDQ
	)
	rs := []rune(query)
	state := out
	inQuoteEscape := false
	var placeholders []string
	var b strings.Builder
	var prev rune = -1
	for i, c := range rs {
		var next rune = -1
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		switch state {
		case out:
			switch {
			case c == '\'':
				b.WriteRune(c)
				if prev == 'E' {
					state = inES
				} else {
					state = inSQ
				}
			case c == '"':
				b.WriteRune(c)
				state = inQI
			case c == '-':
				b.WriteRune(c)
				if prev == '-' {
					state = inCO
				}
			case c == '$':
				b.WriteRune(c)
				if prev == '$' {
					state = inDQ
				}
			case c == ':' && next != ':' && next != '=' && next != -1 && prev != ':':
				state = inPN
				placeholders = append(placeholders, "")
			default:
				b.WriteRune(c)
			}
		case inSQ:
			if c == '\'' {
				switch {
				case inQuoteEscape:
					inQuoteEscape = false
				case next == '\'':
					inQuoteEscape = true
				default:
					state = out
				}
			}
			b.WriteRune(c)
		case inQI:
			if c == '"' {
				state = out
			}
			b.WriteRune(c)
		case inES:
			if c == '\'' && prev != '\\' {
				state = out
			}
			b.WriteRune(c)
		case inPN:
			placeholders[len(placeholders)-1] += string(c)
			if next == -1 || (!isAlnum(next) && next != '_') {
				state = out
				last := placeholders[len(placeholders)-1]
				idx := -1
				for j, p := range placeholders[:len(placeholders)-1] {
					if p == last {
						idx = j
						break
					}
				}
				if idx >= 0 {
					fmt.Fprintf(&b, "$%d", idx+1)
					placeholders = placeholders[:len(placeholders)-1]
				} else {
					fmt.Fprintf(&b, "$%d", len(placeholders))
				}
			}
		case inCO:
			b.WriteRune(c)
			if c == '\n' {
				state = out
			}
		case inDQ:
			b.WriteRune(c)
			if c == '$' && prev == '$' {
				state = out
			}
		}
		prev = c
	}
	return b.String(), placeholders
}

func isAlnum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.N, r)
}
