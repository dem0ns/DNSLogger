package main

import (
	"encoding/base64"
	"net"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/miekg/dns"
)

// dohResponseWriter is a minimal dns.ResponseWriter that captures the reply
// message produced by fullHandler.ServeDNS so it can be serialized back to the
// DoH client. Only the bits fullHandler actually uses are wired up.
type dohResponseWriter struct {
	msg        *dns.Msg
	remoteAddr net.Addr
}

func (w *dohResponseWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *dohResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (w *dohResponseWriter) LocalAddr() net.Addr        { return nil }
func (w *dohResponseWriter) RemoteAddr() net.Addr       { return w.remoteAddr }
func (w *dohResponseWriter) Close() error                { return nil }
func (w *dohResponseWriter) TsigStatus() error          { return nil }
func (w *dohResponseWriter) TsigTimersOnly(bool)         {}
func (w *dohResponseWriter) Hijack()                     {}

// handleDoH implements RFC 8484 DNS-over-HTTPS at /dns-query.
//
// Supported forms:
//   - GET  /dns-query?dns=<base64url(DNS wire message)>
//   - POST /dns-query  with body of type application/dns-message
//
// The reply is always served as application/dns-message.
func handleDoH(c *gin.Context) {
	var raw []byte
	var err error

	switch c.Request.Method {
	case "GET":
		param := c.Query("dns")
		if param == "" {
			c.String(http.StatusBadRequest, "missing 'dns' query parameter")
			return
		}
		// RFC 8484 mandates base64url WITHOUT padding.
		raw, err = base64.RawURLEncoding.DecodeString(param)
		if err != nil {
			// Fall back to padded base64url for lenient clients.
			raw, err = base64.URLEncoding.DecodeString(param)
			if err != nil {
				c.String(http.StatusBadRequest, "invalid base64 in 'dns' parameter")
				return
			}
		}
	case "POST":
		raw, err = c.GetRawData()
		if err != nil || len(raw) == 0 {
			c.String(http.StatusBadRequest, "empty or unreadable request body")
			return
		}
	default:
		c.String(http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(raw); err != nil {
		c.String(http.StatusBadRequest, "invalid DNS message: %v", err)
		return
	}

	// Route the query through the same handler the UDP server uses, so DoH
	// benefits from filter rules, upstream forwarding, logging and broadcast.
	//
	// For the source address: the IP comes from c.ClientIP(), which honours
	// X-Forwarded-For so that behind nginx we record the real client IP
	// (set via `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`)
	// rather than nginx's own 127.0.0.1. The port is taken from the actual
	// TCP peer (nginx's ephemeral port when proxied), so we never log the
	// meaningless "127.0.0.1:0" that a port-less UDPAddr would produce.
	_, portStr, err := net.SplitHostPort(c.Request.RemoteAddr)
	var srcPort int
	if err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil {
			srcPort = p
		}
	}
	srcIP := net.ParseIP(c.ClientIP())
	rw := &dohResponseWriter{remoteAddr: &net.UDPAddr{IP: srcIP, Port: srcPort}}
	(&fullHandler{}).ServeDNS(rw, req)

	if rw.msg == nil {
		c.String(http.StatusInternalServerError, "no response generated")
		return
	}

	out, err := rw.msg.Pack()
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to pack response: %v", err)
		return
	}

	c.Data(http.StatusOK, "application/dns-message", out)
}