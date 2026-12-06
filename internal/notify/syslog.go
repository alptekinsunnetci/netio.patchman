package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/store"
	"netio.patchman/internal/version"
)

// Syslog channels send notifications (and, when chosen, every audit record)
// to a SIEM or log server as RFC 5424 messages over UDP, TCP (octet
// counting, RFC 6587) or TLS (RFC 5425). The message body is JSON or, for
// SIEMs that expect it, ArcSight CEF.

// Syslog transports and formats (channel Config "transport" and "format").
const (
	SyslogUDP     = "udp"
	SyslogTCP     = "tcp"
	SyslogTLS     = "tls"
	SyslogRFC5424 = "rfc5424"
	SyslogCEF     = "cef"
)

// SyslogTransports and SyslogFormats list the choices in form order.
var (
	SyslogTransports = []string{SyslogTLS, SyslogTCP, SyslogUDP}
	SyslogFormats    = []string{SyslogRFC5424, SyslogCEF}
)

// SyslogAddress returns host:port with the transport's default port added
// (UDP/TCP 514, TLS 6514); ok is false for an invalid address.
func SyslogAddress(addr, transport string) (string, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" || len(addr) > 255 || strings.ContainsAny(addr, "/ \t\r\n") {
		return "", false
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		n, err := strconv.Atoi(port)
		return addr, host != "" && err == nil && n > 0 && n < 65536
	}
	port := "514"
	if transport == SyslogTLS {
		port = "6514"
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port), true
}

// ParseCAPEM checks an optional PEM bundle for TLS syslog servers signed by
// a private CA.
func ParseCAPEM(pem string) (*x509.CertPool, error) {
	if strings.TrimSpace(pem) == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("no certificate in PEM")
	}
	return pool, nil
}

const (
	facilityLocal0 = 16 // notifications
	facilityAudit  = 13 // "log audit"
	maxUDPMessage  = 8000
)

func syslogSeverity(level string) int {
	switch level {
	case store.LevelCritical:
		return 2
	case store.LevelWarning:
		return 4
	}
	return 6
}

func cefSeverity(level string) int {
	switch level {
	case store.LevelCritical:
		return 9
	case store.LevelWarning:
		return 6
	}
	return 3
}

// syslogHost is the HOSTNAME of the messages: the dashboard's host name.
func (d *Dispatcher) syslogHost() string {
	if d.sys != nil {
		if u, err := url.Parse(d.sys.Get().BaseURLString()); err == nil && u.Hostname() != "" {
			return printable(u.Hostname(), 255)
		}
	}
	return "-"
}

// printable keeps printable US-ASCII without spaces (RFC 5424 header fields).
func printable(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if c := s[i]; c > 32 && c < 127 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// rfc5424 formats one message: no structured data, the body as MSG.
func rfc5424(facility, severity int, at time.Time, host, msgID, msg string) string {
	return fmt.Sprintf("<%d>1 %s %s %s - %s - %s", facility*8+severity, at.UTC().Format("2006-01-02T15:04:05.000Z"),
		host, brand.Name, printable(msgID, 32), msg)
}

var (
	cefHeader = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ")
	cefValue  = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`)
)

// cef formats an ArcSight Common Event Format record.
func cef(signature, name string, severity int, ext [][2]string) string {
	var b strings.Builder
	b.WriteString("CEF:0|" + cefHeader.Replace(brand.Name) + "|" + cefHeader.Replace(brand.Name) + "|" + cefHeader.Replace(version.Version) + "|")
	b.WriteString(cefHeader.Replace(truncateRunes(signature, 100)) + "|" + cefHeader.Replace(truncateRunes(name, 512)) + "|" + strconv.Itoa(severity) + "|")
	first := true
	for _, kv := range ext {
		if kv[1] == "" {
			continue
		}
		if !first {
			b.WriteByte(' ')
		}
		first = false
		b.WriteString(kv[0] + "=" + cefValue.Replace(truncateRunes(kv[1], 1023)))
	}
	return b.String()
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

// syslogNotification sends a notification to a syslog channel.
func (d *Dispatcher) syslogNotification(ctx context.Context, c store.Channel, n store.Notification, m Message) error {
	at := n.CreatedAt
	if at.IsZero() {
		at = time.Now()
	}
	var body string
	if c.Config["format"] == SyslogCEF {
		body = cef(n.Kind, m.Text, cefSeverity(n.Level), [][2]string{
			{"rt", strconv.FormatInt(at.UnixMilli(), 10)}, {"cat", EventOf(n)}, {"msg", m.Text}, {"request", m.URL},
			{"cs1Label", "level"}, {"cs1", n.Level},
		})
	} else {
		b, _ := json.Marshal(map[string]any{"event": EventOf(n), "kind": n.Kind, "level": n.Level, "title": m.Title, "text": m.Text,
			"url": m.URL, "params": n.Params, "time": at.UTC().Format(time.RFC3339)})
		body = string(b)
	}
	return d.syslogSend(ctx, c, rfc5424(facilityLocal0, syslogSeverity(n.Level), at, d.syslogHost(), n.Kind, body))
}

// syslogAudit sends an audit record to a syslog channel.
func (d *Dispatcher) syslogAudit(ctx context.Context, c store.Channel, e store.AuditEntry) error {
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	var body string
	if c.Config["format"] == SyslogCEF {
		ext := [][2]string{{"rt", strconv.FormatInt(at.UnixMilli(), 10)}, {"act", e.Action}, {"suser", e.UserEmail}}
		if net.ParseIP(e.IP) != nil {
			ext = append(ext, [2]string{"src", e.IP})
		}
		ext = append(ext, [2]string{"msg", e.Details}, [2]string{"cs1Label", "target"}, [2]string{"cs1", e.Target})
		body = cef("audit."+e.Action, e.Action, 3, ext)
	} else {
		b, _ := json.Marshal(map[string]any{"type": "audit", "action": e.Action, "target": e.Target, "details": e.Details,
			"user": e.UserEmail, "ip": e.IP, "time": at.UTC().Format(time.RFC3339)})
		body = string(b)
	}
	return d.syslogSend(ctx, c, rfc5424(facilityAudit, 6, at, d.syslogHost(), "audit", body))
}

// syslogSend opens a connection, writes one message and closes it.
func (d *Dispatcher) syslogSend(ctx context.Context, c store.Channel, msg string) error {
	transport := c.Config["transport"]
	addr, ok := SyslogAddress(c.URL, transport)
	if !ok {
		return errors.New("syslog: invalid address")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	switch transport {
	case SyslogUDP:
		var dialer net.Dialer
		conn, err = dialer.DialContext(ctx, "udp", addr)
		if len(msg) > maxUDPMessage {
			msg = msg[:maxUDPMessage]
			for !utf8.ValidString(msg) {
				msg = msg[:len(msg)-1]
			}
		}
	case SyslogTCP:
		var dialer net.Dialer
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	case SyslogTLS:
		pool, perr := ParseCAPEM(c.Config["ca_pem"])
		if perr != nil {
			return perr
		}
		host, _, _ := net.SplitHostPort(addr)
		dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host}}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	default:
		return fmt.Errorf("syslog: unknown transport %q", transport)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	frame := msg
	if transport != SyslogUDP {
		frame = strconv.Itoa(len(msg)) + " " + msg // octet counting
	}
	_, err = conn.Write([]byte(frame))
	return err
}

// EnqueueAudit queues an audit record for the syslog channels that forward
// the audit log, without blocking.
func (d *Dispatcher) EnqueueAudit(e store.AuditEntry) {
	select {
	case d.qa <- e:
	default:
		d.logger.Warn(d.l.T("log.channel.queue_full"), slog.String("kind", "audit"))
	}
}

// deliverAudit forwards an audit record. Audit deliveries are not kept in
// the delivery history (they would double the audit log); a failure is
// recorded on the channel.
func (d *Dispatcher) deliverAudit(ctx context.Context, e store.AuditEntry) {
	chans, err := d.st.ListChannels(ctx)
	if err != nil {
		d.logger.Warn(d.l.T("log.channel.failed"), slog.String("error", err.Error()))
		return
	}
	for _, c := range chans {
		if !c.ForwardsAudit() {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case d.sending <- struct{}{}:
		}
		go func() {
			defer func() { <-d.sending }()
			var err error
			for attempt := 0; ; attempt++ {
				if err = d.syslogAudit(ctx, c, e); err == nil || attempt >= len(d.retryDelays) {
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(d.retryDelays[attempt]):
				}
			}
			msg := ""
			if err = d.clean(c, err); err != nil {
				msg = err.Error()
				d.logger.Warn(d.l.T("log.channel.failed"), slog.String("channel", c.Name), slog.String("type", c.Type), slog.String("error", msg))
			}
			_ = d.st.RecordChannelResult(ctx, c.ID, msg)
		}()
	}
}
