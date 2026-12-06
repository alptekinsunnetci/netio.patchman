package web_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"netio.patchman/internal/store"
)

// syslogSink collects messages from a TCP/TLS listener (octet counting) or a
// UDP socket.
type syslogSink struct {
	mu   sync.Mutex
	msgs []string
}

func (s *syslogSink) add(m string) {
	s.mu.Lock()
	s.msgs = append(s.msgs, m)
	s.mu.Unlock()
}

func (s *syslogSink) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.msgs...)
}

func (s *syslogSink) find(sub string) string {
	for _, m := range s.all() {
		if strings.Contains(m, sub) {
			return m
		}
	}
	return ""
}

func (s *syslogSink) serveStream(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				head, err := r.ReadString(' ')
				if err != nil {
					return
				}
				n, err := strconv.Atoi(strings.TrimSpace(head))
				if err != nil {
					return
				}
				buf := make([]byte, n)
				if _, err := ioReadFull(r, buf); err != nil {
					return
				}
				s.add(string(buf))
			}
		}(conn)
	}
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "siem"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSyslogChannel(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	admin := setupAdmin(t, e)
	token := e.csrf(admin)

	tcp, tlsSink, udp := &syslogSink{}, &syslogSink{}, &syslogSink{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go tcp.serveStream(ln)
	cert, caPEM := selfSigned(t)
	tln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tln.Close() })
	go tlsSink.serveStream(tln)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.add(string(buf[:n]))
		}
	}()

	status, body, _ := e.do(admin, "POST", "/settings/channels", url.Values{"_csrf": {token}, "type": {"syslog"}, "name": {"SIEM"}, "min_level": {"info"},
		"syslog_server": {"siem/x"}, "transport": {"tcp"}, "format": {"rfc5424"}})
	expect(t, "bad server", status, 400, body, "adres:port")
	status, body, _ = e.do(admin, "POST", "/settings/channels", url.Values{"_csrf": {token}, "type": {"syslog"}, "name": {"SIEM"}, "min_level": {"info"},
		"syslog_server": {tln.Addr().String()}, "transport": {"tls"}, "format": {"cef"}, "ca_pem": {"not a certificate"}})
	expect(t, "bad CA", status, 400, body, "PEM")

	e.st.OnNotification(e.channels.Enqueue)
	e.st.OnAudit(e.channels.EnqueueAudit)
	go e.channels.Run(ctx)
	for _, f := range []url.Values{
		{"type": {"syslog"}, "name": {"SIEM TCP"}, "min_level": {"info"}, "syslog_server": {ln.Addr().String()}, "transport": {"tcp"},
			"format": {"rfc5424"}, "audit": {"1"}},
		{"type": {"syslog"}, "name": {"SIEM TLS"}, "min_level": {"warning"}, "syslog_server": {tln.Addr().String()}, "transport": {"tls"},
			"format": {"cef"}, "ca_pem": {caPEM}},
		{"type": {"syslog"}, "name": {"SIEM UDP"}, "min_level": {"critical"}, "syslog_server": {pc.LocalAddr().String()}, "transport": {"udp"},
			"format": {"rfc5424"}},
	} {
		f.Set("_csrf", token)
		if status, body, _ := e.do(admin, "POST", "/settings/channels", f); status != http.StatusSeeOther {
			t.Fatalf("create %s: %d %s", f.Get("name"), status, body)
		}
	}
	_, body, _ = e.do(admin, "GET", "/settings/channels", nil)
	expect(t, "channel list", 200, 200, body, "Syslog (SIEM)", "tls://"+tln.Addr().String()+" · cef")

	// The second and third channel were created after the TCP channel: their
	// audit records reach it.
	waitFor(t, func() bool { return tcp.find(`"action":"channel.create"`) != "" })
	if m := tcp.find(`"action":"channel.create"`); !strings.HasPrefix(m, "<110>1 ") || !strings.Contains(m, " netio.patchman - audit - {") ||
		!strings.Contains(m, `"type":"audit"`) {
		t.Errorf("audit message: %s", m)
	}

	_ = e.st.AddNotification(ctx, store.LevelWarning, "job_failed", map[string]string{"hostname": "web-01", "id": "7", "job_type": "upgrade_all"}, "/jobs/7")
	waitFor(t, func() bool { return tcp.find("job_failed") != "" && tlsSink.find("job_failed") != "" })
	if m := tcp.find("job_failed"); !strings.HasPrefix(m, "<132>1 ") || !strings.Contains(m, `"event":"update_failed"`) || !strings.Contains(m, "web-01") {
		t.Errorf("rfc5424 message: %s", m)
	}
	if m := tlsSink.find("job_failed"); !strings.Contains(m, "CEF:0|netio.patchman|netio.patchman|") || !strings.Contains(m, "|job_failed|") ||
		!strings.Contains(m, "|6|") || !strings.Contains(m, "cat=update_failed") {
		t.Errorf("cef message: %s", m)
	}
	_ = e.st.AddNotification(ctx, store.LevelCritical, "agent_offline", map[string]string{"hostname": "db-01"}, "/servers")
	waitFor(t, func() bool { return udp.find("agent_offline") != "" })
	if m := udp.find("agent_offline"); !strings.HasPrefix(m, "<130>1 ") {
		t.Errorf("udp message: %s", m)
	}
	if udp.find("job_failed") != "" {
		t.Error("critical-only channel got a warning")
	}
	if tlsSink.find(`"type":"audit"`) != "" || udp.find("audit") != "" {
		t.Error("audit records reached channels without the option")
	}
}
