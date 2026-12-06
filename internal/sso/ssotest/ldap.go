// Package ssotest provides a fake OpenID Connect provider and a fake LDAP
// directory for tests.
package ssotest

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// LDAPUser is an entry of the fake directory.
type LDAPUser struct {
	DN          string
	UID         string
	Mail        string
	DisplayName string
	Password    string
	Groups      []string // memberOf values (DNs)
}

// LDAP is a fake directory on 127.0.0.1 speaking plain LDAP: simple binds,
// searches matched by the equality values of the filter, unbind.
type LDAP struct {
	URL          string
	BindDN       string
	BindPassword string
	BaseDN       string

	mu    sync.Mutex
	users []LDAPUser
	ln    net.Listener
	// Binds counts bind requests (service and user).
	Binds atomic.Int64
}

// NewLDAP starts a directory with a service account.
func NewLDAP(baseDN, bindDN, bindPassword string, users ...LDAPUser) *LDAP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	l := &LDAP{URL: "ldap://" + ln.Addr().String(), BindDN: bindDN, BindPassword: bindPassword, BaseDN: baseDN, users: users, ln: ln}
	go l.accept()
	return l
}

// SetUsers replaces the entries.
func (l *LDAP) SetUsers(users ...LDAPUser) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users = users
}

// Close stops the server.
func (l *LDAP) Close() { _ = l.ln.Close() }

func (l *LDAP) accept() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		go l.serve(c)
	}
}

const (
	appBindRequest    = 0
	appBindResponse   = 1
	appUnbindRequest  = 2
	appSearchRequest  = 3
	appSearchEntry    = 4
	appSearchDone     = 5
	resultSuccess     = 0
	resultInvalidCred = 49
	resultNoAccess    = 50
)

func str(p *ber.Packet) string {
	if p == nil || p.Data == nil {
		return ""
	}
	return p.Data.String()
}

func (l *LDAP) serve(c net.Conn) {
	defer c.Close()
	service := false
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case appBindRequest:
			l.Binds.Add(1)
			if len(op.Children) < 3 {
				return
			}
			name, pw := str(op.Children[1]), str(op.Children[2])
			code := int64(resultInvalidCred)
			service = false
			switch {
			case name == l.BindDN && pw == l.BindPassword:
				code, service = resultSuccess, true
			case pw != "":
				for _, u := range l.snapshot() {
					if strings.EqualFold(u.DN, name) && u.Password == pw {
						code = resultSuccess
					}
				}
			}
			_, _ = c.Write(envelope(id, result(appBindResponse, code)))
		case appSearchRequest:
			if !service {
				_, _ = c.Write(envelope(id, result(appSearchDone, resultNoAccess)))
				continue
			}
			base := str(op.Children[0])
			scope, _ := op.Children[1].Value.(int64)
			if scope == 0 { // base object: the connection test
				_, _ = c.Write(envelope(id, entry(base, nil)))
				_, _ = c.Write(envelope(id, result(appSearchDone, resultSuccess)))
				continue
			}
			var values []string
			if len(op.Children) > 6 {
				collectEquality(op.Children[6], &values)
			}
			for _, u := range l.snapshot() {
				if !strings.HasSuffix(strings.ToLower(u.DN), strings.ToLower(base)) {
					continue
				}
				for _, v := range values {
					if v != "" && (strings.EqualFold(v, u.UID) || strings.EqualFold(v, u.Mail)) {
						attrs := map[string][]string{"memberOf": u.Groups}
						if u.Mail != "" {
							attrs["mail"] = []string{u.Mail}
						}
						if u.DisplayName != "" {
							attrs["displayName"] = []string{u.DisplayName}
						}
						_, _ = c.Write(envelope(id, entry(u.DN, attrs)))
						break
					}
				}
			}
			_, _ = c.Write(envelope(id, result(appSearchDone, resultSuccess)))
		case appUnbindRequest:
			return
		default:
			return
		}
	}
}

func (l *LDAP) snapshot() []LDAPUser {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]LDAPUser(nil), l.users...)
}

// collectEquality gathers the values of equalityMatch filters ([3]).
func collectEquality(f *ber.Packet, out *[]string) {
	if f.ClassType == ber.ClassContext && f.Tag == 3 && len(f.Children) == 2 {
		*out = append(*out, str(f.Children[1]))
		return
	}
	for _, c := range f.Children {
		collectEquality(c, out)
	}
}

func envelope(id int64, op *ber.Packet) []byte {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	p.AppendChild(op)
	return p.Bytes()
}

func result(app ber.Tag, code int64) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, app, nil, "Result")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	return op
}

func entry(dn string, attrs map[string][]string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appSearchEntry, nil, "Search Result Entry")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))
	list := ber.NewSequence("attributes")
	for name, vals := range attrs {
		a := ber.NewSequence("attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	op.AppendChild(list)
	return op
}
