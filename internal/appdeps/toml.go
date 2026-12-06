package appdeps

import (
	"io"
	"regexp"
	"strconv"
	"strings"
)

// A TOML subset for poetry.lock and Cargo.lock: the string (and scalar) keys
// of every [[name]] table. Keys of sub-tables [name.x] are stored as "x.key".
// Multi-line strings, arrays and inline tables are skipped.

var tomlBareKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func tomlArrayTables(r io.Reader, name string) ([]map[string]string, error) {
	sc := lineScanner(r)
	var out []map[string]string
	var cur map[string]string
	sub := ""         // sub-table of cur, "" for the [[name]] table itself
	closeML := ""     // delimiter that ends an open multi-line string
	openBrackets := 0 // unclosed [ and { of a multi-line array or inline table
	for sc.Scan() {
		line := sc.Text()
		if closeML != "" {
			if strings.Contains(line, closeML) {
				closeML = ""
			}
			continue
		}
		if openBrackets > 0 {
			openBrackets = max(0, openBrackets+bracketDelta(line))
			continue
		}
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if t[0] == '[' {
			array := strings.HasPrefix(t, "[[")
			hdr := strings.TrimSpace(strings.Trim(cutTOMLComment(t), "[] \t"))
			switch {
			case array && hdr == name:
				cur, sub = map[string]string{}, ""
				out = append(out, cur)
			case cur != nil && strings.HasPrefix(hdr, name+"."):
				sub = strings.TrimPrefix(hdr, name+".")
			default:
				cur = nil
			}
			continue
		}
		key, val, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(val, `"""`) || strings.HasPrefix(val, `'''`):
			if !strings.Contains(val[3:], val[:3]) {
				closeML = val[:3]
			}
			continue
		case strings.HasPrefix(val, "[") || strings.HasPrefix(val, "{"):
			openBrackets = max(0, bracketDelta(val))
			continue
		}
		if cur == nil {
			continue
		}
		if !tomlBareKeyRE.MatchString(key) {
			key = unquote(key)
		}
		if sub != "" {
			key = sub + "." + key
		}
		cur[key] = tomlValue(val)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// tomlValue returns a string value unquoted, other scalars as written.
func tomlValue(v string) string {
	switch {
	case strings.HasPrefix(v, `"`):
		for i := 1; i < len(v); i++ {
			switch v[i] {
			case '\\':
				i++
			case '"':
				if s, err := strconv.Unquote(v[:i+1]); err == nil {
					return s
				}
				return v[1:i]
			}
		}
		return ""
	case strings.HasPrefix(v, "'"):
		if j := strings.IndexByte(v[1:], '\''); j >= 0 {
			return v[1 : j+1]
		}
		return ""
	}
	return strings.TrimSpace(cutTOMLComment(v))
}

func cutTOMLComment(s string) string {
	if i := strings.IndexByte(s, '#'); i >= 0 {
		return s[:i]
	}
	return s
}

// bracketDelta counts opening minus closing brackets and braces outside
// strings and comments.
func bracketDelta(s string) int {
	n := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return n
		case c == '[' || c == '{':
			n++
		case c == ']' || c == '}':
			n--
		}
	}
	return n
}
