package appdeps

import (
	"encoding/json"
	"io"
	"strings"

	"netio.patchman/internal/protocol"
)

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ParseComposerLock reads the "packages" array of composer.lock; the
// development packages ("packages-dev") are not installed in production.
func ParseComposerLock(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	set := pkgSet{}
	err := eachKey(dec, func(key string) error {
		if key != "packages" {
			return skipValue(dec)
		}
		return eachElem(dec, func() error { return composerElem(dec, set) })
	})
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}

// ParseComposerInstalled reads vendor/composer/installed.json: a top-level
// array (Composer 1) or {"packages": [...]} (Composer 2). It lists what is
// installed, development packages included when they were installed.
func ParseComposerInstalled(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	set := pkgSet{}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('['):
		err = eachElemOpen(dec, func() error { return composerElem(dec, set) })
	case json.Delim('{'):
		err = eachKeyOpen(dec, func(key string) error {
			if key != "packages" {
				return skipValue(dec)
			}
			return eachElem(dec, func() error { return composerElem(dec, set) })
		})
	default:
		err = errJSONShape
	}
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}

func composerElem(dec *json.Decoder, set pkgSet) error {
	var p composerPackage
	if ok, err := decodeLenient(dec, &p); !ok {
		return err
	}
	name := strings.ToLower(strings.TrimSpace(p.Name))
	// Packages are vendor/name; platform packages (php, ext-*, lib-*,
	// composer-*) have no vendor.
	if !strings.Contains(name, "/") {
		return nil
	}
	v := trimV(strings.TrimSpace(p.Version))
	if strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") {
		return nil // branch, not a release
	}
	set.add(name, v)
	return nil
}
