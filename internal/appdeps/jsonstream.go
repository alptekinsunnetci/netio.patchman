package appdeps

import (
	"encoding/json"
	"errors"
)

// Streaming helpers: lock files can be tens of megabytes, so the parsers walk
// the token stream and decode one small value at a time.

var errJSONShape = errors.New("unexpected JSON structure")

// open reads the next token: true when it is the delimiter want, false for
// null (treated as empty), an error for anything else.
func open(dec *json.Decoder, want json.Delim) (bool, error) {
	t, err := dec.Token()
	if err != nil {
		return false, err
	}
	if t == nil {
		return false, nil
	}
	if d, ok := t.(json.Delim); ok && d == want {
		return true, nil
	}
	return false, errJSONShape
}

// eachKey reads an object (or null) and calls fn for every key; fn must
// consume the value.
func eachKey(dec *json.Decoder, fn func(key string) error) error {
	ok, err := open(dec, '{')
	if !ok || err != nil {
		return err
	}
	return eachKeyOpen(dec, fn)
}

// eachKeyOpen is eachKey after the opening brace.
func eachKeyOpen(dec *json.Decoder, fn func(key string) error) error {
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok {
			return errJSONShape
		}
		if err := fn(key); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// eachElem reads an array (or null) and calls fn for every element; fn must
// consume it.
func eachElem(dec *json.Decoder, fn func() error) error {
	ok, err := open(dec, '[')
	if !ok || err != nil {
		return err
	}
	return eachElemOpen(dec, fn)
}

// eachElemOpen is eachElem after the opening bracket.
func eachElemOpen(dec *json.Decoder, fn func() error) error {
	for dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// skipValue consumes the next value without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// decodeLenient decodes the next value into v. A value of an unexpected type
// is consumed and reported as false without an error, so one odd entry does
// not end the parse.
func decodeLenient(dec *json.Decoder, v any) (bool, error) {
	err := dec.Decode(v)
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return false, nil
	}
	return err == nil, err
}
