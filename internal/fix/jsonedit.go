package fix

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// member is one key of a JSON object; the offsets delimit its value.
type member struct {
	key        string
	start, end int
}

// object is the layout of the JSON object data[start:end].
type object struct {
	start, end int
	members    []member
	sep        string // white space before the first key
}

func parseObject(data []byte, start, end int) (object, error) {
	o := object{start: start, end: end}
	if start < 0 || end < start || end > len(data) {
		return o, errors.New("invalid JSON bounds")
	}
	dec := json.NewDecoder(bytes.NewReader(data[start:end]))
	if t, err := dec.Token(); err != nil {
		return o, err
	} else if t != json.Delim('{') {
		return o, errors.New("expected a JSON object")
	}
	body := start + int(dec.InputOffset())
	if body > end {
		return o, io.ErrUnexpectedEOF
	}
	o.sep = string(data[body : body+leadingSpace(data[body:end])])
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return o, err
		}
		k, ok := key.(string)
		if !ok {
			return o, errors.New("expected a JSON object key")
		}
		pos := start + int(dec.InputOffset())
		if pos > end {
			return o, io.ErrUnexpectedEOF
		}
		pos += leadingSpace(data[pos:end])
		if pos >= end {
			return o, io.ErrUnexpectedEOF
		}
		if data[pos] != ':' {
			return o, errors.New("expected ':' after JSON object key")
		}
		pos++
		pos += leadingSpace(data[pos:end])
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return o, err
		}
		valEnd := start + int(dec.InputOffset())
		if valEnd < pos || valEnd > end {
			return o, io.ErrUnexpectedEOF
		}
		o.members = append(o.members, member{k, pos, valEnd})
	}
	if _, err := dec.Token(); err != nil {
		return o, err
	}
	o.end = start + int(dec.InputOffset())
	return o, nil
}

func leadingSpace(b []byte) int { return len(b) - len(bytes.TrimLeft(b, " \t\r\n")) }

// get returns the last member called key, which is the one JSON parsers use.
func (o object) get(key string) (member, bool) {
	for i := len(o.members) - 1; i >= 0; i-- {
		if o.members[i].key == key {
			return o.members[i], true
		}
	}
	return member{}, false
}

func quoteJSON(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // keep ">=1.0.0" readable
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

func splice(data []byte, start, end int, s string) []byte {
	out := make([]byte, 0, len(data)-(end-start)+len(s))
	out = append(out, data[:start]...)
	out = append(out, s...)
	return append(out, data[end:]...)
}

// setNested sets data[section][key] = value, appending whatever is missing in
// the document's own indentation style.
func setNested(data []byte, section, key, value string) ([]byte, error) {
	root, err := parseObject(data, 0, len(data))
	if err != nil {
		return nil, err
	}
	colon, outer, inner := ":", root.sep, root.sep
	if nl := strings.LastIndexByte(root.sep, '\n'); nl >= 0 {
		colon = ": "
		inner += root.sep[nl+1:]
	}
	sec, ok := root.get(section)
	if !ok {
		obj := "{" + inner + quoteJSON(key) + colon + quoteJSON(value) + outer + "}"
		return root.append(data, section, obj, colon), nil
	}
	o, err := parseObject(data, sec.start, sec.end)
	if err != nil {
		return nil, err
	}
	if m, ok := o.get(key); ok {
		return splice(data, m.start, m.end, quoteJSON(value)), nil
	}
	if len(o.members) == 0 {
		obj := "{" + inner + quoteJSON(key) + colon + quoteJSON(value) + outer + "}"
		return splice(data, o.start, o.end, obj), nil
	}
	return o.append(data, key, quoteJSON(value), colon), nil
}

func (o object) append(data []byte, key, raw, colon string) []byte {
	if len(o.members) == 0 {
		return splice(data, o.start, o.end, "{"+o.sep+quoteJSON(key)+colon+raw+"}")
	}
	at := o.members[len(o.members)-1].end
	return splice(data, at, at, ","+o.sep+quoteJSON(key)+colon+raw)
}
