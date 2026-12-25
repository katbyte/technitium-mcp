package main

// answers.go turns what the source says each call writes into the schemas of the document.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/katbyte/pandorest/openapi"
)

// fileAnswer is the schema of an answer that is a file rather than JSON.
var fileAnswer = openapi.Schema{Type: string(kindString), Format: "binary"}

// fromSource is what each call answers, read from Technitium's C# source in dir.
func fromSource(dir fs.FS) (reader, *source, error) {
	src, err := readSource(dir)
	if err != nil {
		return reader{}, nil, err
	}
	var unreadable []error
	for name, err := range src.Unreadable() {
		unreadable = append(unreadable, fmt.Errorf("%s: %w", name, err))
	}
	if len(unreadable) > 0 {
		return reader{}, nil, errors.Join(unreadable...)
	}
	routes, err := src.routes()
	if err != nil {
		return reader{}, nil, err
	}
	wrap, err := src.wrapping()
	if err != nil {
		return reader{}, nil, err
	}

	node, passed, err := src.passedOn()
	if err != nil {
		return reader{}, nil, err
	}

	// a call the server passes on to another node takes the node's name, which the server reads before the call's own handler
	takes := func(p string) map[string]taken {
		t := src.takes(routes[p])
		if _, read := t[node]; !read && passed(p) {
			t[node] = taken{kind: kindString}
		}

		return t
	}

	// each call's answer is read once, and an answer with nothing around it has the wrapper's fields beside its own, which makes it more than the
	// record it may be named for
	type read struct {
		s        *shape
		problems []error
	}
	cache := map[string]read{}
	shapeOf := func(p string, h handler) (*shape, []error) {
		if r, ok := cache[p]; ok {
			return r.s, r.problems
		}
		s, problems := src.answer(p, h)
		if len(problems) == 0 && wrap[p] == answerBare {
			if s.from != "" {
				s.from = conflicted
			}
			for _, name := range src.wrapper {
				s.prop(name, true).is(kindString)
			}
		}
		cache[p] = read{s: s, problems: problems}

		return s, problems
	}

	var named map[string]*shape
	prepare := func(paths []string) {
		var all []*shape
		for _, p := range paths {
			if h, ok := routes[p]; ok && wrap[p] != answerFile {
				if s, problems := shapeOf(p, h); len(problems) == 0 {
					all = append(all, s)
				}
			}
		}
		named = recordsOf(all)
	}

	answers := func(p string, records map[string]*openapi.Schema) (*openapi.Schema, error) {
		h, ok := routes[p]
		switch {
		case !ok:
			return nil, fmt.Errorf("the source maps no route to /api/%s", p)
		case wrap[p] == answerFile:
			return new(fileAnswer), nil
		}

		s, problems := shapeOf(p, h)
		if len(problems) > 0 {
			return nil, errors.Join(problems...)
		}
		if len(s.order) == 0 && s.keyed == nil {
			return nil, nil
		}

		return schema(s, records, named), nil
	}

	return reader{answers: answers, takes: takes, prepare: prepare}, src, nil
}

// recordsOf are the objects the answers name, each the union of every one of that name: a field only some calls write is in the record, and not in
// every answer. The cluster calls answer with the cluster state, its server addresses written by one alone. One that writes a field another kind of
// value than the record has, as the cache writes an SOA's times as text, stays written out where it is.
func recordsOf(answers []*shape) map[string]*shape {
	out := map[string]*shape{}
	seen := map[*shape]bool{}
	var walk func(s *shape)
	walk = func(s *shape) {
		if s == nil || seen[s] {
			return
		}
		seen[s] = true
		// what is inside is gathered first, so a record holding another is joined after the one it holds
		for _, name := range s.order {
			walk(s.props[name].shape)
		}
		walk(s.items)
		walk(s.keyed)
		if !recordable(s) {
			return
		}
		switch had, ok := out[s.from]; {
		case !ok:
			out[s.from] = s
		case alike(had, s):
			union(had, s)
		default:
			s.from = conflicted
		}
	}
	for _, s := range answers {
		walk(s)
	}

	return out
}

// schema is a shape as a schema, an object a method writes the whole of as a reference to the record of the name it gives it: the union of every one
// of that name when named has them, and otherwise the first, any that differs from it written out where it is.
func schema(s *shape, records map[string]*openapi.Schema, named map[string]*shape) *openapi.Schema {
	if whole := named[s.from]; whole != nil && recordable(s) {
		if _, done := records[s.from]; !done {
			// held while it is written, so a record inside itself is a reference to it
			records[s.from] = &openapi.Schema{}
			records[s.from] = body(whole, records, named)
		}

		return &openapi.Schema{Ref: "#/components/schemas/" + s.from}
	}
	out := body(s, records, named)

	if s.from == "" || s.from == conflicted || out.Type != string(kindObject) || out.Nullable {
		return out
	}
	if had, ok := records[s.from]; ok {
		a, _ := json.Marshal(had) //nolint:errchkjson // a schema always encodes
		b, _ := json.Marshal(out) //nolint:errchkjson // a schema always encodes
		if !bytes.Equal(a, b) {
			return out
		}
	}
	records[s.from] = out

	return &openapi.Schema{Ref: "#/components/schemas/" + s.from}
}

// alike reports whether two shapes write every field they share as the same kind of value, all the way down.
func alike(a, b *shape) bool {
	if a == nil || b == nil || a == b {
		return true
	}
	sameKinds := len(a.kinds) == len(b.kinds)
	for _, k := range a.kinds {
		sameKinds = sameKinds && slices.Contains(b.kinds, k)
	}
	if !sameKinds || !alike(a.items, b.items) || !alike(a.keyed, b.keyed) {
		return false
	}
	for name, f := range a.props {
		if g, both := b.props[name]; both && !alike(f.shape, g.shape) {
			return false
		}
	}

	return true
}

// recordable reports whether a shape is named for a method and is an object and nothing else, which a record can stand for.
func recordable(s *shape) bool {
	return s.from != "" && s.from != conflicted && slices.Equal(s.kinds, []kind{kindObject})
}

// body is a shape as a schema written out where it is.
func body(s *shape, records map[string]*openapi.Schema, named map[string]*shape) *openapi.Schema {
	out := &openapi.Schema{}
	// text is a date only where every write of it is one
	date := slices.Contains(s.kinds, kindTime) && !slices.Contains(s.kinds, kindString)
	var kinds []kind
	for _, k := range s.kinds {
		switch k {
		case kindNull:
			out.Nullable = true
		case kindAny:
			kinds = append(kinds, k, k)
		case kindTime:
			if date {
				kinds = append(kinds, kindString)
			}
		default:
			kinds = append(kinds, k)
		}
	}
	switch {
	case len(kinds) == 1:
		out.Type = string(kinds[0])
	case len(kinds) == 2 && slices.Contains(kinds, kindInteger) && slices.Contains(kinds, kindNumber):
		out.Type = string(kindNumber)
	default:
		// written as more than one kind of value, or as raw JSON: any value
		return out
	}

	if date {
		out.Format = "date-time"
	}

	switch out.Type {
	case string(kindObject):
		out.Properties = map[string]*openapi.Schema{}
		for _, name := range s.order {
			f := s.props[name]
			out.Properties[name] = schema(f.shape, records, named)
			if f.always {
				out.Required = append(out.Required, name)
			}
		}
		if s.keyed != nil {
			raw, _ := json.Marshal(schema(s.keyed, records, named)) //nolint:errchkjson // a schema always encodes
			out.AdditionalProperties = raw
		}
	case string(kindList):
		out.Items = &openapi.Schema{}
		if s.items != nil {
			out.Items = schema(s.items, records, named)
		}
	default:
	}

	return out
}
