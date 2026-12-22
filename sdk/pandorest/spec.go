package main

// spec.go writes the Technitium API as an OpenAPI document, which is what pandorest generates the client from. Technitium publishes none: its calls
// and their parameters are read from the vendored APIDOCS.md (sdk/apidoc), and what each answers from the server's own C# source.

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/katbyte/pandorest/openapi"
	"github.com/katbyte/technitium-mcp/sdk/apidoc"
)

const (
	// service is the name the documents and the generated package go by
	service = "technitium"
	// get is the method a read is sent with, as a document names it
	get = "get"
)

// formBody and fileBody are how a call that changes something is sent its parameters: as a form, never in the address, where a password or a key
// would be written into logs; and with a file, as the form a browser posts one in, its parameters then in the address.
const (
	formBody = "application/x-www-form-urlencoded"
	fileBody = "multipart/form-data"
)

// internalParams are parameters the server reads on every call that only it sends: the user a cluster node acts for when it passes a call on.
var internalParams = []string{"actingUser"}

// unpermittedReads are the calls that need no permission and change nothing. The document says what a call needs, which is how a read is told from
// a change (read), but the calls about the user's own session need nothing at all, so the ones that only read are named.
var unpermittedReads = []string{"status", "user/checkForUpdate", "user/profile/get", "user/session/get"}

// shapes is what each call answers: the schema of what is under "response", by the call's path, nil for nothing, or an error for one it cannot
// read. A record it names goes in records.
type shapes func(path string, records map[string]*openapi.Schema) (*openapi.Schema, error)

// reader is what the server's source says of each call: what it answers, and the parameters it reads, by name.
type reader struct {
	answers shapes
	takes   func(path string) map[string]taken
	// prepare reads every call's answer before any is written, so an object written by more than one call is one record; nil reads each alone
	prepare func(paths []string)
}

// read reports whether a call only reads, so it is sent as a GET, which is asked again when a connection drops. A call reads when each permission
// it needs is to View or None, any one of the choices a line gives with OR; one needing nothing at all is a read only when unpermittedReads names it.
func read(c *apidoc.Call) bool {
	needs := false
	for _, line := range c.Permissions {
		viewed := false
		for choice := range strings.SplitSeq(line, " OR ") {
			// Zones: View, or None alone
			what := choice
			if _, after, found := strings.Cut(choice, ": "); found {
				what = after
			}
			switch strings.TrimSpace(what) {
			case "View":
				viewed, needs = true, true
			case "None":
				viewed = true
			default:
			}
		}
		if !viewed {
			return false
		}
	}

	return needs || slices.Contains(unpermittedReads, c.Path)
}

// operationID is a call's name, made from its title: List Zones is ListZones.
func operationID(title string) string {
	var b strings.Builder
	for word := range strings.FieldsFuncSeq(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		runes := []rune(word)
		runes[0] = unicode.ToUpper(runes[0])
		b.WriteString(string(runes))
	}

	return b.String()
}

// parameter is a parameter as a schema: what the source reads it as, or text, of the values it lists, or else the document lists.
func parameter(p apidoc.Param, takes map[string]taken) *openapi.Schema {
	values := p.Values
	s := &openapi.Schema{Type: string(kindString), Description: p.About}
	if t, ok := readAs(p.Name, takes); ok {
		s.Type = string(t.kind)
		if len(t.enum) > 0 {
			values = t.enum
		}
	}
	for _, v := range values {
		raw, _ := json.Marshal(v) //nolint:errchkjson // a string always encodes
		s.Enum = append(s.Enum, raw)
	}
	if t, ok := readAs(p.Name, takes); ok && t.list {
		return &openapi.Schema{Type: string(kindList), Description: p.About, Items: &openapi.Schema{Type: s.Type, Enum: s.Enum}}
	}

	return s
}

// sendsEmpty reports whether a parameter is plain text the server reads an empty value of, which the document marks so the client can send one.
func sendsEmpty(t taken) bool {
	return t.empty && t.kind == kindString && !t.list && len(t.enum) == 0
}

// readAs is how the source reads a parameter, by its name or the one it went by before.
func readAs(name string, takes map[string]taken) (taken, bool) {
	current, read := currentName(name, takes)

	return takes[current], read
}

// currentName is the name the source reads a parameter by, given that name or the one it went by before, and false when it reads neither.
func currentName(name string, takes map[string]taken) (string, bool) {
	if _, ok := takes[name]; ok {
		return name, true
	}
	for current, t := range takes {
		if t.alt == name {
			return current, true
		}
	}

	return "", false
}

// params are a call's parameters as the document describes them, in its order, then any it only shows in an example, which it says nothing of,
// then any the source reads that it leaves out. The token is not among them: it goes in the Authorization header. A name the source does not
// read is left out, and one it went by before is given under its current name: the server would pass the one over, and takes the other either way.
func params(c *apidoc.Call, takes map[string]taken) []apidoc.Param {
	out := make([]apidoc.Param, 0, len(c.Params))
	// the token goes in the Authorization header, and an upload's file in its own part of the body
	seen := map[string]bool{"token": true}
	if c.Upload {
		seen[uploadedFile] = true
	}
	for _, name := range internalParams {
		seen[name] = true
	}
	// one the document describes by the name it went by before is described under its current name
	for _, p := range c.Described {
		if takes != nil {
			current, read := currentName(p.Name, takes)
			if !read {
				continue
			}
			p.Name = current
		}
		if !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p)
		}
	}
	for _, name := range c.Params {
		if _, read := takes[name]; !seen[name] && (takes == nil || read) {
			seen[name] = true
			out = append(out, apidoc.Param{Name: name, Optional: true})
		}
	}
	for _, t := range takes {
		if t.alt != "" {
			seen[t.alt] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(takes)) {
		if !seen[name] {
			seen[name] = true
			out = append(out, apidoc.Param{Name: name, Optional: true})
		}
	}

	return out
}

// operation is one call as an OpenAPI operation named name, and its method.
func operation(c *apidoc.Call, name string, answer *openapi.Schema, takes map[string]taken) (string, *openapi.Operation) {
	op := &openapi.Operation{
		OperationID: name,
		Tags:        []string{operationID(c.Section)},
		Summary:     c.Title,
		Description: c.About,
		Responses:   map[string]*openapi.Response{"200": {Description: "what the call answers, under response"}},
	}
	method, ps := get, params(c, takes)
	if !read(c) {
		method = "post"
	}
	switch {
	case answer == nil && method == get:
		// a read answering nothing but that it worked, as the health check does, still answers JSON
		op.Responses["200"].Content = map[string]*openapi.MediaType{"application/json": {Schema: &openapi.Schema{Type: string(kindObject), Properties: map[string]*openapi.Schema{}}}}
	case answer == nil:
	case answer.Format == fileAnswer.Format:
		op.Responses["200"].Content = map[string]*openapi.MediaType{"application/octet-stream": {Schema: answer}}
	default:
		op.Responses["200"].Content = map[string]*openapi.MediaType{"application/json": {Schema: answer}}
	}

	// a call is sent a file only where the server refuses it without one; one taking a file it can do without, as a zone's records given as
	// text in place of a zone file, is sent a form like any other change
	upload := c.Upload
	if t, read := takes[uploadedFile]; takes != nil {
		upload = upload && read && t.required
	}

	inQuery := method == get || upload
	form := &openapi.Schema{Type: "object", Properties: map[string]*openapi.Schema{}}
	for _, p := range ps {
		// a parameter the server does not refuse the call without is optional, whatever the document says
		if t, read := readAs(p.Name, takes); takes != nil && (!read || !t.required) {
			p.Optional = true
		}
		t, _ := readAs(p.Name, takes)
		if inQuery {
			op.Parameters = append(op.Parameters, &openapi.Parameter{Name: p.Name, In: openapi.InQuery, Description: p.About, Required: !p.Optional, Schema: parameter(p, takes), SendEmpty: sendsEmpty(t)})

			continue
		}
		form.Properties[p.Name] = parameter(p, takes)
		form.Properties[p.Name].SendEmpty = sendsEmpty(t)
		if !p.Optional {
			form.Required = append(form.Required, p.Name)
		}
	}

	switch {
	case upload:
		file := &openapi.Schema{Type: "object", Required: []string{uploadedFile}, Properties: map[string]*openapi.Schema{uploadedFile: new(fileAnswer)}}
		op.RequestBody = &openapi.RequestBody{Required: true, Content: map[string]*openapi.MediaType{fileBody: {Schema: file}}}
	case !inQuery && len(form.Properties) > 0:
		op.RequestBody = &openapi.RequestBody{Required: len(form.Required) > 0, Content: map[string]*openapi.MediaType{formBody: {Schema: form}}}
	default:
	}

	return method, op
}

// document is the API as an OpenAPI document: every call the document describes, answering what shapes says it does. A call shapes cannot read
// is an error, never a call left out or left untyped.
func document(doc *apidoc.Doc, r reader) (*openapi.Spec, error) {
	spec := &openapi.Spec{OpenAPI: "3.0.3", Paths: map[string]*openapi.PathItem{}}
	spec.Info.Title = "Technitium DNS Server API"
	spec.Info.Version = doc.Version
	spec.Components.Schemas = map[string]*openapi.Schema{}

	// a call is named for its title, and two of a title for their sections as well: Create API Token is the user's own and an administrator's
	titled := map[string]int{}
	for i := range doc.Calls {
		titled[operationID(doc.Calls[i].Title)]++
	}

	if r.prepare != nil {
		paths := make([]string, 0, len(doc.Calls))
		for i := range doc.Calls {
			paths = append(paths, doc.Calls[i].Path)
		}
		r.prepare(paths)
	}

	var problems []error
	names := map[string]string{}
	internal := map[string]bool{}
	for i := range doc.Calls {
		c := &doc.Calls[i]
		for _, name := range internalParams {
			if _, read := r.takes(c.Path)[name]; read {
				internal[name] = true
			}
		}
		answer, err := r.answers(c.Path, spec.Components.Schemas)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", c.Path, err))

			continue
		}

		name := operationID(c.Title)
		if titled[name] > 1 {
			name = operationID(c.Section) + name
		}
		if other, taken := names[name]; taken {
			problems = append(problems, fmt.Errorf("%s and %s are both named %s", other, c.Path, name))
		}
		names[name] = c.Path

		method, op := operation(c, name, answer, r.takes(c.Path))

		item := &openapi.PathItem{}
		if method == get {
			item.Get = op
		} else {
			item.Post = op
		}
		spec.Paths["/api/"+c.Path] = item
	}

	for _, name := range internalParams {
		if !internal[name] && len(doc.Calls) > 0 && r.takes(doc.Calls[0].Path) != nil {
			problems = append(problems, fmt.Errorf("internalParams names %s, which no call reads", name))
		}
	}
	for _, path := range unpermittedReads {
		if c := doc.Call(path); c == nil || !slices.Equal(c.Permissions, []string{"None"}) {
			problems = append(problems, fmt.Errorf("unpermittedReads names %s, which is not a call of the document that needs no permission", path))
		}
	}

	return spec, errors.Join(problems...)
}

// writeSpec writes the document for the vendored API document's version into dir.
func writeSpec(dir string, r reader) (string, error) {
	doc, err := apidoc.Vendored()
	if err != nil {
		return "", err
	}
	spec, err := document(doc, r)
	if err != nil {
		return "", err
	}

	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, service+"-openapi-"+doc.Version+".json")

	return out, os.WriteFile(out, append(raw, '\n'), 0o600)
}
