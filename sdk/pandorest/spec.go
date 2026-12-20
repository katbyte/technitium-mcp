package main

// spec.go writes the Technitium API as an OpenAPI document, which is what pandorest generates the client from. Technitium publishes none: its calls
// and their parameters are read from the vendored APIDOCS.md (sdk/apidoc), and what each answers from the server's own C# source.

import (
	"encoding/json"
	"errors"
	"fmt"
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

// unpermittedReads are the calls that need no permission and change nothing. The document says what a call needs, which is how a read is told from
// a change (read), but the calls about the user's own session need nothing at all, so the ones that only read are named.
var unpermittedReads = []string{"status", "user/checkForUpdate", "user/profile/get", "user/session/get"}

// shapes is what each call answers: the schema of what is under "response", by the call's path, or an error for one it cannot read.
type shapes func(path string) (*openapi.Schema, error)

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

// parameter is a parameter as the document gives it, as a schema: text, since that is what a query string or a form holds, of the values the
// document lists when it lists them.
func parameter(p apidoc.Param) *openapi.Schema {
	s := &openapi.Schema{Type: "string", Description: p.About}
	for _, v := range p.Values {
		raw, _ := json.Marshal(v) //nolint:errchkjson // a string always encodes
		s.Enum = append(s.Enum, raw)
	}

	return s
}

// params are a call's parameters as the document describes them, in its order, then any it only shows in an example, which it says nothing of. The
// token is not among them: it goes in the Authorization header.
func params(c *apidoc.Call) []apidoc.Param {
	out := make([]apidoc.Param, 0, len(c.Params))
	seen := map[string]bool{"token": true}
	for _, p := range c.Described {
		if !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p)
		}
	}
	for _, name := range c.Params {
		if !seen[name] {
			seen[name] = true
			out = append(out, apidoc.Param{Name: name, Optional: true})
		}
	}

	return out
}

// operation is one call as an OpenAPI operation named name, and its method.
func operation(c *apidoc.Call, name string, answer *openapi.Schema) (string, *openapi.Operation) {
	op := &openapi.Operation{
		OperationID: name,
		Tags:        []string{operationID(c.Section)},
		Summary:     c.Title,
		Description: c.About,
		Responses: map[string]*openapi.Response{"200": {
			Description: "what the call answers, under response",
			Content:     map[string]*openapi.MediaType{"application/json": {Schema: answer}},
		}},
	}

	method, ps := get, params(c)
	if !read(c) {
		method = "post"
	}

	inQuery := method == get || c.Upload
	form := &openapi.Schema{Type: "object", Properties: map[string]*openapi.Schema{}}
	for _, p := range ps {
		if inQuery {
			op.Parameters = append(op.Parameters, &openapi.Parameter{Name: p.Name, In: openapi.InQuery, Description: p.About, Required: !p.Optional, Schema: parameter(p)})

			continue
		}
		form.Properties[p.Name] = parameter(p)
		if !p.Optional {
			form.Required = append(form.Required, p.Name)
		}
	}

	switch {
	case c.Upload:
		file := &openapi.Schema{Type: "object", Required: []string{"file"}, Properties: map[string]*openapi.Schema{"file": {Type: "string", Format: "binary"}}}
		op.RequestBody = &openapi.RequestBody{Required: true, Content: map[string]*openapi.MediaType{fileBody: {Schema: file}}}
	case !inQuery && len(form.Properties) > 0:
		op.RequestBody = &openapi.RequestBody{Required: len(form.Required) > 0, Content: map[string]*openapi.MediaType{formBody: {Schema: form}}}
	default:
	}

	return method, op
}

// document is the API as an OpenAPI document: every call the document describes, answering what shapes says it does. A call shapes cannot read
// is an error, never a call left out or left untyped.
func document(doc *apidoc.Doc, answers shapes) (*openapi.Spec, error) {
	spec := &openapi.Spec{OpenAPI: "3.0.3", Paths: map[string]*openapi.PathItem{}}
	spec.Info.Title = "Technitium DNS Server API"
	spec.Info.Version = doc.Version
	spec.Components.Schemas = map[string]*openapi.Schema{}

	// a call is named for its title, and two of a title for their sections as well: Create API Token is the user's own and an administrator's
	titled := map[string]int{}
	for i := range doc.Calls {
		titled[operationID(doc.Calls[i].Title)]++
	}

	var problems []error
	names := map[string]string{}
	for i := range doc.Calls {
		c := &doc.Calls[i]
		answer, err := answers(c.Path)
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

		method, op := operation(c, name, answer)

		item := &openapi.PathItem{}
		if method == get {
			item.Get = op
		} else {
			item.Post = op
		}
		spec.Paths["/api/"+c.Path] = item
	}

	for _, path := range unpermittedReads {
		if c := doc.Call(path); c == nil || !slices.Equal(c.Permissions, []string{"None"}) {
			problems = append(problems, fmt.Errorf("unpermittedReads names %s, which is not a call of the document that needs no permission", path))
		}
	}

	return spec, errors.Join(problems...)
}

// writeSpec writes the document for the vendored API document's version into dir.
func writeSpec(dir string, answers shapes) (string, error) {
	doc, err := apidoc.Vendored()
	if err != nil {
		return "", err
	}
	spec, err := document(doc, answers)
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
