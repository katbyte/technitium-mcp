package main

import (
	"slices"
	"testing"

	"github.com/katbyte/pandorest/openapi"
	"github.com/katbyte/technitium-mcp/sdk/apidoc"
)

// sessionGet is the call that answers with the session, which needs no permission and only reads.
const sessionGet = "user/session/get"

// anything answers every call with a record of no declared fields, so the rest of the document can be held without the source.
var anything = reader{
	answers: func(string, map[string]*openapi.Schema) (*openapi.Schema, error) {
		return &openapi.Schema{Type: "object"}, nil
	},
	takes: func(string) map[string]taken { return nil },
}

// Every call of the vendored document is an operation, named for its title, sent as a GET when it only reads and as a POST with its parameters in a
// form when it changes something.
func TestTheDocumentWritten(t *testing.T) {
	t.Parallel()

	doc, err := apidoc.Vendored()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := document(doc, anything)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Paths) != len(doc.Calls) || spec.Info.Version != doc.Version {
		t.Fatalf("%d paths of version %s, for %d calls of %s", len(spec.Paths), spec.Info.Version, len(doc.Calls), doc.Version)
	}

	list := spec.Paths["/api/zones/list"]
	if list == nil || list.Get == nil || list.Post != nil || list.Get.OperationID != "ListZones" || list.Get.Tags[0] != "AuthoritativeZone" {
		t.Fatalf("zones/list = %+v", list)
	}
	byName := map[string]*openapi.Parameter{}
	for _, p := range list.Get.Parameters {
		byName[p.Name] = p
	}
	if byName["token"] != nil || byName["filterType"] == nil || byName["filterType"].Required || len(byName["filterType"].Schema.Enum) != 7 {
		t.Errorf("zones/list's parameters = %+v", byName)
	}

	// a change takes its parameters in a form, a password among them, and none in the address
	create := spec.Paths["/api/admin/users/create"]
	if create == nil || create.Post == nil || len(create.Post.Parameters) != 0 {
		t.Fatalf("admin/users/create = %+v", create)
	}
	form := create.Post.RequestBody.Content[formBody].Schema
	if form.Properties["pass"] == nil || form.Properties["token"] != nil || !slices.Contains(form.Required, "user") || slices.Contains(form.Required, "displayName") {
		t.Errorf("admin/users/create's form = %+v, needing %v", form.Properties, form.Required)
	}

	// a file goes in a form of its own, and the call's parameters in the address
	upload := spec.Paths["/api/zones/import"]
	if upload == nil || upload.Post == nil || upload.Post.RequestBody.Content[fileBody] == nil || len(upload.Post.Parameters) == 0 {
		t.Errorf("zones/import = %+v", upload)
	}

	// the calls about the user's own session that read are reads; the rest are changes
	for path, wantRead := range map[string]bool{sessionGet: true, "status": true, "user/logout": false, "user/changePassword": false, "zones/records/get": true, "zones/delete": false} {
		item := spec.Paths["/api/"+path]
		if item == nil || (item.Get != nil) != wantRead {
			t.Errorf("%s read = %v, want %v", path, item != nil && item.Get != nil, wantRead)
		}
	}
}

// A call that needs nothing and is not named a read is a change, and unpermittedReads cannot name a call that needs something.
func TestReadsAreToldFromChanges(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		call apidoc.Call
		read bool
	}{
		{apidoc.Call{Path: "zones/list", Permissions: []string{"Zones: View", "Zone: View"}}, true},
		{apidoc.Call{Path: "zones/records/get", Permissions: []string{"Zones: None", "Zone: View"}}, true},
		{apidoc.Call{Path: "settings/getTsigKeyNames", Permissions: []string{"Settings: View OR Zones: Modify"}}, true},
		{apidoc.Call{Path: "zones/delete", Permissions: []string{"Zones: Modify", "Zone: Delete"}}, false},
		{apidoc.Call{Path: "user/logout", Permissions: []string{"None"}}, false},
		{apidoc.Call{Path: sessionGet, Permissions: []string{"None"}}, true},
	} {
		if got := read(&c.call); got != c.read {
			t.Errorf("read(%s needing %v) = %v", c.call.Path, c.call.Permissions, got)
		}
	}

	if _, err := document(&apidoc.Doc{Calls: []apidoc.Call{{Title: "Get Session", Path: sessionGet, Permissions: []string{"Administration: View"}}}}, anything); err == nil {
		t.Error("unpermittedReads named a call that needs a permission, and the document was written")
	}
}
