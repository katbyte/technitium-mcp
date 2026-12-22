package main

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/katbyte/pandorest/openapi"
	"github.com/katbyte/technitium-mcp/sdk/apidoc"
)

// webService is a server's source cut down to what a call's parameters and the node it is passed on to are read from.
const webService = `
class WebService
{
    private static ClusterNodeType GetClusterNodeTypeForPath(string path)
    {
        switch (path)
        {
            case "/api/zones/delete":
                return ClusterNodeType.Primary;

            case "/api/user/login":
            case "/sso/login":
                return ClusterNodeType.Secondary;

            default:
                return ClusterNodeType.Unknown;
        }
    }

    private async Task WebServiceApiMiddleware(HttpContext context, RequestDelegate next)
    {
        HttpRequest request = context.Request;
        switch (GetClusterNodeTypeForPath(request.Path))
        {
            case ClusterNodeType.Primary:
                break;

            case ClusterNodeType.Secondary:
                break;

            default:
                string nodeName = request.GetQueryOrForm("node", null);
                break;
        }
    }

    public void SetSettings(HttpContext context)
    {
        HttpRequest request = context.Request;
        if (request.TryQueryOrFormArray("dnsReverseProxyNetworkACL", NetworkAccessControl.Parse, out NetworkAccessControl[] acl))
            _server.ACL = acl;
        else if (request.TryQueryOrFormArray("reverseProxyNetworkACL", NetworkAccessControl.Parse, out acl))
            _server.ACL = acl;

        if (request.TryGetQueryOrForm("ipv6Mode", out string mode))
            _server.Mode = mode;
        else if (request.TryGetQueryOrForm("preferIPv6", bool.Parse, out bool prefer))
            _server.Mode = prefer ? "Preferred" : "Disabled";
    }

    public void SetGroup(HttpContext context)
    {
        HttpRequest request = context.Request;
        if (request.TryQueryOrForm("description", out string description))
            _group.Description = description;

        string routes = request.QueryOrForm("routes");
        if (routes is not null)
            _scope.Routes = routes.Length == 0 ? null : routes;

        string zone = request.QueryOrForm("zone");
        if (string.IsNullOrEmpty(zone))
            zone = "default";

        string address = request.QueryOrForm("address");
        if (address is not null)
            _scope.Address = IPAddress.Parse(address);

        static Uri ParseUri(string text)
        {
            if (string.IsNullOrEmpty(text))
                return null;

            return new Uri(text);
        }

        if (request.TryQueryOrForm("authority", ParseUri, out Uri authority))
            _sso.Authority = authority;

        string name = request.GetQueryOrForm("name", "");
    }
}
`

// cutDown is webService read as the server's source.
func cutDown(t *testing.T) *source {
	t.Helper()

	src, err := readSource(fstest.MapFS{"WebService.cs": {Data: []byte(webService)}})
	if err != nil || len(src.Unreadable()) > 0 {
		t.Fatalf("the source = %v, %v", err, src.Unreadable())
	}

	return src
}

// Every call takes the node to pass it on to, but those the server runs on the primary, or on the node asked, whatever the node says.
func TestTheCallsPassedOnToANode(t *testing.T) {
	t.Parallel()

	node, passed, err := cutDown(t).passedOn()
	if err != nil || node != "node" {
		t.Fatalf("passedOn = %q, %v", node, err)
	}
	for path, want := range map[string]bool{"zones/list": true, "settings/set": true, "zones/delete": false, "user/login": false} {
		if got := passed(path); got != want {
			t.Errorf("%s passed on = %v, want %v", path, got, want)
		}
	}

	empty, err := readSource(fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := empty.passedOn(); err == nil {
		t.Error("a source that does not say which node a call runs on was read")
	}
}

// A name read only when the current one is not given is the name the parameter went by before; a name read in its place, into something else,
// is a parameter of its own.
func TestOlderNamesReadAsFallbacks(t *testing.T) {
	t.Parallel()

	takes := cutDown(t).takes(handler{name: "SetSettings"})
	names := make([]string, 0, len(takes))
	for name := range takes {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"dnsReverseProxyNetworkACL", "ipv6Mode", "preferIPv6"}) || takes["dnsReverseProxyNetworkACL"].alt != "reverseProxyNetworkACL" || !takes["dnsReverseProxyNetworkACL"].list || takes["preferIPv6"].kind != kindBool {
		t.Errorf("SetSettings takes %+v", takes)
	}
}

// A call's parameters are what the source reads: a name it does not read is left out, one the document gives by an older name is given under
// its current one, and one only the source reads is added.
func TestParamsAreWhatTheSourceReads(t *testing.T) {
	t.Parallel()

	call := &apidoc.Call{Described: []apidoc.Param{{Name: "reverseProxyNetworkACL", About: "who may proxy"}, {Name: "gone", About: "no longer read"}, {Name: "recursion"}}, Params: []string{"recursion", "allowRecursion", "dnsReverseProxyNetworkACL"}}
	takes := map[string]taken{"dnsReverseProxyNetworkACL": {kind: kindString, list: true, alt: "reverseProxyNetworkACL"}, "recursion": {kind: kindString}, "node": {kind: kindString}}

	got := params(call, takes)
	names := make([]string, 0, len(got))
	for _, p := range got {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"dnsReverseProxyNetworkACL", "recursion", "node"}) || got[0].About != "who may proxy" {
		t.Errorf("params = %+v", got)
	}

	// without the source, everything the document names
	all := params(call, nil)
	names = make([]string, 0, len(all))
	for _, p := range all {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"reverseProxyNetworkACL", "gone", "recursion", "allowRecursion", "dnsReverseProxyNetworkACL"}) {
		t.Errorf("params without the source = %v", names)
	}
}

// An empty value is one the document says can be sent where the server gives it a meaning of its own: one it tests for, one it sets as it is,
// or one a parse of its own makes nothing of. One it takes for none, or reads with a helper that does, is not.
func TestTheEmptyValuesThatMeanSomething(t *testing.T) {
	t.Parallel()

	takes := cutDown(t).takes(handler{name: "SetGroup"})
	for name, want := range map[string]bool{"description": true, "routes": true, "authority": true, "zone": false, "address": false, "name": false} {
		if got, read := takes[name]; !read || sendsEmpty(got) != want {
			t.Errorf("%s: read %v, sent empty %v, want %v", name, read, sendsEmpty(got), want)
		}
	}
}

// written is a server's source cut down to answers with times in them.
const written = `
class Session
{
    public DateTime LastSeen { get; }
    public string Name { get; }
    public uint Ttl { get; }
}

class WebService
{
    public void GetSession(HttpContext context)
    {
        Session session = _sessions.Current;
        Utf8JsonWriter jsonWriter = context.GetCurrentJsonWriter();
        jsonWriter.WriteString("lastSeen", session.LastSeen);
        jsonWriter.WriteString("expires", DateTime.UnixEpoch.AddSeconds(session.Ttl));
        jsonWriter.WriteString("name", session.Name);
        jsonWriter.WriteString("kind", session.Kind.ToString());

        if (session.Ttl > 0)
            jsonWriter.WriteString("until", session.LastSeen);
        else
            jsonWriter.WriteString("until", "never");
    }

    public void GetOther(HttpContext context)
    {
        Utf8JsonWriter jsonWriter = context.GetCurrentJsonWriter();
        jsonWriter.WriteString("when", _unknown.When);
    }
}
`

// Text the server writes from a time is a time in the document, text it also writes otherwise is text, and text of a type the source does not
// give is a problem, since it may be a time.
func TestTimesAreToldFromText(t *testing.T) {
	t.Parallel()

	src, err := readSource(fstest.MapFS{"WebService.cs": {Data: []byte(written)}})
	if err != nil || len(src.Unreadable()) > 0 {
		t.Fatalf("the source = %v, %v", err, src.Unreadable())
	}

	root, problems := src.answer("session", handler{name: "GetSession"})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	out := body(root, map[string]*openapi.Schema{}, nil)
	for name, want := range map[string]string{"lastSeen": "date-time", "expires": "date-time", "name": "", "kind": "", "until": ""} {
		if got := out.Properties[name]; got == nil || got.Type != "string" || got.Format != want {
			t.Errorf("%s = %+v, want text of format %q", name, got, want)
		}
	}

	if _, problems := src.answer("other", handler{name: "GetOther"}); len(problems) != 1 || !strings.Contains(problems[0].Error(), "_unknown.When") {
		t.Errorf("text of a type not given = %v", problems)
	}
}
