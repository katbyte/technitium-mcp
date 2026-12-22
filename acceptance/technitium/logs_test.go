//go:build acceptance

package technitium_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/katbyte/go-kt/mcp/acctest"
	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// logApp is the app .scripts/testenv.sh gives each server: the one that keeps
// a log of queries that can be searched.
const logApp = "Query Logs (Sqlite)"

// A server's log of queries, as the app that keeps it gives it: queries put
// to the server's DNS port - here by the server itself - are in it at once,
// each with who asked, for what, how it was answered and with what, and the
// log is searched by each of those. A name is matched whole, with a * for
// any run of characters.
func TestQueryLog(t *testing.T) {
	t.Parallel()

	ready(t)
	// every server has the app, which says which of its parts keeps the log and how much it keeps
	for _, name := range world.Names() {
		c := server(t, name)
		apps, err := appsOf(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(apps, func(app technitium.App) bool { return app.Name == logApp })
		if i < 0 {
			t.Fatalf("%s has no %s among %+v: .scripts/testenv.sh installs it", name, logApp, apps)
		}
		if class, ok := apps[i].QueryLog(); !ok || class == "" {
			t.Errorf("%s: the log app's log = %q, %v", name, class, ok)
		}
		if config, err := appConfig(t.Context(), c, logApp); err != nil || !strings.Contains(config, `"enableLogging": true`) || !strings.Contains(config, `"maxLogDays"`) || !strings.Contains(config, `"maxLogRecords"`) {
			t.Errorf("%s: AppConfig = %q, %v: the app's configuration no longer says what log_search reads it for", name, config, err)
		}
	}

	c := first(t)
	// the log outlives the zone and the run: a name of this run's own, so that what an earlier one asked is not counted with it
	z := fmt.Sprintf("sdk-logs-%d.test", time.Now().UnixNano()%1_000_000_000)
	// a test's own context is cancelled before its clean-ups run
	ctx := context.WithoutCancel(t.Context())
	zone(t, c, z)
	for _, rec := range []technitium.NewRecord{{Zone: z, Name: "a." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.4.4.5"}}, {Zone: z, Name: "c." + z, Type: "CNAME", Data: technitium.RData{"cname": "a." + z}}} {
		if err := testenv.AddRecord(ctx, c, rec); err != nil {
			t.Fatal(err)
		}
	}
	apps, err := appsOf(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	class, _ := apps[slices.IndexFunc(apps, func(app technitium.App) bool { return app.Name == logApp })].QueryLog()
	search := func(q technitium.LogQuery) *technitium.QueryLogsAnswer {
		t.Helper()
		q.App, q.ClassPath = logApp, class
		page, readErr := queryLog(ctx, c, q)
		if readErr != nil {
			t.Fatal(readErr)
		}

		return page
	}

	before := time.Now().Add(-time.Minute)
	for _, ask := range [][2]string{{"a." + z, "A"}, {"a." + z, "AAAA"}, {"c." + z, "A"}, {"nothing." + z, "A"}} {
		if _, err := c.ResolveQuery(ctx, technitium.ResolveQuery{Via: "127.0.0.1", Name: ask[0], Type: ask[1]}.Options()); err != nil {
			t.Fatal(err)
		}
	}
	// the app writes what it is given a moment after
	var all *technitium.QueryLogsAnswer
	if !acctest.EventuallyWithin(time.Minute, func() bool {
		all = search(technitium.LogQuery{Name: "*." + z, OldestFirst: true, PerPage: 50})

		return all.TotalEntries >= 4
	}) {
		t.Fatalf("the queries never showed in the log: %+v", all)
	}
	if all.TotalEntries != 4 || len(all.Entries) != 4 || all.PageNumber != 1 || all.TotalPages != 1 {
		t.Fatalf("the log of %s = %+v, want the four queries", z, all)
	}
	// in the order asked, the oldest first
	if e := all.Entries[0]; e.Qname != "a."+z || e.Qtype != "A" || e.Qclass != "IN" || e.ClientIpAddress != "127.0.0.1" || e.Protocol != "Udp" || e.ResponseType != "Authoritative" || e.Rcode != "NoError" || e.Answer != "A 10.4.4.5" || e.ResponseRtt != 0 {
		t.Errorf("the first entry = %+v", e)
	}
	// the servers' clock is not this machine's to the second
	if at := all.Entries[0].Timestamp; at.IsZero() || time.Since(at.Time) > time.Hour || time.Since(at.Time) < -time.Hour {
		t.Errorf("an entry's time = %v, want just now", at)
	}
	if e := all.Entries[1]; e.Qtype != "AAAA" || e.Rcode != "NoError" || e.Answer != "" {
		t.Errorf("a name with no record of the type asked for = %+v", e)
	}
	if e := all.Entries[2]; e.Qname != "c."+z || e.Answer != "CNAME a."+z+"., A 10.4.4.5" {
		t.Errorf("a chain = %+v", e)
	}
	if e := all.Entries[3]; e.Qname != "nothing."+z || e.Rcode != "NxDomain" || e.Answer != "" {
		t.Errorf("a name that does not exist = %+v", e)
	}

	// each filter, and the newest first without OldestFirst
	if newest := search(technitium.LogQuery{Name: "*." + z}); len(newest.Entries) != 4 || newest.Entries[0].Qname != "nothing."+z {
		t.Errorf("the newest first = %+v", newest.Entries)
	}
	for what, want := range map[string]struct {
		q technitium.LogQuery
		n int
	}{
		"a name exactly, whatever its case":     {technitium.LogQuery{Name: "A." + strings.ToUpper(z)}, 2},
		"a name that is part of one, with no *": {technitium.LogQuery{Name: z}, 0},
		"a * within a name":                     {technitium.LogQuery{Name: "*thing." + z}, 1},
		"a ?, which is no wildcard":             {technitium.LogQuery{Name: "?." + z}, 0},
		"names that do not exist":               {technitium.LogQuery{Name: "*." + z, RCode: "NxDomain"}, 1},
		"one type":                              {technitium.LogQuery{Name: "*." + z, Type: "AAAA"}, 1},
		"one client":                            {technitium.LogQuery{Name: "*." + z, Client: "127.0.0.1"}, 4},
		"another client":                        {technitium.LogQuery{Name: "*." + z, Client: "10.250.250.250"}, 0},
		"from the server's own zones":           {technitium.LogQuery{Name: "*." + z, ResponseType: "Authoritative"}, 4},
		"from its cache":                        {technitium.LogQuery{Name: "*." + z, ResponseType: "Cached"}, 0},
		"over UDP":                              {technitium.LogQuery{Name: "*." + z, Protocol: "Udp"}, 4},
		"over TCP":                              {technitium.LogQuery{Name: "*." + z, Protocol: "Tcp"}, 0},
		"since a minute before they were asked": {technitium.LogQuery{Name: "*." + z, Start: before}, 4},
		"until a minute before they were asked": {technitium.LogQuery{Name: "*." + z, End: before}, 0},
		"since a time that has not come":        {technitium.LogQuery{Name: "*." + z, Start: time.Now().Add(time.Hour)}, 0},
	} {
		if got := search(want.q); got.TotalEntries != want.n {
			t.Errorf("%s matched %d entries, want %d: %+v", what, got.TotalEntries, want.n, got.Entries)
		}
	}

	// a page at a time
	if page := search(technitium.LogQuery{Name: "*." + z, OldestFirst: true, PerPage: 3, Page: 2}); page.PageNumber != 2 || page.TotalPages != 2 || page.TotalEntries != 4 || len(page.Entries) != 1 || page.Entries[0].Qname != "nothing."+z {
		t.Errorf("the second page of three = %+v", page)
	}
	// every page in turn, and a walk that stops after the first two entries asks for no more
	q := technitium.LogQuery{App: logApp, ClassPath: class, Name: "*." + z, OldestFirst: true, PerPage: 3}
	options, err := q.Options()
	if err != nil {
		t.Fatal(err)
	}
	if every, err := c.QueryLogsComplete(ctx, options); err != nil || len(every.Items) != 4 || every.Items[3].Qname != "nothing."+z {
		t.Errorf("QueryLogsComplete in pages of three = %+v, %v", every.Items, err)
	}
	var walked []string
	for entry, err := range c.QueryLogsEach(ctx, options) {
		if err != nil {
			t.Fatal(err)
		}
		if walked = append(walked, entry.Qname); len(walked) == 2 {
			break
		}
	}
	if len(walked) != 2 || walked[0] != "a."+z {
		t.Errorf("QueryLogsEach stopped after two = %v", walked)
	}

	// what the server refuses
	if _, err := queryLog(ctx, c, technitium.LogQuery{App: "sdk-no-such-app", ClassPath: class}); err == nil || !strings.Contains(err.Error(), "DNS application was not found") {
		t.Errorf("the log of an app that is not installed = %v", err)
	}
	if _, err := queryLog(ctx, c, technitium.LogQuery{App: logApp, ClassPath: class, RCode: "Nonsense"}); err == nil || !strings.Contains(err.Error(), "Requested value") {
		t.Errorf("a response code there is none of = %v", err)
	}
	if _, err := queryLog(ctx, c, technitium.LogQuery{App: logApp, ClassPath: class, Client: "10.0.0.0/24"}); err == nil {
		t.Error("a network for a client was searched by: the log takes one address, and log_search says so")
	}
	if _, err := appConfig(ctx, c, "sdk-no-such-app"); err == nil {
		t.Error("the configuration of an app that is not installed was given")
	}
}

// appsOf are the apps a server has installed.
func appsOf(ctx context.Context, c *technitium.Client) ([]technitium.App, error) {
	listed, err := client.Record(c.ListApps(ctx))

	return listed.Apps, err
}

// appConfig is an app's configuration, as text.
func appConfig(ctx context.Context, c *technitium.Client, name string) (string, error) {
	got, err := client.Record(c.GetAppConfig(ctx, technitium.GetAppConfigOptions{Name: name}))

	return got.Config, err
}

// queryLog is a page of what an app's log of queries holds.
func queryLog(ctx context.Context, c *technitium.Client, q technitium.LogQuery) (*technitium.QueryLogsAnswer, error) {
	options, err := q.Options()
	if err != nil {
		return nil, err
	}
	page, err := client.Record(c.QueryLogs(ctx, options))

	return &page, err
}
