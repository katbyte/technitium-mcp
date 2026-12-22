//go:build acceptance

package technitium_test

// The read sweep: every read the client has, called against a server set up to have something for each to read, and its answer decoded. The
// tests beside it prove the shapes the tools rely on field by field; the sweep proves every answer lands whole in its model, a key the model has
// no field for being a failure, and keeps doing so as the document is written again. A read the document gains is swept on the next run.
//
// The sweep is pandorest's (github.com/katbyte/pandorest/sweep): what is here is the server set up for it, and the reads it leaves alone.

import (
	"context"
	"slices"
	"testing"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/pandorest/definitions"
	"github.com/katbyte/pandorest/sweep"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// TestReadSweep calls every read against a zone with a record, signed, a catalog zone, a name allowed and one blocked, and a transfer key.
//
//nolint:paralleltest // it adds to the names allowed and blocked and to the transfer keys, which tests beside it read whole
func TestReadSweep(t *testing.T) {
	ready(t)
	c := first(t)
	// a test's own context is cancelled before its clean-ups run
	ctx := context.WithoutCancel(t.Context())
	const z, catalog, key = "sdk-sweep.test", "sdk-sweep-catalog.test", "sdk-sweep-key.test"
	const allowed, blocked = "allowed.sdk-sweep.test", "blocked.sdk-sweep.test"

	zone(t, c, z)
	if err := testenv.AddRecord(ctx, c, technitium.NewRecord{Zone: z, Name: "www." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.9.9.9"}}); err != nil {
		t.Fatal(err)
	}
	if err := signZone(ctx, c, z, technitium.Signing{Algorithm: technitium.AlgorithmECDSA, Curve: "P256"}); err != nil {
		t.Fatal(err)
	}
	makeZone(t, c, technitium.NewZone{Name: catalog, Type: technitium.ZoneCatalog})

	t.Cleanup(func() {
		_ = unallow(ctx, c, allowed)
		_ = unblock(ctx, c, blocked)
		_ = testenv.DeleteTSIGKey(ctx, c, key)
	})
	if err := allow(ctx, c, allowed); err != nil {
		t.Fatal(err)
	}
	if err := block(ctx, c, blocked); err != nil {
		t.Fatal(err)
	}
	if err := setTSIGKeyTo(ctx, c, key, "c2RrLXN3ZWVwLXNka3N3ZWVwLXNkay1zd2VlcA==", ""); err != nil {
		t.Fatal(err)
	}

	// the log the servers are started with an app to keep, and a file of the server's own log
	apps, err := appsOf(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(apps, func(a technitium.App) bool { return a.Name == logApp })
	if i < 0 {
		t.Fatalf("the servers' log app is not installed: %+v", apps)
	}
	class, _ := apps[i].QueryLog()
	files, err := logFiles(ctx, c)
	if err != nil || len(files) == 0 {
		t.Fatalf("the server's log files = %+v, %v", files, err)
	}

	defs, err := definitions.Load("../../api-defs/technitium-" + technitium.APIVersion)
	if err != nil {
		t.Fatal(err)
	}
	sweep.Sweep{
		Definitions: defs,
		Client:      c,
		StatusCode:  client.StatusCode,
		Strict:      true,
		Fixtures: sweep.Fixtures{Options: map[string]string{
			"zone": z, "domain": "www." + z, "server": technitium.ResolveThisServer, "type": "A",
			"group": "Administrators", "user": "admin", "section": "Dashboard", "statsType": "TopClients",
			"name": logApp, "classPath": class, "fileName": files[0].FileName,
		}},
		Cases: map[string]sweep.Case{
			// the scope every server ships with, where the other reads that take a name take the log app's
			"GetDHCPScope": {Options: map[string]any{"Name": "Default"}},
			// a lease is given only to a machine that asks for one, which TestDHCP has and takes away again
			"ListDHCPLeases": {Empty: "no machine has asked this server for an address"},
			// a server counts a minute's queries once the minute is over, which a fresh one has not seen: TestStats waits for one
			"GetTopStats":    {MayBeEmpty: "a fresh server has no finished minute of queries"},
			"CheckForUpdate": {Skip: "it asks the maker's site, which a test server may not reach: TestCheckForUpdate reads it"},
			"ListStoreApps":  {Skip: "it asks the maker's site, which a test server may not reach: TestAppsInstalledAndRemoved reads it"},
		},
	}.Run(t)
}
