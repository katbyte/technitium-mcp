//go:build acceptance

// Package technitium_test runs the client in sdk/technitium against Technitium servers running in Docker. It tests one thing: that every
// request the client and its hand-written parts build is one a real server takes as meant, and that what the server answers decodes into the
// client's types without losing what it carries. The API document is read from the server's source; this holds it against the server
// itself. Nothing here is about the tools; ../tools covers those.
//
// The suite runs three times on the same servers, because the client is used
// three ways: on one server, on two that know nothing of each other, and on
// two that are a cluster. TECHNITIUM_TEST_TOPOLOGY says which a run is, and
// the cluster is made by the run that asks for it, through the client.
//
// Every test makes the zones it needs, named for itself under .test, and
// deletes them when it ends.
//
//	make testacc-sdk                 # all three, servers started and torn down
//
//	eval "$(.scripts/testenv.sh up single)"   # or drive it by hand: one server,
//	go test -tags acceptance ./acceptance/technitium/...
//	eval "$(.scripts/testenv.sh add)"         # a second beside it,
//	go test -tags acceptance ./acceptance/technitium/...
//	TECHNITIUM_TEST_TOPOLOGY=cluster go test -tags acceptance ./acceptance/technitium/...   # and the two as a cluster
//	.scripts/testenv.sh down
package technitium_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// world is the servers under test and how they are arranged, nil when the
// environment names none and every test skips.
var world *testenv.World

func TestMain(m *testing.M) { os.Exit(runSuite(m)) }

// runSuite finds the servers under test, arranges them as the environment
// asks - which for a cluster is making one - and runs the tests, returning
// the code to exit with.
func runSuite(m *testing.M) int {
	if testenv.Configured() {
		var err error
		if world, err = testenv.Open(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "sdk suite setup:", err)

			return 1
		}
	}

	return m.Run()
}

// ready skips the test when the environment names no servers.
func ready(t *testing.T) {
	t.Helper()

	if world == nil {
		t.Skip(testenv.NotConfigured)
	}
}

// server is the client for one of the servers by name.
func server(t *testing.T, name string) *technitium.Client {
	t.Helper()

	ready(t)
	c, err := world.Client(name)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// first is the client for the server the suite makes its zones on: the only
// one, or the first of two, which in a cluster is its primary node.
func first(t *testing.T) *technitium.Client {
	t.Helper()

	ready(t)

	return server(t, world.First)
}

// zone makes a primary zone on a server for the length of a test, held by
// that server alone.
func zone(t *testing.T, c *technitium.Client, name string) {
	t.Helper()

	makeZone(t, c, technitium.NewZone{Name: name, Type: technitium.ZonePrimary})
}

// makeZone makes a zone on a server for the length of a test.
func makeZone(t *testing.T, c *technitium.Client, z technitium.NewZone) {
	t.Helper()

	// a run that was cut short may have left it behind
	_ = testenv.DeleteZone(t.Context(), c, z.Name)
	if err := testenv.CreateZone(t.Context(), c, z); err != nil {
		t.Fatalf("creating %s: %v", z.Name, err)
	}
	// a test's own context is cancelled before its clean-ups run
	ctx := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		if err := testenv.DeleteZone(ctx, c, z.Name); err != nil {
			t.Errorf("deleting %s: %v", z.Name, err)
		}
	})
}

// noCancel is a test's context for its clean-ups, which run after the
// test's own has been cancelled.
func noCancel(t *testing.T) context.Context {
	t.Helper()

	return context.WithoutCancel(t.Context())
}

// setZone changes a zone's options.
func setZone(ctx context.Context, c *technitium.Client, zone string, change technitium.ZoneChange) error {
	options, err := change.Options(zone)
	if err != nil {
		return err
	}
	_, err = c.SetZoneOptions(ctx, options)

	return err
}

// exportZone is a zone as a zone file.
func exportZone(ctx context.Context, c *technitium.Client, zone string) (string, error) {
	text, err := testenv.File(c.ExportZone(ctx, technitium.ExportZoneOptions{Zone: zone}))

	return string(text), err
}

// resolve is the answer to a question a server puts to a name server.
func resolve(ctx context.Context, c *technitium.Client, q technitium.ResolveQuery) (*technitium.DnsDatagram, error) {
	got, err := client.Record(c.ResolveQuery(ctx, q.Options()))
	if err == nil && got.Result == nil {
		err = errors.New("the server said ok and gave no answer")
	}
	if err != nil {
		return nil, err
	}

	return got.Result, nil
}

// cached is what a server keeps in its cache at a name.
func cached(ctx context.Context, c *technitium.Client, name string) (technitium.ListCachedZonesAnswer, error) {
	return client.Record(c.ListCachedZones(ctx, technitium.ListCachedZonesOptions{Domain: name}))
}

// block puts a name on a server's own list of blocked names.
func block(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.BlockZone(ctx, technitium.BlockZoneOptions{Domain: name})

	return err
}

// unblock takes a name off a server's own list of blocked names.
func unblock(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.DeleteBlockedZone(ctx, technitium.DeleteBlockedZoneOptions{Domain: name})

	return err
}

// allow puts a name on a server's own list of allowed names.
func allow(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.AllowZone(ctx, technitium.AllowZoneOptions{Domain: name})

	return err
}

// unallow takes a name off a server's own list of allowed names.
func unallow(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.DeleteAllowedZone(ctx, technitium.DeleteAllowedZoneOptions{Domain: name})

	return err
}

// setBlocking switches a server's blocking on or off.
func setBlocking(ctx context.Context, c *technitium.Client, on bool) error {
	_, err := c.SetDNSSettings(ctx, technitium.SetDNSSettingsOptions{EnableBlocking: new(on)})

	return err
}

// setBlockLists are the lists of names a server fetches to block, none for nil.
func setBlockLists(ctx context.Context, c *technitium.Client, urls []string) error {
	_, err := c.SetDNSSettings(ctx, technitium.BlockListsOptions(urls))

	return err
}

// setScope makes a DHCP scope, or changes one.
func setScope(ctx context.Context, c *technitium.Client, scope *technitium.ScopeChange) error {
	options, err := scope.Options()
	if err != nil {
		return err
	}
	_, err = c.SetDHCPScope(ctx, options)

	return err
}
