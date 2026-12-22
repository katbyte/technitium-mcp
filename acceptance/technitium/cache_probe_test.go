//go:build acceptance

package technitium_test

import (
	"context"
	"testing"

	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// What a change to a server does to its cache, which is not written down
// anywhere: making or deleting a zone can empty it, whole, and nothing else
// here does. A reverse zone does, and a zone under a top-level domain
// nothing kept is under; a zone beside what is kept did not with one answer
// kept and did with several. The rule behind that was not found, so the
// tools say only that a zone made or deleted can empty the cache. The first
// server keeps an answer it got through a forwarder to the second; after
// each kind of change it is looked for again.
//
// It is why this test and TestCache do not run beside the others: those make
// zones, and would empty the cache under them.
//
//nolint:paralleltest // it watches the server's cache, which a test running beside it would empty
func TestWhatEmptiesTheCache(t *testing.T) {
	ready(t)
	if world.Topology == testenv.Single {
		t.Skip("one server has nothing to forward to, so nothing to keep")
	}
	const z, w, reverse = "sdk-emptied.test", "sdk-emptier.test", "4.7.10.in-addr.arpa"
	c, second := first(t), server(t, world.Second)
	zone(t, second, z)
	if err := testenv.AddRecord(t.Context(), second, technitium.NewRecord{Zone: z, Name: "a." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.5.5.8"}}); err != nil {
		t.Fatal(err)
	}
	makeZone(t, c, technitium.NewZone{Name: z, Type: technitium.ZoneForwarder, Forwarder: world.Address(world.Second)})
	zone(t, c, w)

	kept := func() bool {
		t.Helper()
		held, err := cached(t.Context(), c, "a."+z)
		if err != nil {
			t.Fatal(err)
		}

		return len(held.Records) > 0
	}
	fill := func() {
		t.Helper()
		if _, err := resolve(t.Context(), c, technitium.ResolveQuery{Name: "a." + z}); err != nil {
			t.Fatal(err)
		}
		if !kept() {
			t.Fatal("the answer was resolved and is not kept")
		}
	}
	step := func(what string, empties bool, do func() error) {
		t.Helper()
		fill()
		if err := do(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := !kept(); got != empties {
			t.Errorf("after %s the cache is emptied: %v, and it was %v when this was written: what the tools and api-defs/README.md say of it needs another look", what, got, empties)
		}
	}

	add := func(name, recordType string, data technitium.RData, ptr bool) func() error {
		return func() error {
			return testenv.AddRecord(t.Context(), c, technitium.NewRecord{Zone: w, Name: name, Type: recordType, Data: data, PTR: ptr})
		}
	}
	step("making a reverse zone", true, func() error {
		return testenv.CreateZone(t.Context(), c, technitium.NewZone{Name: reverse, Type: technitium.ZonePrimary})
	})
	step("adding an address with its PTR", false, add("a."+w, "A", technitium.RData{"ipAddress": "10.7.4.4"}, true))
	step("adding a delegation", false, add("sub."+w, "NS", technitium.RData{"nameServer": "ns.elsewhere.test"}, false))
	step("adding a DNAME", false, add("d."+w, "DNAME", technitium.RData{"dname": "one.test"}, false))
	step("adding an ANAME", false, add("an."+w, "ANAME", technitium.RData{"aname": "a." + w}, false))
	step("adding a CNAME", false, add("c."+w, "CNAME", technitium.RData{"cname": "a." + w}, false))
	step("adding a TXT", false, add(w, "TXT", technitium.RData{"text": "hello"}, false))
	step("deleting the reverse zone", true, func() error { return testenv.DeleteZone(t.Context(), c, reverse) })
	step("making an ordinary zone", false, func() error {
		return testenv.CreateZone(t.Context(), c, technitium.NewZone{Name: "another." + w, Type: technitium.ZonePrimary})
	})
	step("deleting an ordinary zone", false, func() error { return testenv.DeleteZone(t.Context(), c, "another."+w) })
	step("listing zones with a filter", false, func() error {
		_, err := c.ListZones(t.Context(), technitium.ListZonesOptions{FilterName: "*." + w})

		return err
	})
	step("resolving another name", false, func() error {
		_, err := resolve(t.Context(), c, technitium.ResolveQuery{Name: "nope." + w})

		return err
	})
	step("asking for an update", false, func() error {
		_, err := c.CheckForUpdate(t.Context())

		return err
	})
	// a zone under another top-level domain than anything kept: emptied, as for a reverse zone
	step("making a zone under another top-level domain", true, func() error {
		return testenv.CreateZone(t.Context(), c, technitium.NewZone{Name: "sdk-emptier.example", Type: technitium.ZonePrimary})
	})
	step("deleting a zone under another top-level domain", true, func() error { return testenv.DeleteZone(t.Context(), c, "sdk-emptier.example") })

	// what the tools that change a zone, a scope and the blocking do
	step("setting a zone's options", false, func() error {
		return setZone(t.Context(), c, w, technitium.ZoneChange{ZoneTransfer: technitium.PolicyAllow, Notify: technitium.NotifyNone})
	})
	step("switching a zone off", false, func() error { return setZone(t.Context(), c, w, technitium.ZoneChange{Disabled: new(true)}) })
	step("switching a zone on", false, func() error { return setZone(t.Context(), c, w, technitium.ZoneChange{Disabled: new(false)}) })
	step("setting a zone's SOA", false, func() error {
		at, err := testenv.RecordsAt(t.Context(), c, w, w, false)
		if err != nil {
			return err
		}
		for i := range at {
			if at[i].Type != "SOA" {
				continue
			}
			soa := at[i].SOA()
			soa.Refresh = 600
			options, err := soa.Options(w, &at[i])
			if err != nil {
				return err
			}
			if _, err := c.UpdateRecord(t.Context(), options); err != nil {
				return err
			}
		}

		return nil
	})
	// the blocking this test switches is left as it was, and in a cluster the second node given time to follow
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		_ = testenv.DeleteScope(ctx, c, "sdk-emptier")
		_ = setBlocking(ctx, c, true)
		_ = setBlockLists(ctx, c, nil)
		blockingSettled(ctx, t)
	})
	step("making a scope", false, func() error {
		return setScope(t.Context(), c, &technitium.ScopeChange{Name: "sdk-emptier", StartingAddress: "10.78.0.10", EndingAddress: "10.78.0.20", SubnetMask: "255.255.255.0"})
	})
	step("switching a scope off", false, func() error {
		_, err := c.DisableDHCPScope(t.Context(), technitium.DisableDHCPScopeOptions{Name: "sdk-emptier"})

		return err
	})
	step("switching a scope on", false, func() error {
		_, err := c.EnableDHCPScope(t.Context(), technitium.EnableDHCPScopeOptions{Name: "sdk-emptier"})

		return err
	})
	step("deleting a scope", false, func() error { return testenv.DeleteScope(t.Context(), c, "sdk-emptier") })
	step("blocking a name", false, func() error { return block(t.Context(), c, "ads.sdk-emptier.example") })
	step("unblocking a name", false, func() error { return unblock(t.Context(), c, "ads.sdk-emptier.example") })
	step("switching blocking off", false, func() error { return setBlocking(t.Context(), c, false) })
	step("switching blocking on", false, func() error { return setBlocking(t.Context(), c, true) })
	step("pausing blocking", false, func() error {
		_, err := c.TemporarilyDisableBlockLists(t.Context(), technitium.TemporarilyDisableBlockListsOptions{Minutes: new(1)})

		return err
	})
	step("ending a pause", false, func() error { return setBlocking(t.Context(), c, true) })
	step("setting a block list", false, func() error { return setBlockLists(t.Context(), c, []string{"http://127.0.0.1:9/sdk-emptier.txt"}) })
	step("clearing the block lists", false, func() error { return setBlockLists(t.Context(), c, nil) })

	// with more kept - a CNAME, the address it leads to, and the answer that a name is not there - a zone made under the same top-level domain empties it too, where with the one address kept it did not
	if err := testenv.AddRecord(t.Context(), second, technitium.NewRecord{Zone: z, Name: "c." + z, Type: "CNAME", Data: technitium.RData{"cname": "a." + z}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c." + z, "nope." + z} {
		if _, err := resolve(t.Context(), c, technitium.ResolveQuery{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if !kept() {
		t.Fatal("the answers were resolved and are not kept")
	}
	if err := testenv.CreateZone(t.Context(), c, technitium.NewZone{Name: "another2." + w, Type: technitium.ZonePrimary}); err != nil {
		t.Fatal(err)
	}
	if kept() {
		t.Error("after an ordinary zone was made with several answers kept, they are still kept: it emptied the cache when this was written, which zone_create says a zone made can do")
	}
	if err := testenv.DeleteZone(t.Context(), c, "another2."+w); err != nil {
		t.Error(err)
	}
}
