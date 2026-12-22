//go:build acceptance

package technitium_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/katbyte/go-kt/mcp/acctest"
	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// What a server counts: queries put to its DNS port - here by the server
// itself, asked to resolve through its own address - show in its statistics
// once the minute they came in is over, by how they were answered, by who
// asked, and by name.
func TestStats(t *testing.T) {
	t.Parallel()

	ready(t)
	for _, name := range world.Names() {
		got, err := statsOf(t.Context(), server(t, name), technitium.StatsWindow{})
		if err != nil || got.Stats.TotalQueries < 0 || got.TopClients == nil && got.Stats.TotalQueries > 0 {
			t.Errorf("%s: Stats = %+v, %v", name, got, err)
		}
	}

	c := first(t)
	const z, blocked = "sdk-stats.test", "ads.sdk-stats.example"
	// a test's own context is cancelled before its clean-ups run
	ctx := context.WithoutCancel(t.Context())
	zone(t, c, z)
	if err := testenv.AddRecord(ctx, c, technitium.NewRecord{Zone: z, Name: "asked." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.4.4.4"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.BlockZone(ctx, technitium.BlockZoneOptions{Domain: blocked}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = c.DeleteBlockedZone(ctx, technitium.DeleteBlockedZoneOptions{Domain: blocked}) })
	for _, name := range []string{"asked." + z, "asked." + z, "asked." + z, "nothing." + z, blocked} {
		if _, err := c.ResolveQuery(ctx, technitium.ResolveQuery{Via: "127.0.0.1", Name: name}.Options()); err != nil {
			t.Fatal(err)
		}
	}

	// the server counts by the minute, and a minute is in its totals once it is over
	var got *technitium.GetStatsAnswer
	if !acctest.EventuallyWithin(2*time.Minute, func() bool {
		var err error
		got, err = statsOf(ctx, c, technitium.StatsWindow{Type: technitium.StatsLastHour})

		return err == nil && hits(got.TopDomains, "asked."+z) >= 3 && hits(got.TopBlockedDomains, blocked) >= 1
	}) {
		t.Fatalf("the queries never showed in the server's statistics: %+v", got)
	}
	// the names asked for most are of those answered: one that does not exist is in neither list
	if hits(got.TopDomains, "nothing."+z) != 0 || hits(got.TopBlockedDomains, "nothing."+z) != 0 || hits(got.TopDomains, blocked) != 0 {
		t.Errorf("the names asked for most = %+v, and the blocked ones %+v: a name that does not exist, or a blocked one, is now among those answered, which server_stats says they are not", got.TopDomains, got.TopBlockedDomains)
	}
	if n := got.Stats; n.TotalQueries < 4 || n.TotalNoError < 3 || n.TotalNxDomain < 1 || n.TotalAuthoritative < 3 || n.TotalBlocked < 1 || n.TotalClients < 1 || n.Zones < 1 || n.BlockedZones < 1 || n.TotalNoError+n.TotalNxDomain+n.TotalServerFailure+n.TotalRefused > n.TotalQueries {
		t.Errorf("Totals = %+v", n)
	}
	if i := slices.IndexFunc(got.TopClients, func(cl technitium.GetStatsAnswerTopClients) bool { return cl.Name == "127.0.0.1" }); i < 0 || got.TopClients[i].Hits < 4 || got.TopClients[i].Domain != "localhost" || got.TopClients[i].RateLimited {
		t.Errorf("TopClients = %+v, want the server itself, which asked", got.TopClients)
	}
	if types, protocols := got.QueryTypes(), got.Protocols(); types["A"] < 4 || protocols["Udp"] < 4 {
		t.Errorf("by type = %v, by protocol = %v", types, protocols)
	}

	// a list to a length, and the longer windows, which hold the hour
	top, err := topOf(ctx, c, technitium.StatsWindow{Type: technitium.StatsLastHour}, technitium.TopDomains, 1)
	if err != nil || len(top.TopDomains) != 1 || top.TopDomains[0].Hits < 3 {
		t.Errorf("the one name asked for most = %+v, %v", top, err)
	}
	if list, err := topOf(ctx, c, technitium.StatsWindow{}, technitium.TopBlockedDomains, 50); err != nil || hits(list.TopBlockedDomains, blocked) < 1 {
		t.Errorf("the blocked names asked for = %+v, %v", list, err)
	}
	// the longer windows are counted by the hour and the day: when this was
	// written the hour in progress was in none of them, so what was asked a
	// minute ago is in the hour's count alone, which server_stats says
	for _, window := range []string{technitium.StatsLastDay, technitium.StatsLastWeek, technitium.StatsLastMonth, technitium.StatsLastYear} {
		if longer, err := statsOf(ctx, c, technitium.StatsWindow{Type: window}); err != nil || longer.Stats.Zones < 1 {
			t.Errorf("%s = %+v, %v", window, longer, err)
		}
	}
	if _, err := topOf(ctx, c, technitium.StatsWindow{Type: technitium.StatsLastDay}, technitium.TopClients, 5); err != nil {
		t.Errorf("the day's clients: %v", err)
	}
	// a window of one's own is counted in whole days, today among them
	if own, err := statsOf(ctx, c, technitium.StatsWindow{Start: time.Now().Add(-24 * time.Hour), End: time.Now().Add(24 * time.Hour)}); err != nil || own.Stats.TotalQueries < 4 {
		t.Errorf("a window of one's own = %+v, %v", own, err)
	}
	if _, err := statsOf(ctx, c, technitium.StatsWindow{Type: "LastDecade"}); err == nil {
		t.Error("a window the server keeps none of was answered")
	}
}

// statsOf are a server's statistics over a window.
func statsOf(ctx context.Context, c *technitium.Client, window technitium.StatsWindow) (*technitium.GetStatsAnswer, error) {
	options, err := window.Options()
	if err != nil {
		return nil, err
	}
	got, err := client.Record(c.GetStats(ctx, options))
	if err == nil && got.Stats == nil {
		err = errors.New("the server said ok and gave no counts")
	}

	return &got, err
}

// topOf is one of a server's lists of the most asked, to a length.
func topOf(ctx context.Context, c *technitium.Client, window technitium.StatsWindow, list string, limit int) (technitium.GetTopStatsAnswer, error) {
	options, err := window.TopOptions(list, limit)
	if err != nil {
		return technitium.GetTopStatsAnswer{}, err
	}

	return client.Record(c.GetTopStats(ctx, options))
}

// hit is one row of a list of the most asked.
type hit struct {
	Name string `json:"name"`
	Hits int    `json:"hits"`
}

// hits is how often a name on one of the lists of the most asked was asked for, 0 for one not on it.
func hits(list any, name string) int {
	raw, err := json.Marshal(list)
	if err != nil {
		return 0
	}
	var rows []hit
	_ = json.Unmarshal(raw, &rows)
	if i := slices.IndexFunc(rows, func(r hit) bool { return r.Name == name }); i >= 0 {
		return rows[i].Hits
	}

	return 0
}
