//go:build acceptance

package technitium_test

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// scopesOf are a server's DHCP scopes.
func scopesOf(ctx context.Context, c *technitium.Client) ([]technitium.ListDHCPScopesAnswerScopes, error) {
	listed, err := client.Record(c.ListDHCPScopes(ctx))

	return listed.Scopes, err
}

// leasesOf are the leases every scope of a server has given.
func leasesOf(ctx context.Context, c *technitium.Client) ([]technitium.ListDHCPLeasesAnswerLeases, error) {
	listed, err := client.Record(c.ListDHCPLeases(ctx))

	return listed.Leases, err
}

// removeReservation takes a machine's reservation out of a scope.
func removeReservation(ctx context.Context, c *technitium.Client, scope, hardwareAddress string) error {
	_, err := c.RemoveReservedLease(ctx, technitium.RemoveReservedLeaseOptions{Name: scope, HardwareAddress: hardwareAddress})

	return err
}

// removeLease takes a lease out of a scope, by the machine's hardware address or by the identifier it sent.
func removeLease(ctx context.Context, c *technitium.Client, scope, hardwareAddress, clientID string) error {
	_, err := c.RemoveDHCPLease(ctx, technitium.RemoveDHCPLeaseOptions{Name: scope, HardwareAddress: hardwareAddress, ClientIdentifier: clientID})

	return err
}

// reserveLease makes a lease a reservation, or with reserved false an ordinary lease again, by the machine's hardware address or by the
// identifier it sent.
func reserveLease(ctx context.Context, c *technitium.Client, scope, hardwareAddress, clientID string, reserved bool) error {
	var err error
	if reserved {
		_, err = c.ConvertToReservedLease(ctx, technitium.ConvertToReservedLeaseOptions{Name: scope, HardwareAddress: hardwareAddress, ClientIdentifier: clientID})
	} else {
		_, err = c.ConvertToDynamicLease(ctx, technitium.ConvertToDynamicLeaseOptions{Name: scope, HardwareAddress: hardwareAddress, ClientIdentifier: clientID})
	}

	return err
}

// A server's DHCP: its scopes, a scope whole, its reservations and the
// leases machines hold - which are real ones, asked for by a DHCP client on
// the servers' own network - and what all of it does to the server's zones,
// most of which is written down nowhere:
//
//   - a reservation or a lease with a host name is recorded under the scope's
//     domain with its PTR, in a zone the server makes itself when none holds
//     the domain
//   - a reservation's name is written over a record already at it, where a
//     lease's is not
//   - the server takes a reservation outside its scope's network, or for an
//     address already reserved
//   - a reservation removed takes its records with it though a machine still
//     holds the lease, a reserved lease removed takes its reservation, and a
//     scope deleted leaves its reservations' records behind
//
// The tools are written to these, and say so; a server that stops doing one
// fails here first.
func TestDHCP(t *testing.T) {
	t.Parallel()

	ready(t)
	// a new server has the scope it ships with, switched off, and no leases
	for _, name := range world.Names() {
		c := server(t, name)
		scopes, err := scopesOf(t.Context(), c)
		if err != nil || !slices.ContainsFunc(scopes, func(s technitium.ListDHCPScopesAnswerScopes) bool {
			return s.Name == "Default" && !s.Enabled && s.StartingAddress != "" && s.SubnetMask != "" && s.NetworkAddress != ""
		}) {
			t.Errorf("%s: Scopes = %+v, %v, want the Default scope a server ships with, switched off", name, scopes, err)
		}
		if _, err := leasesOf(t.Context(), c); err != nil {
			t.Errorf("%s: Leases: %v", name, err)
		}
	}

	c := first(t)
	pool, leasing := world.Pool()
	if !leasing {
		t.Skip("the environment names no network to lease on: .scripts/testenv.sh gives one")
	}
	const scope, domain = "sdk-dhcp", "sdk-leased.test"
	const printer, laptop, absent, taken, phone, pinned, twin, outside = "02-42-AC-00-DD-01", "02-42-AC-00-DD-02", "02-42-AC-00-DD-03", "02-42-AC-00-DD-04", "02-42-AC-00-DD-05", "02-42-AC-00-DD-06", "02-42-AC-00-DD-07", "02-42-AC-00-DD-08"
	// a test's own context is cancelled before its clean-ups run
	ctx := context.WithoutCancel(t.Context())
	// a run that was cut short may have left them behind
	_ = testenv.DeleteScope(ctx, c, scope)
	_ = testenv.DeleteZone(ctx, c, domain)
	t.Cleanup(func() {
		_ = testenv.DeleteScope(ctx, c, scope)
		_ = testenv.DeleteZone(ctx, c, domain)
	})
	zone(t, c, pool.ReverseZone())

	// records are every address and PTR in the scope's zones, as name=value
	records := func() []string {
		t.Helper()
		var out []string
		for _, z := range []string{domain, pool.ReverseZone()} {
			read, err := testenv.RecordsAt(ctx, c, z, z, true)
			if err != nil {
				continue
			}
			for i := range read {
				if rec := &read[i]; rec.Type == "A" || rec.Type == "PTR" {
					out = append(out, rec.Name+"="+rec.Value())
				}
			}
		}

		return out
	}
	both := func(host, address string) []string {
		return []string{host + "." + domain + "=" + address, reverseOf(t, address) + "=" + host + "." + domain}
	}
	has := func(when string, want bool, pairs ...string) {
		t.Helper()
		got := records()
		for _, pair := range pairs {
			if slices.Contains(got, pair) != want {
				t.Errorf("%s: %s recorded: %v, want %v, in %v", when, pair, !want, want, got)
			}
		}
	}
	leases := func() map[string]technitium.ListDHCPLeasesAnswerLeases {
		t.Helper()
		list, err := leasesOf(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]technitium.ListDHCPLeasesAnswerLeases{}
		for _, l := range list {
			if l.Scope == scope {
				out[l.HardwareAddress] = l
			}
		}

		return out
	}
	reserved := func() map[string]technitium.GetDHCPScopeAnswerReservedLeases {
		t.Helper()
		got, err := testenv.Scope(ctx, c, scope)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]technitium.GetDHCPScopeAnswerReservedLeases{}
		for _, r := range got.ReservedLeases {
			out[r.HardwareAddress] = r
		}

		return out
	}
	reserve := func(r technitium.GetDHCPScopeAnswerReservedLeases) {
		t.Helper()
		if err := testenv.Reserve(ctx, c, scope, r); err != nil {
			t.Fatalf("reserving %s for %s: %v", r.Address, r.HardwareAddress, err)
		}
	}
	lease := func(hardwareAddress, hostName string) {
		t.Helper()
		if err := world.Lease(ctx, strings.ReplaceAll(hardwareAddress, "-", ":"), hostName); err != nil {
			t.Fatal(err)
		}
	}

	// a scope, made enabled, on the interface whose network it is
	want := technitium.ScopeChange{Name: scope, StartingAddress: pool.First.String(), EndingAddress: pool.Last.String(), SubnetMask: pool.Mask, DomainName: domain, DNSUpdates: new(true), RouterAddress: pool.Subnet.Addr().Next().String(), DNSServers: []string{world.Address(world.First), "10.99.99.99"}, LeaseTime: 24 * time.Hour, Exclusions: [][2]string{{pool.At(50), pool.At(59)}}}
	if err := setScope(ctx, c, &want); err != nil {
		t.Fatal(err)
	}
	scopes, err := scopesOf(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(scopes, func(s technitium.ListDHCPScopesAnswerScopes) bool { return s.Name == scope }); i < 0 || !scopes[i].Enabled || scopes[i].StartingAddress != want.StartingAddress || scopes[i].EndingAddress != want.EndingAddress || scopes[i].SubnetMask != pool.Mask || scopes[i].NetworkAddress != pool.Subnet.Addr().String() || scopes[i].BroadcastAddress == "" || scopes[i].InterfaceAddress != world.Address(world.First) {
		t.Errorf("Scopes = %+v, want %s enabled on %s", scopes, scope, world.Address(world.First))
	}
	got, err := testenv.Scope(ctx, c, scope)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != scope || got.StartingAddress != want.StartingAddress || got.EndingAddress != want.EndingAddress || got.SubnetMask != pool.Mask || got.LeaseTimeDays != 1 || got.LeaseTimeHours != 0 || got.DomainName != domain || !got.DnsUpdates || got.DnsTtl == 0 || got.RouterAddress != want.RouterAddress || got.UseThisDnsServer || !slices.Equal(got.DnsServers, want.DNSServers) || len(got.Exclusions) != 1 || got.Exclusions[0].StartingAddress != pool.At(50) || got.Exclusions[0].EndingAddress != pool.At(59) || len(got.ReservedLeases) != 0 || got.AllowOnlyReservedLeases {
		t.Errorf("GetDHCPScope = %+v", got)
	}
	// set again with less, it keeps what was left out
	rangeOnly := technitium.ScopeChange{Name: scope, StartingAddress: want.StartingAddress, EndingAddress: want.EndingAddress, SubnetMask: pool.Mask}
	if err := setScope(ctx, c, &rangeOnly); err != nil {
		t.Fatal(err)
	}
	if got, err = testenv.Scope(ctx, c, scope); err != nil || got.DomainName != domain || !got.DnsUpdates || len(got.Exclusions) != 1 || len(got.DnsServers) != 2 {
		t.Errorf("after a scope was set with only its range = %+v, %v: it no longer keeps the rest", got, err)
	}
	// switched off and on, a lease time to the minute, and what a scope has on switched off again
	if _, err := c.DisableDHCPScope(ctx, technitium.DisableDHCPScopeOptions{Name: scope}); err != nil {
		t.Fatal(err)
	}
	enabled := func(s technitium.ListDHCPScopesAnswerScopes) bool { return s.Name == scope && s.Enabled }
	if scopes, err = scopesOf(ctx, c); err != nil || slices.ContainsFunc(scopes, enabled) {
		t.Errorf("a scope switched off = %+v, %v", scopes, err)
	}
	// set while it is off, a scope stays off: only one that is made is switched on
	if err := setScope(ctx, c, &rangeOnly); err != nil {
		t.Fatal(err)
	}
	if scopes, err = scopesOf(ctx, c); err != nil || slices.ContainsFunc(scopes, enabled) {
		t.Errorf("a scope that is off, set again = %+v, %v: the server now switches it on, which dhcp_scope_set does not expect", scopes, err)
	}
	if _, err := c.EnableDHCPScope(ctx, technitium.EnableDHCPScopeOptions{Name: scope}); err != nil {
		t.Fatal(err)
	}
	if scopes, err = scopesOf(ctx, c); err != nil || !slices.ContainsFunc(scopes, enabled) {
		t.Errorf("a scope switched back on = %+v, %v", scopes, err)
	}
	if err := setScope(ctx, c, &technitium.ScopeChange{Name: scope, StartingAddress: want.StartingAddress, EndingAddress: want.EndingAddress, SubnetMask: pool.Mask, LeaseTime: 36*time.Hour + 30*time.Minute, DNSUpdates: new(false), UseThisDNSServer: new(true), AllowOnlyReservedLeases: new(true)}); err != nil {
		t.Fatal(err)
	}
	if got, err = testenv.Scope(ctx, c, scope); err != nil || got.LeaseTimeDays != 1 || got.LeaseTimeHours != 12 || got.LeaseTimeMinutes != 30 || got.DnsUpdates || !got.UseThisDnsServer || !got.AllowOnlyReservedLeases || got.DomainName != domain {
		t.Errorf("after its lease time and three switches were set = %+v, %v", got, err)
	}
	if err := setScope(ctx, c, &technitium.ScopeChange{Name: scope, StartingAddress: want.StartingAddress, EndingAddress: want.EndingAddress, SubnetMask: pool.Mask, LeaseTime: 24 * time.Hour, DNSUpdates: new(true), UseThisDNSServer: new(false), AllowOnlyReservedLeases: new(false), DNSServers: want.DNSServers}); err != nil {
		t.Fatal(err)
	}
	if got, err = testenv.Scope(ctx, c, scope); err != nil || got.LeaseTimeDays != 1 || got.LeaseTimeHours != 0 || !got.DnsUpdates || got.UseThisDnsServer || got.AllowOnlyReservedLeases || len(got.DnsServers) != 2 {
		t.Errorf("after they were set back = %+v, %v", got, err)
	}
	if err := setScope(ctx, c, &technitium.ScopeChange{Name: "sdk-dhcp-over", StartingAddress: pool.At(10), EndingAddress: pool.At(20), SubnetMask: pool.Mask}); err == nil || !strings.Contains(err.Error(), "overlapping") {
		_ = testenv.DeleteScope(ctx, c, "sdk-dhcp-over")
		t.Errorf("a scope over another's range = %v, want it refused", err)
	}

	// a reservation with a host name is recorded at once, in a zone the
	// server makes for the scope's domain, and is no lease until it is taken
	zones, err := testenv.Zones(ctx, c)
	if err != nil || slices.ContainsFunc(zones, func(z technitium.ZoneInfo) bool { return z.Name == domain }) {
		t.Fatalf("%s is there before anything was leased: %v", domain, err)
	}
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HostName: "printer", HardwareAddress: strings.ToLower(strings.ReplaceAll(printer, "-", ":")), Address: pool.At(40), Comments: "the printer"})
	if r := reserved()[printer]; r != (technitium.GetDHCPScopeAnswerReservedLeases{HostName: "printer", HardwareAddress: printer, Address: pool.At(40), Comments: "the printer"}) {
		t.Errorf("the reservation = %+v, want the hardware address as the server writes one", r)
	}
	if zones, err = testenv.Zones(ctx, c); err != nil || !slices.ContainsFunc(zones, func(z technitium.ZoneInfo) bool { return z.Name == domain && z.Type == technitium.ZonePrimary }) {
		t.Errorf("a reservation with a host name did not make %s: %v: the server no longer makes the zone itself", domain, err)
	}
	has("a reservation nobody holds", true, both("printer", pool.At(40))...)
	if len(leases()) != 0 {
		t.Errorf("a reservation nobody holds is a lease: %+v", leases())
	}
	read, err := testenv.RecordsAt(ctx, c, "printer."+domain, domain, false)
	if err != nil || len(read) != 1 || read[0].Comments != "Via '"+scope+"' DHCP scope" {
		t.Errorf("the record a reservation made = %+v, %v, want its comment naming the scope: audit_dhcp tells the server's records by it", read, err)
	}

	// leases: a machine with a name, one with none, and the one reserved for
	lease(laptop, "laptop")
	lease(outside, "")
	lease(printer, "it-says-otherwise")
	held := leases()
	if l := held[laptop]; l.Type != "Dynamic" || l.HostName != "laptop."+domain || l.ClientIdentifier == "" || !inPool(t, pool.First, pool.Last, l.Address) {
		t.Errorf("the laptop's lease = %+v", l)
	}
	if obtained, expires := held[laptop].LeaseObtained, held[laptop].LeaseExpires; obtained.IsZero() || expires.Sub(obtained.Time).Hours() < 23 || expires.Sub(obtained.Time).Hours() > 25 {
		t.Errorf("a day's lease runs from %v to %v", obtained, expires)
	}
	if l := held[outside]; l.Type != "Dynamic" || l.HostName != "" {
		t.Errorf("the lease of a machine that gave no name = %+v", l)
	}
	if l := held[printer]; l.Type != "Reserved" || l.Address != pool.At(40) || l.HostName != "printer."+domain {
		t.Errorf("the printer's lease = %+v, want the address and the name reserved for it", l)
	}
	has("a lease with a name", true, both("laptop", held[laptop].Address)...)

	// a reservation's name is written over a record already there; a lease's is not
	for _, name := range []string{"taken", "phone"} {
		if err := testenv.AddRecord(ctx, c, technitium.NewRecord{Zone: domain, Name: name + "." + domain, Type: "A", Comments: "by hand", Data: technitium.RData{"ipAddress": "10.9.9.9"}}); err != nil {
			t.Fatal(err)
		}
	}
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HostName: "taken", HardwareAddress: taken, Address: pool.At(42)})
	lease(phone, "phone")
	has("a reservation named as a record made by hand", true, both("taken", pool.At(42))...)
	has("a reservation named as a record made by hand", false, "taken."+domain+"=10.9.9.9")
	has("a lease named as a record made by hand", true, "phone."+domain+"=10.9.9.9")
	has("a lease named as a record made by hand", false, both("phone", leases()[phone].Address)...)
	if l := leases()[phone]; l.HostName != "phone."+domain {
		t.Errorf("the phone's lease = %+v, want the name it gave though the record at it is another's", l)
	}

	// a lease made a reservation keeps the address it has, and the scope keeps it for the machine; made ordinary again, the reservation is gone and the lease runs out as any other
	phoneAt := leases()[phone].Address
	reservedFor := func(hardwareAddress string) bool {
		t.Helper()
		details, readErr := testenv.Scope(ctx, c, scope)
		if readErr != nil {
			t.Fatal(readErr)
		}

		return slices.ContainsFunc(details.ReservedLeases, func(r technitium.GetDHCPScopeAnswerReservedLeases) bool { return r.HardwareAddress == hardwareAddress })
	}
	if leases()[phone].Type != "Dynamic" || reservedFor(phone) {
		t.Errorf("the phone's lease before it was reserved = %+v", leases()[phone])
	}
	if err := reserveLease(ctx, c, scope, phone, "", true); err != nil {
		t.Fatalf("ConvertToReservedLease = %v", err)
	}
	if l := leases()[phone]; l.Type != "Reserved" || l.Address != phoneAt || !reservedFor(phone) {
		t.Errorf("the phone's lease, reserved = %+v with a reservation %v", l, reservedFor(phone))
	}
	if err := reserveLease(ctx, c, scope, phone, "", false); err != nil {
		t.Fatalf("ConvertToDynamicLease = %v", err)
	}
	if l := leases()[phone]; l.Type != "Dynamic" || l.Address != phoneAt || reservedFor(phone) {
		t.Errorf("the phone's lease, made ordinary again = %+v with a reservation %v", l, reservedFor(phone))
	}
	// the same by the identifier the phone sent, which is what the scope knows its lease by
	phoneID := leases()[phone].ClientIdentifier
	if err := reserveLease(ctx, c, scope, "", phoneID, true); err != nil {
		t.Fatalf("ConvertToReservedLease by %q = %v", phoneID, err)
	}
	if l := leases()[phone]; l.Type != "Reserved" || !reservedFor(phone) {
		t.Errorf("the phone's lease, reserved by its identifier = %+v", l)
	}
	if err := reserveLease(ctx, c, scope, "", phoneID, false); err != nil {
		t.Fatalf("ConvertToDynamicLease by its identifier = %v", err)
	}
	if l := leases()[phone]; l.Type != "Dynamic" || reservedFor(phone) {
		t.Errorf("the phone's lease, made ordinary by its identifier = %+v", l)
	}
	if err := reserveLease(ctx, c, scope, absent, "", true); err == nil {
		t.Error("a lease nobody holds was reserved")
	}
	if err := reserveLease(ctx, c, "sdk-nope", phone, "", false); err == nil {
		t.Error("a lease was made ordinary in a scope that is not there")
	}

	// what the server takes and what it refuses
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HardwareAddress: outside, Address: "10.1.1.1"})
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HardwareAddress: twin, Address: pool.At(40)})
	if r := reserved(); r[outside].Address != "10.1.1.1" || r[twin].Address != pool.At(40) || r[printer].Address != pool.At(40) {
		t.Errorf("the server no longer takes a reservation outside its scope's network, or for an address reserved already, which dhcp_reservation_set refuses for it: %+v", r)
	}
	for what, refused := range map[string]struct {
		err  error
		with string
	}{
		"a second reservation for one machine":    {testenv.Reserve(ctx, c, scope, technitium.GetDHCPScopeAnswerReservedLeases{HardwareAddress: printer, Address: pool.At(45)}), "already exists"},
		"a hardware address that is none":         {testenv.Reserve(ctx, c, scope, technitium.GetDHCPScopeAnswerReservedLeases{HardwareAddress: "nonsense", Address: pool.At(46)}), "not in a correct format"},
		"a reservation in no scope":               {testenv.Reserve(ctx, c, "sdk-nope", technitium.GetDHCPScopeAnswerReservedLeases{HardwareAddress: absent, Address: pool.At(46)}), "No such scope exists"},
		"removing a reservation that is not":      {removeReservation(ctx, c, scope, "02-42-AC-00-DD-77"), "No such reserved lease"},
		"removing a lease that is not":            {removeLease(ctx, c, scope, "02-42-AC-00-DD-77", ""), "No lease was found"},
		"reading a scope that is not":             {func() error { _, err := testenv.Scope(ctx, c, "sdk-nope"); return err }(), "was not found"},
		"removing a lease in a scope that is not": {removeLease(ctx, c, "sdk-nope", laptop, ""), ""},
	} {
		if refused.err == nil || !strings.Contains(refused.err.Error(), refused.with) {
			t.Errorf("%s = %v, want it refused with %q", what, refused.err, refused.with)
		}
	}

	// a reservation removed takes its records with it, whether or not a machine holds the lease, and the lease stays
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HostName: "absent", HardwareAddress: absent, Address: pool.At(41)})
	reserve(technitium.GetDHCPScopeAnswerReservedLeases{HostName: "pinned", HardwareAddress: pinned, Address: pool.At(43)})
	lease(pinned, "pinned")
	has("two more reservations", true, slices.Concat(both("absent", pool.At(41)), both("pinned", pool.At(43)))...)
	for _, machine := range []string{absent, pinned} {
		if err := removeReservation(ctx, c, scope, machine); err != nil {
			t.Fatal(err)
		}
	}
	has("their reservations removed", false, slices.Concat(both("absent", pool.At(41)), both("pinned", pool.At(43)))...)
	if r := reserved(); r[absent].Address != "" || r[pinned].Address != "" {
		t.Errorf("the reservations are still there: %+v", r)
	}
	if l := leases()[pinned]; l.Address != pool.At(43) || l.Type != "Reserved" {
		t.Errorf("the lease held under a reservation that was removed = %+v: it was left as it stood, still called Reserved, when this was written", l)
	}

	// a lease removed takes its records, and a reserved one its reservation
	if err := removeLease(ctx, c, scope, laptop, ""); err != nil {
		t.Fatal(err)
	}
	if err := removeLease(ctx, c, scope, strings.ToLower(strings.ReplaceAll(printer, "-", ":")), ""); err != nil {
		t.Fatal(err)
	}
	has("the laptop's and the printer's leases removed", false, slices.Concat(both("laptop", held[laptop].Address), both("printer", pool.At(40)))...)
	if now := leases(); now[laptop].Address != "" || now[printer].Address != "" || now[phone].Address == "" {
		t.Errorf("the leases after two were removed = %+v", now)
	}
	if r := reserved(); r[printer].Address != "" || r[twin].Address != pool.At(40) {
		t.Errorf("the reservations after the printer's lease was removed = %+v: a reserved lease no longer takes its reservation with it, which dhcp_lease_delete says it does", r)
	}
	// and the phone's by its identifier
	if err := removeLease(ctx, c, scope, "", phoneID); err != nil {
		t.Fatalf("RemoveDHCPLease by its identifier = %v", err)
	}
	if now := leases(); now[phone].Address != "" {
		t.Errorf("the phone's lease after it was removed by its identifier = %+v", now[phone])
	}

	// a scope deleted takes its leases, and leaves the records of its reservations behind
	if err := testenv.DeleteScope(ctx, c, scope); err != nil {
		t.Fatal(err)
	}
	if now, err := leasesOf(ctx, c); err != nil || slices.ContainsFunc(now, func(l technitium.ListDHCPLeasesAnswerLeases) bool { return l.Scope == scope }) {
		t.Errorf("the leases of a scope that was deleted = %+v, %v", now, err)
	}
	has("the scope deleted", true, both("taken", pool.At(42))...)
	if err := testenv.DeleteScope(ctx, c, scope); err != nil {
		t.Errorf("deleting a scope that is not there = %v: the server said nothing of it when this was written", err)
	}
}

// reverseOf is the name an address's PTR is at.
func reverseOf(t *testing.T, address string) string {
	t.Helper()

	b := netip.MustParseAddr(address).As4()
	parts := make([]string, 0, 4)
	for i := 3; i >= 0; i-- {
		parts = append(parts, strconv.Itoa(int(b[i])))
	}

	return strings.Join(parts, ".") + ".in-addr.arpa"
}

// inPool reports whether an address is one of a range's.
func inPool(t *testing.T, first, last netip.Addr, address string) bool {
	t.Helper()

	addr, err := netip.ParseAddr(address)

	return err == nil && addr.Compare(first) >= 0 && addr.Compare(last) <= 0
}
