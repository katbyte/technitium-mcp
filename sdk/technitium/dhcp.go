package technitium

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// This file is written by hand, beside the generated ones: a DHCP scope as the server takes it, its lists in one value and its tables of rows.

// ScopeChange is a scope made or changed: its range always, and what else is given. What is left nil is left as it is.
type ScopeChange struct {
	Name            string
	StartingAddress string
	EndingAddress   string
	SubnetMask      string
	// NewName renames the scope
	NewName string

	DomainName                                            string
	DNSUpdates, UseThisDNSServer, AllowOnlyReservedLeases *bool
	RouterAddress                                         string
	DNSServers                                            []string

	// LeaseTime is how long a lease lasts, to the minute
	LeaseTime time.Duration

	// Exclusions are ranges of the scope not leased, each its first and last address
	Exclusions [][2]string

	OfferDelayTime, PingCheckTimeout, PingCheckRetries, DNSTTL                                                        *int
	PingCheckEnabled, DNSOverwriteForDynamicLease, BlockLocallyAdministeredMACAddresses, IgnoreClientIdentifierOption *bool
	ServerAddress, ServerHostName, BootFileName                                                                       *string

	DomainSearchList, WINSServers, NTPServers, NTPServerDomainNames, CAPWAPAddresses, TFTPServerAddresses []string

	StaticRoutes   []GetDHCPScopeAnswerStaticRoutes
	VendorInfo     []GetDHCPScopeAnswerVendorInfo
	GenericOptions []GetDHCPScopeAnswerGenericOptions
	ReservedLeases []GetDHCPScopeAnswerReservedLeases
}

// Options are the scope as the server takes it. An empty list or table, or "" for a text held by pointer, takes what the scope has off.
func (s *ScopeChange) Options() (SetDHCPScopeOptions, error) {
	const path = "dhcp/scopes/set"
	if s.Name == "" || s.StartingAddress == "" || s.EndingAddress == "" || s.SubnetMask == "" {
		return SetDHCPScopeOptions{}, errors.New(path + ": a scope needs a name, the first and last address of its range, and a subnet mask")
	}
	out := SetDHCPScopeOptions{Name: s.Name, StartingAddress: s.StartingAddress, EndingAddress: s.EndingAddress, SubnetMask: s.SubnetMask, NewName: s.NewName, DomainName: given(s.DomainName), RouterAddress: given(s.RouterAddress)}
	out.ServerAddress, out.ServerHostName, out.BootFileName = s.ServerAddress, s.ServerHostName, s.BootFileName
	out.DnsUpdates, out.UseThisDnsServer, out.AllowOnlyReservedLeases = s.DNSUpdates, s.UseThisDNSServer, s.AllowOnlyReservedLeases
	out.OfferDelayTime, out.PingCheckTimeout, out.PingCheckRetries, out.DnsTtl = s.OfferDelayTime, s.PingCheckTimeout, s.PingCheckRetries, s.DNSTTL
	out.PingCheckEnabled, out.DnsOverwriteForDynamicLease, out.BlockLocallyAdministeredMacAddresses, out.IgnoreClientIdentifierOption = s.PingCheckEnabled, s.DNSOverwriteForDynamicLease, s.BlockLocallyAdministeredMACAddresses, s.IgnoreClientIdentifierOption
	out.DnsServers, out.DomainSearchList, out.WinsServers, out.NtpServers = joined(s.DNSServers), joined(s.DomainSearchList), joined(s.WINSServers), joined(s.NTPServers)
	out.NtpServerDomainNames, out.CapwapAcIpAddresses, out.TftpServerAddresses = joined(s.NTPServerDomainNames), joined(s.CAPWAPAddresses), joined(s.TFTPServerAddresses)
	if minutes := int(s.LeaseTime.Minutes()); minutes > 0 {
		out.LeaseTimeDays, out.LeaseTimeHours, out.LeaseTimeMinutes = new(minutes/(24*60)), new(minutes/60%24), new(minutes%60)
	}

	type table struct {
		cells []string
		given bool
		into  **string
		what  string
	}
	tables := []table{{given: s.Exclusions != nil, into: &out.Exclusions, what: "the exclusions"}, {given: s.StaticRoutes != nil, into: &out.StaticRoutes, what: "the static routes"}, {given: s.VendorInfo != nil, into: &out.VendorInfo, what: "the vendor information"}, {given: s.GenericOptions != nil, into: &out.GenericOptions, what: "the options of one's own"}, {given: s.ReservedLeases != nil, into: &out.ReservedLeases, what: "the reservations"}}
	for _, e := range s.Exclusions {
		tables[0].cells = append(tables[0].cells, e[0], e[1])
	}
	for _, r := range s.StaticRoutes {
		tables[1].cells = append(tables[1].cells, r.Destination, r.SubnetMask, r.Router)
	}
	for _, v := range s.VendorInfo {
		tables[2].cells = append(tables[2].cells, v.Identifier, v.Information)
	}
	for _, o := range s.GenericOptions {
		tables[3].cells = append(tables[3].cells, strconv.Itoa(o.Code), o.Value)
	}
	for _, r := range s.ReservedLeases {
		tables[4].cells = append(tables[4].cells, r.HostName, r.HardwareAddress, r.Address, r.Comments)
	}
	for _, t := range tables {
		switch {
		case !t.given:
			continue
		case strings.Contains(strings.Join(t.cells, ""), "|"):
			return out, errors.New(path + ": " + t.what + " are sent as a table with a | between its cells, and a value among them holds one")
		}
		*t.into = new(strings.Join(t.cells, "|"))
	}

	return out, nil
}

// ReservationOptions are an address kept for one machine in a scope, by its hardware address.
func ReservationOptions(scope string, r GetDHCPScopeAnswerReservedLeases) (AddReservedLeaseOptions, error) {
	if scope == "" || r.HardwareAddress == "" || r.Address == "" {
		return AddReservedLeaseOptions{}, errors.New("dhcp/scopes/addReservedLease: a reservation needs its scope, a hardware address and the address kept for it")
	}

	return AddReservedLeaseOptions{Name: scope, HardwareAddress: r.HardwareAddress, IpAddress: r.Address, HostName: r.HostName, Comments: r.Comments}, nil
}
