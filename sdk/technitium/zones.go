package technitium

import (
	"errors"
	"strings"
)

// This file is written by hand, beside the generated ones: the zone types, and small readings of a zone as the server lists it.

// The zone types the server hosts.
const (
	ZonePrimary            = "Primary"
	ZoneSecondary          = "Secondary"
	ZoneStub               = "Stub"
	ZoneForwarder          = "Forwarder"
	ZoneSecondaryForwarder = "SecondaryForwarder"
	ZoneCatalog            = "Catalog"
	ZoneSecondaryCatalog   = "SecondaryCatalog"
)

// ZoneTypes are every type a zone can be, as the API spells them.
var ZoneTypes = []string{ZonePrimary, ZoneSecondary, ZoneStub, ZoneForwarder, ZoneSecondaryForwarder, ZoneCatalog, ZoneSecondaryCatalog}

// Signed reports whether the zone is DNSSEC signed.
func (z *ZoneInfo) Signed() bool {
	return z.DnssecStatus != "" && z.DnssecStatus != "Unsigned"
}

// The ways a zone's options say who may do something with it. Each of a zone's three policies - who may transfer it, who is told when it
// changes, who may update it - takes its own set of these.
const (
	// PolicyDeny is nobody, and PolicyAllow anybody
	PolicyDeny  = "Deny"
	PolicyAllow = "Allow"
	// NotifyNone is a zone telling nobody when it changes
	NotifyNone = "None"
)

// UpdatePolicy is one key a dynamic update may be signed with, and what an update signed with it may change: Domain is the name, or
// *.example.com for every name under one, and AllowedTypes the record types, ANY for all.
type UpdatePolicy = GetZoneOptionsAnswerUpdateSecurityPolicies

// NewZone is a zone to create.
type NewZone struct {
	// Name is the zone's domain name; an IP address or a network in CIDR form makes the reverse zone for it
	Name string
	// Type is one of ZoneTypes
	Type string
	// PrimaryNameServerAddresses are where a secondary or a stub zone transfers from
	PrimaryNameServerAddresses []string
	// Forwarder is, for a Forwarder zone, the address of the name server queries for names in the zone are sent on to
	Forwarder string
	// Catalog is the catalog zone to make the new zone a member of: every server holding that catalog as a secondary then makes itself a
	// secondary of the new zone, which is how a cluster's nodes come to share one
	Catalog string
	// SerialByDate has a zone of the server's own number its changes by the day, 2026101001, where the default counts up from 1
	SerialByDate bool

	// TransferProtocol is what a copy transfers over - Tcp, Tls or Quic - and TSIGKeyName the key it signs its transfers with, by name
	TransferProtocol, TSIGKeyName string
	// ValidateZone has a Secondary check each transfer against the zone's ZONEMD record, and switch itself off when one does not match
	ValidateZone bool

	// EmptyForwarder makes a Forwarder zone with no record in it, where the default makes it with the one that sends its names on
	EmptyForwarder bool
	// ForwarderProtocol is how a Forwarder zone's name server is asked - Udp, Tcp, Tls, Https or Quic - DNSSECValidation whether its answers
	// are validated, and Proxy what it is reached through
	ForwarderProtocol string
	DNSSECValidation  bool
	Proxy             *Proxy
}

// Proxy is what a forwarder is reached through.
type Proxy struct {
	// Type is NoProxy, DefaultProxy (the server's own, from its settings), Http or Socks5
	Type     string
	Address  string
	Port     int
	Username string
	// Password is sent and never shown
	Password string
}

// Options are the zone as CreateZone takes it.
func (z NewZone) Options() (CreateZoneOptions, error) {
	if z.Name == "" || z.Type == "" {
		return CreateZoneOptions{}, errors.New("zones/create: a zone needs a name and a type")
	}
	out := CreateZoneOptions{Zone: z.Name, Type: z.Type, PrimaryNameServerAddresses: strings.Join(z.PrimaryNameServerAddresses, ","), Catalog: z.Catalog, Forwarder: z.Forwarder, ZoneTransferProtocol: z.TransferProtocol, TsigKeyName: z.TSIGKeyName, Protocol: z.ForwarderProtocol}
	for _, on := range []struct {
		set  bool
		into **bool
	}{{z.SerialByDate, &out.UseSoaSerialDateScheme}, {z.ValidateZone, &out.ValidateZone}, {z.DNSSECValidation, &out.DnssecValidation}} {
		if on.set {
			*on.into = new(true)
		}
	}
	if z.EmptyForwarder {
		out.InitializeForwarder = new(false)
	}
	if p := z.Proxy; p != nil {
		out.ProxyType, out.ProxyAddress, out.ProxyUsername, out.ProxyPassword = p.Type, p.Address, p.Username, p.Password
		if p.Port > 0 {
			out.ProxyPort = new(p.Port)
		}
	}

	return out, nil
}

// ZoneChange is what to set of a zone's options: whatever is left as it is here stays as it is on the server.
type ZoneChange struct {
	// Disabled switches the zone off, or back on
	Disabled *bool
	// Catalog makes the zone a member of a catalog zone, and "" takes it out of the one it is in
	Catalog *string

	// QueryAccess, ZoneTransfer, Notify and Update are the policies, as the zone's options name them; "" leaves one as it is. A name the server
	// does not know it passes over without a word, so what was set is only known by reading the options back
	QueryAccess, ZoneTransfer, Notify, Update string
	// the lists a policy by list reads: nil leaves one as it is, and an empty one clears it
	QueryAccessNetworks, ZoneTransferNetworks, NotifyNameServers, UpdateNetworks []string

	// ZoneTransferTSIGKeyNames are the keys a transfer of the zone may be signed with, by name; nil leaves them and an empty list clears them
	ZoneTransferTSIGKeyNames []string
	// UpdatePolicies are the keys a dynamic update must be signed with and what each may change; nil leaves them and an empty list clears them
	UpdatePolicies []UpdatePolicy
	// NotifySecondaryCatalogsNameServers are the addresses a catalog zone tells of a change to itself, under the notify policy for that
	NotifySecondaryCatalogsNameServers []string

	// a copy's: where its primary is (nil leaves it, and an empty list has the server find the primary by resolving the zone's own records),
	// what it transfers over - Tcp, Tls or Quic - and the key it signs its transfers with, where nil leaves the key and "" takes it off
	PrimaryNameServerAddresses     []string
	PrimaryZoneTransferProtocol    string
	PrimaryZoneTransferTSIGKeyName *string
	// ValidateZone has a Secondary check each transfer against the zone's ZONEMD record
	ValidateZone *bool

	// a member of a catalog keeping its own setting where the catalog has one for all its members
	OverrideCatalogQueryAccess, OverrideCatalogZoneTransfer, OverrideCatalogNotify *bool
}

// Options are the change as SetZoneOptions takes it.
func (c ZoneChange) Options(zone string) (SetZoneOptionsOptions, error) {
	if zone == "" {
		return SetZoneOptionsOptions{}, errors.New("zones/options/set: which zone")
	}
	out := SetZoneOptionsOptions{Zone: zone, Disabled: c.Disabled, Catalog: c.Catalog, PrimaryZoneTransferTsigKeyName: c.PrimaryZoneTransferTSIGKeyName, QueryAccess: c.QueryAccess, ZoneTransfer: c.ZoneTransfer, Notify: c.Notify, Update: c.Update, PrimaryZoneTransferProtocol: c.PrimaryZoneTransferProtocol, ValidateZone: c.ValidateZone, OverrideCatalogQueryAccess: c.OverrideCatalogQueryAccess, OverrideCatalogZoneTransfer: c.OverrideCatalogZoneTransfer, OverrideCatalogNotify: c.OverrideCatalogNotify}
	out.QueryAccessNetworkACL, out.ZoneTransferNetworkACL, out.NotifyNameServers, out.UpdateNetworkACL = joined(c.QueryAccessNetworks), joined(c.ZoneTransferNetworks), joined(c.NotifyNameServers), joined(c.UpdateNetworks)
	out.ZoneTransferTsigKeyNames, out.NotifySecondaryCatalogsNameServers, out.PrimaryNameServerAddresses = joined(c.ZoneTransferTSIGKeyNames), joined(c.NotifySecondaryCatalogsNameServers), joined(c.PrimaryNameServerAddresses)
	if c.UpdatePolicies != nil {
		// a table with a bar between every cell, and between every row
		cells := make([]string, 0, 3*len(c.UpdatePolicies))
		for _, policy := range c.UpdatePolicies {
			if policy.TsigKeyName == "" || policy.Domain == "" || len(policy.AllowedTypes) == 0 || strings.Contains(policy.TsigKeyName+policy.Domain+strings.Join(policy.AllowedTypes, ""), "|") {
				return SetZoneOptionsOptions{}, errors.New("zones/options/set: an update policy names a key, the name it may change and the record types it may change there")
			}
			cells = append(cells, policy.TsigKeyName, policy.Domain, strings.Join(policy.AllowedTypes, ","))
		}
		out.UpdateSecurityPolicies = new(strings.Join(cells, "|"))
	}
	if out == (SetZoneOptionsOptions{Zone: zone}) {
		return SetZoneOptionsOptions{}, errors.New("zones/options/set: which option: nothing was given to set")
	}

	return out, nil
}

// ImportOptions are a zone file to add to a zone as ImportZone takes it. keep leaves a name's records of a type as they are where the file
// has records for them too, where the default is the file's replacing them; replace deletes every record the zone has before the file's are
// added; serial takes the SOA serial the file gives, which when lower than the zone's own stops its copies from following it.
func ImportOptions(zone, zoneFile string, keep, replace, serial bool) (ImportZoneOptions, error) {
	if zone == "" || strings.TrimSpace(zoneFile) == "" {
		return ImportZoneOptions{}, errors.New("zones/import: which zone, and the records to add to it")
	}
	out := ImportZoneOptions{Zone: zone, Records: zoneFile}
	if keep {
		out.Overwrite = new(false)
	}
	if replace {
		out.OverwriteZone = new(true)
	}
	if serial {
		out.OverwriteSoaSerial = new(true)
	}

	return out, nil
}
