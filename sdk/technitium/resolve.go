package technitium

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// This file is written by hand, beside the generated ones: a question for a server to put to a name server, and readings of the answer.

// Who a server can be asked to put a query to.
const (
	// ResolveThisServer asks the server itself, as a client of it would: its own zones first, then its cache, its forwarders or recursion, with its
	// block lists applied
	ResolveThisServer = "this-server"
	// ResolveRecursively has the server resolve from the root, past its own zones, cache, forwarders and block lists
	ResolveRecursively = "recursive-resolver"
)

// ResolveQuery is a question for a server to put to a name server.
type ResolveQuery struct {
	// Via is who answers: ResolveThisServer, ResolveRecursively, or the address of any name server, which the server asks from where it is
	Via string
	// Name and Type are the question: emby.example.com, A
	Name, Type string
	// Protocol is Udp (the default), Tcp, Tls, Https or Quic
	Protocol string
	// DNSSEC asks for validation
	DNSSEC bool
	// ClientSubnet is a network the question is asked as if from, 203.0.113.0/24 say: what a name server that answers by where the asker is would
	// tell a client there
	ClientSubnet string
}

// Options are the question as ResolveQuery asks it: of the server itself unless another is named, for an A record unless another type is.
func (q ResolveQuery) Options() ResolveQueryOptions {
	out := ResolveQueryOptions{Domain: q.Name, Server: cmp.Or(q.Via, ResolveThisServer), Type: cmp.Or(q.Type, "A"), Protocol: q.Protocol, EDnsClientSubnet: q.ClientSubnet}
	if q.DNSSEC {
		out.Dnssec = new(true)
	}

	return out
}

// ImportOptions are the question asked as Options asks it, with the records of the answer written into a zone of the server's own: the closest
// primary or forwarder zone it holds for the name, or a new primary zone made for it. It is asked from the root unless another is named.
func (q ResolveQuery) ImportOptions() ResolveQueryOptions {
	asked := q
	asked.Via = cmp.Or(q.Via, ResolveRecursively)
	out := asked.Options()
	out.Import = new(true)

	return out
}

// Meta is who answered and how long it took, empty when the answer does not say.
func (d *DnsDatagram) Meta() DnsDatagramMetadata {
	if d == nil || d.Metadata == nil {
		return DnsDatagramMetadata{}
	}

	return *d.Metadata
}

// Block is why a name server refused a name, as its answer says: a Technitium server says which of its lists the name is on.
type Block struct {
	// Source is where the entry is: BlockedZone for the server's own list of blocked names, BlockList for a list it fetches, and for anything else -
	// an app's - the server's own word
	Source string
	// List is the address of the list the entry is on, for a fetched one
	List string
	// Entry is the name that is blocked: the name asked for, or one above it
	Entry string
	// Text is the whole of what the server said
	Text string
}

// Where a blocked name's entry is.
const (
	BlockedZone = "blocked-zone"
	BlockList   = "block-list-zone"
)

// Blocked is why the name server blocked the name, nil for an answer that does not say it was blocked.
func (d *DnsDatagram) Blocked() *Block {
	if d == nil || d.EDNS == nil {
		return nil
	}
	for _, option := range d.EDNS.Options {
		if option.Code != "EXTENDED_DNS_ERROR" || option.Data == nil || option.Data.InfoCode != "Blocked" {
			continue
		}
		block := &Block{Text: option.Data.ExtraText}
		// source=block-list-zone; blockListUrl=https://example.com/list.txt; domain=ads.example.com
		for part := range strings.SplitSeq(option.Data.ExtraText, ";") {
			key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch key {
			case "source":
				block.Source = value
			case "blockListUrl":
				block.List = value
			case "domain":
				block.Entry = value
			default:
			}
		}

		return block
	}

	return nil
}

// Seconds is the record's TTL in seconds: the server writes it with its length in words, 3600 (1h).
func (r *DnsResourceRecord) Seconds() int {
	digits, _, _ := strings.Cut(strings.TrimSpace(r.TTL), " ")
	n, _ := strconv.Atoi(digits)

	return n
}

// Data is the record's data by field. It is laid out as a DNS message's is, which is not how a zone's record carries the same data: IPAddress where a
// zone's record has ipAddress, Domain for a CNAME's target.
func (r *DnsResourceRecord) Data() RData {
	if data, ok := r.RDATA.(map[string]any); ok {
		return data
	}

	return RData{}
}

// resolvedFields are the fields that make up an answer record's value, by type, in the order a zone file writes them.
var resolvedFields = map[string][]string{
	"A":     {"IPAddress"},
	"AAAA":  {"IPAddress"},
	"NS":    {"NameServer"},
	"CNAME": {"Domain"},
	"PTR":   {"Domain"},
	"DNAME": {"Domain"},
	"MX":    {"Preference", "Exchange"},
	"TXT":   {"Text"},
	"SRV":   {"Priority", "Weight", "Port", "Target"},
	"SOA":   {"PrimaryNameServer", "ResponsiblePerson", "Serial", "Refresh", "Retry", "Expire", "Minimum"},
	"CAA":   {"Flags", "Tag", "Value"},
}

// resolvedTarget is the field holding the name an answer record points at.
var resolvedTarget = map[string]string{"NS": "NameServer", "CNAME": "Domain", "PTR": "Domain", "DNAME": "Domain", "MX": "Exchange", "SRV": "Target"}

// Value is the record's data on one line, as a zone file would write it; a type with no layout here is written as its fields by name.
func (r *DnsResourceRecord) Value() string {
	data := r.Data()
	fields, ok := resolvedFields[r.Type]
	if !ok {
		parts := make([]string, 0, len(data))
		for _, name := range slices.Sorted(maps.Keys(data)) {
			parts = append(parts, fmt.Sprintf("%s=%v", name, data[name]))
		}

		return strings.Join(parts, " ")
	}

	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		text := data.field(f)
		// an SOA's times come with their length in words: 900 (15m)
		if r.Type == "SOA" && strings.Contains(text, " (") {
			text, _, _ = strings.Cut(text, " ")
		}
		parts = append(parts, text)
	}

	return strings.Join(parts, " ")
}

// Target is the domain name the record points at, "" for a type that points at none.
func (r *DnsResourceRecord) Target() string { return r.Data().field(resolvedTarget[r.Type]) }

// Address is the address of an A or an AAAA record.
func (r *DnsResourceRecord) Address() (netip.Addr, bool) {
	if r.Type != "A" && r.Type != "AAAA" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(r.Data().field("IPAddress"))

	return addr, err == nil
}
