package testenv

import (
	"context"
	"strings"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// The calls both live suites make of a server to set it up and look at it, where a test is about something else.

// CreateZone makes a zone.
func CreateZone(ctx context.Context, c *technitium.Client, zone technitium.NewZone) error {
	options, err := zone.Options()
	if err != nil {
		return err
	}
	_, err = c.CreateZone(ctx, options)

	return err
}

// DeleteZone deletes a zone.
func DeleteZone(ctx context.Context, c *technitium.Client, zone string) error {
	_, err := c.DeleteZone(ctx, technitium.DeleteZoneOptions{Zone: zone})

	return err
}

// AddRecord adds a record.
func AddRecord(ctx context.Context, c *technitium.Client, record technitium.NewRecord) error {
	options, err := record.Options()
	if err != nil {
		return err
	}
	_, err = c.AddRecord(ctx, options)

	return err
}

// Zones are the zones a server holds.
func Zones(ctx context.Context, c *technitium.Client) ([]technitium.ZoneInfo, error) {
	listed, err := client.Record(c.ListZones(ctx))

	return listed.Zones, err
}

// RecordsAt are the records at a name in a zone, and with whole every record of the zone.
func RecordsAt(ctx context.Context, c *technitium.Client, name, zone string, whole bool) ([]technitium.Record, error) {
	got, err := client.Record(c.GetRecords(ctx, technitium.GetRecordsOptions{Domain: name, Zone: zone, ListZone: new(whole)}))

	return got.Records, err
}

// Settings are a server's settings.
func Settings(ctx context.Context, c *technitium.Client) (technitium.DnsSettings, error) {
	return client.Record(c.GetDNSSettings(ctx))
}

// Download is what a call that answers with a file gives back.
type Download interface {
	Bytes(limit int64) ([]byte, error)
}

// File is a file a call answered with, read whole: a call the server refused is the refusal, which it sends in the file's place.
func File(answer Download, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}

	return answer.Bytes(1 << 30)
}

// ZoneOptions are a zone's options.
func ZoneOptions(ctx context.Context, c *technitium.Client, zone string) (technitium.GetZoneOptionsAnswer, error) {
	return client.Record(c.GetZoneOptions(ctx, technitium.GetZoneOptionsOptions{Zone: zone, IncludeAvailableCatalogZoneNames: new(true), IncludeAvailableTsigKeyNames: new(true)}))
}

// Blocked are the names on a server's blocked list, and with allowed on its allowed list.
func Blocked(ctx context.Context, c *technitium.Client, allowed bool) ([]string, error) {
	var text []byte
	var err error
	if allowed {
		text, err = File(c.ExportAllowedZones(ctx))
	} else {
		text, err = File(c.ExportBlockedZones(ctx))
	}
	if err != nil {
		return nil, err
	}

	var out []string
	for line := range strings.SplitSeq(string(text), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}

	return out, nil
}

// AllSettings are every setting a server gives, by the names it gives them, with every password and secret taken out.
func AllSettings(ctx context.Context, c *technitium.Client) (map[string]any, error) {
	var read map[string]any
	if _, err := c.GetDNSSettings(client.AnswerInto(ctx, &read)); err != nil {
		return nil, err
	}

	return technitium.SettingsValues(read)
}

// SetSettings changes settings by the names the server gives them.
func SetSettings(ctx context.Context, c *technitium.Client, values map[string]string) error {
	options, err := technitium.SettingsOptions(values)
	if err != nil {
		return err
	}
	_, err = c.SetDNSSettings(ctx, options)

	return err
}

// DeleteTSIGKey takes a transfer key off a server, leaving its other keys as they are.
func DeleteTSIGKey(ctx context.Context, c *technitium.Client, name string) error {
	settings, err := Settings(ctx, c)
	if err != nil {
		return err
	}
	keys, had := technitium.WithoutTSIGKey(settings.TsigKeys, name)
	if !had {
		return nil
	}
	_, err = c.SetDNSSettings(ctx, technitium.TSIGKeysOptions(keys))

	return err
}

// Scope is a DHCP scope whole.
func Scope(ctx context.Context, c *technitium.Client, name string) (technitium.GetDHCPScopeAnswer, error) {
	return client.Record(c.GetDHCPScope(ctx, technitium.GetDHCPScopeOptions{Name: name}))
}

// Reserve keeps an address in a scope for one machine.
func Reserve(ctx context.Context, c *technitium.Client, scope string, r technitium.GetDHCPScopeAnswerReservedLeases) error {
	options, err := technitium.ReservationOptions(scope, r)
	if err != nil {
		return err
	}
	_, err = c.AddReservedLease(ctx, options)

	return err
}

// DeleteScope deletes a DHCP scope.
func DeleteScope(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.DeleteDHCPScope(ctx, technitium.DeleteDHCPScopeOptions{Name: name})

	return err
}
