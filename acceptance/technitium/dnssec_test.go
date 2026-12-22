//go:build acceptance

package technitium_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/lib/testenv"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// heldBy is a zone as a server lists it, nil when it does not hold it.
func heldBy(t *testing.T, c *technitium.Client, name string) *technitium.ZoneInfo {
	t.Helper()

	zones, err := testenv.Zones(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(zones, func(z technitium.ZoneInfo) bool { return z.Name == name }); i >= 0 {
		return &zones[i]
	}

	return nil
}

// valuesAt are the values of the records of a type at a name in a zone.
func valuesAt(t *testing.T, c *technitium.Client, zoneName, name, recordType string) []string {
	t.Helper()

	at, err := testenv.RecordsAt(t.Context(), c, name, zoneName, false)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	var values []string
	for _, r := range at {
		if r.Type == recordType && strings.EqualFold(r.Name, name) {
			values = append(values, r.Value())
		}
	}
	slices.Sort(values)

	return values
}

// importZone adds the records of a zone file to a zone.
func importZone(ctx context.Context, c *technitium.Client, zone, file string, keep, replace bool) error {
	options, err := technitium.ImportOptions(zone, file, keep, replace, false)
	if err != nil {
		return err
	}
	_, err = c.ImportZone(ctx, options)

	return err
}

// dnssecOf is a zone's signing as a server gives it.
func dnssecOf(ctx context.Context, c *technitium.Client, zone string) (technitium.GetDNSSECPropertiesAnswer, error) {
	return client.Record(c.GetDNSSECProperties(ctx, technitium.GetDNSSECPropertiesOptions{Zone: zone}))
}

// signZone signs a zone.
func signZone(ctx context.Context, c *technitium.Client, zone string, signing technitium.Signing) error {
	options, err := signing.Options(zone)
	if err != nil {
		return err
	}
	_, err = c.SignZone(ctx, options)

	return err
}

// addKey adds a key to a signed zone.
func addKey(ctx context.Context, c *technitium.Client, zone string, key technitium.NewSigningKey) error {
	options, err := key.Options(zone)
	if err != nil {
		return err
	}
	_, err = c.AddPrivateKey(ctx, options)

	return err
}

// convertZone turns a zone into another type.
func convertZone(ctx context.Context, c *technitium.Client, zone, to string) error {
	_, err := c.ConvertZoneType(ctx, technitium.ConvertZoneTypeOptions{Zone: zone, Type: to})

	return err
}

// cloneZone makes a zone a copy of another.
func cloneZone(ctx context.Context, c *technitium.Client, zone, from string) error {
	_, err := c.CloneZone(ctx, technitium.CloneZoneOptions{Zone: zone, SourceZone: from})

	return err
}

// A zone is made from another, switched off and on, turned into another
// type, and given the records of a zone file.
func TestZoneCopiesAndImports(t *testing.T) {
	t.Parallel()

	c := first(t)
	ctx := t.Context()
	const src, clone, into, catalog = "source.copies.it.test", "clone.copies.it.test", "into.copies.it.test", "catalog.copies.it.test"
	zone(t, c, src)
	zone(t, c, into)
	if err := testenv.AddRecord(ctx, c, technitium.NewRecord{Zone: src, Name: "www." + src, Type: "A", Comments: "kept by a clone", Data: technitium.RData{"ipAddress": "10.6.6.1"}}); err != nil {
		t.Fatal(err)
	}

	// a clone has what its source had at the time, under its own name
	_ = testenv.DeleteZone(ctx, c, clone)
	if err := cloneZone(ctx, c, clone, src); err != nil {
		t.Fatalf("CloneZone = %v", err)
	}
	t.Cleanup(func() { _ = testenv.DeleteZone(noCancel(t), c, clone) })
	if got := valuesAt(t, c, clone, "www."+clone, "A"); !slices.Equal(got, []string{"10.6.6.1"}) {
		t.Errorf("the clone's www = %v, want what the source had", got)
	}
	if err := cloneZone(ctx, c, clone, src); err == nil {
		t.Error("a zone was cloned over one that is there")
	}
	if err := cloneZone(ctx, c, "other."+clone, "nothing.copies.it.test"); err == nil {
		t.Error("a zone that is not there was cloned")
	}

	// switched off and on by the two calls of their own
	if _, err := c.DisableZone(ctx, technitium.DisableZoneOptions{Zone: clone}); err != nil || !heldBy(t, c, clone).Disabled {
		t.Errorf("DisableZone = %v, and the zone is %+v", err, heldBy(t, c, clone))
	}
	if _, err := c.EnableZone(ctx, technitium.EnableZoneOptions{Zone: clone}); err != nil || heldBy(t, c, clone).Disabled {
		t.Errorf("EnableZone = %v, and the zone is %+v", err, heldBy(t, c, clone))
	}

	// turned into a forwarder and back
	if err := convertZone(ctx, c, clone, technitium.ZoneForwarder); err != nil || heldBy(t, c, clone).Type != technitium.ZoneForwarder {
		t.Errorf("ConvertZone = %v, and the zone is %+v", err, heldBy(t, c, clone))
	}
	if err := convertZone(ctx, c, clone, technitium.ZonePrimary); err != nil || heldBy(t, c, clone).Type != technitium.ZonePrimary {
		t.Errorf("converted back = %v, and the zone is %+v", err, heldBy(t, c, clone))
	}
	if err := convertZone(ctx, c, clone, "NoSuchType"); err == nil {
		t.Error("a zone was turned into a type that is not one")
	}

	// a zone file: what the source exports, taken into another zone under that zone's name
	text, err := exportZone(ctx, c, src)
	if err != nil {
		t.Fatal(err)
	}
	file := strings.ReplaceAll(text, src, into) + "added 300 IN A 10.6.6.2\nadded 300 IN A 10.6.6.3\n"
	if err := importZone(ctx, c, into, file, false, false); err != nil {
		t.Fatalf("ImportZone = %v", err)
	}
	if got := valuesAt(t, c, into, "www."+into, "A"); !slices.Equal(got, []string{"10.6.6.1"}) {
		t.Errorf("the imported www = %v", got)
	}
	if got := valuesAt(t, c, into, "added."+into, "A"); !slices.Equal(got, []string{"10.6.6.2", "10.6.6.3"}) {
		t.Errorf("the imported added = %v", got)
	}
	// again, the file's records replace the ones at a name; kept, they are left as they are
	if err := importZone(ctx, c, into, "$ORIGIN "+into+".\nadded 300 IN A 10.6.6.9\n", false, false); err != nil {
		t.Fatal(err)
	}
	if got := valuesAt(t, c, into, "added."+into, "A"); !slices.Equal(got, []string{"10.6.6.9"}) {
		t.Errorf("imported over what was there, added = %v, want the file's alone", got)
	}
	if err := importZone(ctx, c, into, "$ORIGIN "+into+".\nadded 300 IN A 10.6.6.4\n", true, false); err != nil {
		t.Fatal(err)
	}
	if got := valuesAt(t, c, into, "added."+into, "A"); !slices.Equal(got, []string{"10.6.6.4", "10.6.6.9"}) {
		t.Errorf("imported keeping what was there, added = %v, want both", got)
	}
	// and with the zone replaced, nothing is left but the file's
	if err := importZone(ctx, c, into, "$ORIGIN "+into+".\nonly 300 IN A 10.6.6.5\n", false, true); err != nil {
		t.Fatal(err)
	}
	if www, only := valuesAt(t, c, into, "www."+into, "A"), valuesAt(t, c, into, "only."+into, "A"); len(www) != 0 || !slices.Equal(only, []string{"10.6.6.5"}) {
		t.Errorf("imported in place of the zone, www = %v and only = %v", www, only)
	}
	if err := importZone(ctx, c, "nothing.copies.it.test", file, false, false); err == nil {
		t.Error("a zone file was imported into a zone that is not there")
	}

	// a catalog zone is listed among the catalogs once there is one
	makeZone(t, c, technitium.NewZone{Name: catalog, Type: technitium.ZoneCatalog})
	listed, err := client.Record(c.ListCatalogZones(ctx))
	catalogs := listed.CatalogZoneNames
	if err != nil || !slices.Contains(catalogs, catalog) || slices.Contains(catalogs, src) {
		t.Errorf("CatalogZones = %v, %v", catalogs, err)
	}
}

// publishedZSK reports whether a key is a zone signing key that is in the
// zone and not yet in use.
func publishedZSK(k technitium.DnssecPrivateKey) bool {
	return k.KeyType == technitium.ZoneSigningKey && k.State == "Published"
}

// A zone signed, its keys read, added to, published, rolled over and
// retired, its proof of what is not there changed, and unsigned again.
func TestDNSSEC(t *testing.T) {
	t.Parallel()

	c := first(t)
	ctx := t.Context()
	const z = "signed.it.test"
	zone(t, c, z)

	// a zone that is not signed says so, and has no keys
	if unsigned, err := dnssecOf(ctx, c, z); err != nil || unsigned.DnssecStatus != "Unsigned" || len(unsigned.DnssecPrivateKeys) != 0 {
		t.Errorf("the DNSSEC of a zone that is not signed = %+v, %v", unsigned, err)
	}
	if _, err := dnssecOf(ctx, c, "sdk-no-such-zone.test"); err == nil {
		t.Error("the DNSSEC of a zone that is not there was read")
	}
	if err := signZone(ctx, c, z, technitium.Signing{Algorithm: technitium.AlgorithmECDSA, Curve: "P256", DNSKeyTTL: 3600, ZSKRolloverDays: new(0)}); err != nil {
		t.Fatalf("SignZone = %v", err)
	}
	if err := signZone(ctx, c, z, technitium.Signing{Algorithm: technitium.AlgorithmECDSA, Curve: "P256"}); err == nil {
		t.Error("a zone was signed twice")
	}
	if held := heldBy(t, c, z); !held.Signed() || held.DnssecStatus != "SignedWithNSEC" {
		t.Errorf("signed, the zone is %+v", held)
	}

	got, err := dnssecOf(ctx, c, z)
	if err != nil || got.Name != z || got.DnssecStatus != "SignedWithNSEC" || got.DnsKeyTtl != 3600 || len(got.DnssecPrivateKeys) != 2 {
		t.Fatalf("GetDNSSECProperties = %+v, %v", got, err)
	}
	key := func(of technitium.GetDNSSECPropertiesAnswer, keyType string) technitium.DnssecPrivateKey {
		t.Helper()
		i := slices.IndexFunc(of.DnssecPrivateKeys, func(k technitium.DnssecPrivateKey) bool { return k.KeyType == keyType && !k.IsRetiring })
		if i < 0 {
			t.Fatalf("the zone has no %s among %+v", keyType, of.DnssecPrivateKeys)
		}

		return of.DnssecPrivateKeys[i]
	}
	ksk, zsk := key(got, technitium.KeySigningKey), key(got, technitium.ZoneSigningKey)
	// the zone signing key is in use at once; the key signing key is published and waits, for hours, to be ready
	if ksk.KeyTag == 0 || zsk.KeyTag == 0 || ksk.Algorithm != "ECDSAP256SHA256" || ksk.State != "Published" || ksk.StateChangedOn.IsZero() || ksk.StateReadyBy.IsZero() || zsk.State != "Active" || zsk.RolloverDays != 0 {
		t.Errorf("the keys = %+v and %+v", ksk, zsk)
	}

	ds, err := client.Record(c.GetDSInfo(ctx, technitium.GetDSInfoOptions{Zone: z}))
	if err != nil || ds.Name != z || ds.DnssecStatus != "SignedWithNSEC" || len(ds.DsRecords) != 1 || ds.DsRecords[0].KeyTag != ksk.KeyTag || ds.DsRecords[0].DnsKeyState != "Published" || ds.DsRecords[0].PublicKey == "" || len(ds.DsRecords[0].Digests) != 2 || ds.DsRecords[0].Digests[0].DigestType != "SHA256" || len(ds.DsRecords[0].Digests[0].Digest) != 64 {
		t.Errorf("GetDSInfo = %+v, %v", ds, err)
	}

	// the proof of what is not there: to NSEC3, its parameters set, and back
	if _, err := c.ConvertToNSEC3(ctx, technitium.ConvertToNSEC3Options{Zone: z}); err != nil || heldBy(t, c, z).DnssecStatus != "SignedWithNSEC3" {
		t.Errorf("ConvertToNSEC3 = %v, and the zone is %s", err, heldBy(t, c, z).DnssecStatus)
	}
	if _, err := c.UpdateNSEC3Parameters(ctx, technitium.UpdateNSEC3ParametersOptions{Zone: z, Iterations: new(2), SaltLength: new(4)}); err != nil {
		t.Errorf("UpdateNSEC3Parameters = %v", err)
	}
	if at := valuesAt(t, c, z, z, "NSEC3PARAM"); len(at) != 1 || !strings.Contains(at[0], "iterations=2") {
		t.Errorf("the zone's NSEC3PARAM = %v, want its two iterations", at)
	}
	if _, err := c.ConvertToNSEC(ctx, technitium.ConvertToNSECOptions{Zone: z}); err != nil || heldBy(t, c, z).DnssecStatus != "SignedWithNSEC" {
		t.Errorf("ConvertToNSEC = %v, and the zone is %s", err, heldBy(t, c, z).DnssecStatus)
	}
	if _, err := c.ConvertToNSEC(ctx, technitium.ConvertToNSECOptions{Zone: z}); err == nil {
		t.Error("a zone on NSEC was converted to it")
	}

	// the TTL of the keys is only changed once every key is ready or in use, which a key signing key just made is not
	if _, err := c.UpdateDNSKEYTTL(ctx, technitium.UpdateDNSKEYTTLOptions{Zone: z, Ttl: "7200"}); err == nil || !strings.Contains(err.Error(), "state other than Ready or Active") {
		t.Errorf("UpdateDNSKEYTTL while a key is only published = %v", err)
	}

	// a key: added, which only generates it; its rollover set; deleted while it is only generated
	if err := addKey(ctx, c, z, technitium.NewSigningKey{Algorithm: technitium.AlgorithmECDSA, Curve: "P256", KeyType: technitium.ZoneSigningKey, RolloverDays: new(30)}); err != nil {
		t.Fatalf("AddPrivateKey = %v", err)
	}
	generated := func() []technitium.DnssecPrivateKey {
		t.Helper()
		now, readErr := dnssecOf(ctx, c, z)
		if readErr != nil {
			t.Fatal(readErr)
		}
		var keys []technitium.DnssecPrivateKey
		for _, k := range now.DnssecPrivateKeys {
			if k.State == "Generated" {
				keys = append(keys, k)
			}
		}

		return keys
	}
	added := generated()
	if len(added) != 1 || added[0].KeyType != technitium.ZoneSigningKey || added[0].RolloverDays != 30 {
		t.Fatalf("the key added = %+v", added)
	}
	rollover, err := technitium.KeyRollover(z, added[0].KeyTag, 60)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdatePrivateKey(ctx, rollover); err != nil || generated()[0].RolloverDays != 60 {
		t.Errorf("UpdatePrivateKey = %v, and the key is %+v", err, generated())
	}
	if _, err := c.DeletePrivateKey(ctx, technitium.DeletePrivateKeyOptions{Zone: z, KeyTag: new(added[0].KeyTag)}); err != nil || len(generated()) != 0 {
		t.Errorf("DeletePrivateKey = %v, and what is generated is %+v", err, generated())
	}
	if _, err := c.DeletePrivateKey(ctx, technitium.DeletePrivateKeyOptions{Zone: z, KeyTag: new(zsk.KeyTag)}); err == nil {
		t.Error("a key in use was deleted")
	}

	// added again and published, it is in the zone
	if err := addKey(ctx, c, z, technitium.NewSigningKey{Algorithm: technitium.AlgorithmECDSA, Curve: "P256", KeyType: technitium.ZoneSigningKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PublishAllPrivateKeys(ctx, technitium.PublishAllPrivateKeysOptions{Zone: z}); err != nil || len(generated()) != 0 {
		t.Errorf("PublishAllPrivateKeys = %v, and what is still only generated is %+v", err, generated())
	}
	now, err := dnssecOf(ctx, c, z)
	if err != nil || len(now.DnssecPrivateKeys) != 3 || !slices.ContainsFunc(now.DnssecPrivateKeys, publishedZSK) {
		t.Fatalf("published, the keys = %+v, %v", now, err)
	}

	// rolled over, the key in use is marked as on its way out and a new one is published beside it
	if _, err := c.RolloverDNSKEY(ctx, technitium.RolloverDNSKEYOptions{Zone: z, KeyTag: new(zsk.KeyTag)}); err != nil {
		t.Errorf("RolloverDNSKEY = %v", err)
	}
	if now, err = dnssecOf(ctx, c, z); err != nil || len(now.DnssecPrivateKeys) != 4 || !slices.ContainsFunc(now.DnssecPrivateKeys, func(k technitium.DnssecPrivateKey) bool { return k.KeyTag == zsk.KeyTag && k.IsRetiring }) {
		t.Errorf("rolled over, the keys = %+v, %v", now, err)
	}
	// and a key is only retired once another of its kind is in use, which a key just published is not yet
	if _, err := c.RetireDNSKEY(ctx, technitium.RetireDNSKEYOptions{Zone: z, KeyTag: new(zsk.KeyTag)}); err == nil || !strings.Contains(err.Error(), "no successor key") {
		t.Errorf("RetireDNSKEY with nothing to take the key's place = %v", err)
	}
	if _, err := c.RolloverDNSKEY(ctx, technitium.RolloverDNSKEYOptions{Zone: z, KeyTag: new(1)}); err == nil {
		t.Error("a key the zone does not have was rolled over")
	}

	if _, err := c.UnsignZone(ctx, technitium.UnsignZoneOptions{Zone: z}); err != nil || heldBy(t, c, z).Signed() {
		t.Errorf("UnsignZone = %v, and the zone is %+v", err, heldBy(t, c, z))
	}
	if _, err := c.GetDSInfo(ctx, technitium.GetDSInfoOptions{Zone: z}); err == nil {
		t.Error("the DS of a zone that is not signed was read")
	}
}
