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

// reader makes an account for the length of a test and returns a client
// that works under a token of its own.
func reader(t *testing.T, c *technitium.Client, name string) *technitium.Client {
	t.Helper()

	ctx := t.Context()
	_ = deleteUser(ctx, c, name)
	if _, err := c.CreateUser(ctx, technitium.CreateUserOptions{User: name, Pass: "a passw0rd for " + name}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deleteUser(noCancel(t), c, name) })
	made, err := client.Record(c.AdministrationCreateAPIToken(ctx, technitium.AdministrationCreateAPITokenOptions{User: name, TokenName: "it"}))
	if err != nil {
		t.Fatal(err)
	}

	return c.WithToken(made.Token)
}

// deleteUser deletes an account.
func deleteUser(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.DeleteUser(ctx, technitium.DeleteUserOptions{User: name})

	return err
}

// deleteGroup deletes a group.
func deleteGroup(ctx context.Context, c *technitium.Client, name string) error {
	_, err := c.DeleteGroup(ctx, technitium.DeleteGroupOptions{Group: name})

	return err
}

// setGroup changes a group.
func setGroup(ctx context.Context, c *technitium.Client, name string, change technitium.GroupChange) (technitium.GroupDetails, error) {
	options, err := change.Options(name)
	if err != nil {
		return technitium.GroupDetails{}, err
	}

	return client.Record(c.SetGroupDetails(ctx, options))
}

// setSection changes who may do what in a section of a server.
func setSection(ctx context.Context, c *technitium.Client, section string, change technitium.AccessChange) (technitium.PermissionDetails, error) {
	options, err := change.SectionOptions(section)
	if err != nil {
		return technitium.PermissionDetails{}, err
	}

	return client.Record(c.SetPermissionDetails(ctx, options))
}

// setZoneAccess changes who may do what with one zone.
func setZoneAccess(ctx context.Context, c *technitium.Client, zone string, change technitium.AccessChange) (technitium.PermissionDetails, error) {
	options, err := change.ZoneOptions(zone)
	if err != nil {
		return technitium.PermissionDetails{}, err
	}

	return client.Record(c.SetZonePermissions(ctx, options))
}

// setSSO changes single sign-on.
func setSSO(ctx context.Context, c *technitium.Client, change technitium.SSOChange) (technitium.SsoConfig, error) {
	options, err := change.Options()
	if err != nil {
		return technitium.SsoConfig{}, err
	}

	return client.Record(c.SetSSOConfig(ctx, options))
}

func TestGroups(t *testing.T) {
	t.Parallel()

	c := first(t)
	ctx := t.Context()
	const name = "it-group"
	_ = deleteGroup(ctx, c, name)
	_ = deleteGroup(ctx, c, name+"-renamed")

	made, err := client.Record(c.CreateGroup(ctx, technitium.CreateGroupOptions{Group: name, Description: "made by a test"}))
	if err != nil || made.Name != name || made.Description != "made by a test" {
		t.Fatalf("CreateGroup = %+v, %v", made, err)
	}
	t.Cleanup(func() { _ = deleteGroup(noCancel(t), c, name); _ = deleteGroup(noCancel(t), c, name+"-renamed") })
	if _, err := c.CreateGroup(ctx, technitium.CreateGroupOptions{Group: name}); err == nil {
		t.Error("the group was made twice")
	}
	listed, err := client.Record(c.ListGroups(ctx))
	groups := listed.Groups
	if err != nil || !slices.ContainsFunc(groups, func(g technitium.GroupDetails) bool { return g.Name == name && g.Description == "made by a test" }) || !slices.ContainsFunc(groups, func(g technitium.GroupDetails) bool { return g.Name == "Administrators" }) {
		t.Errorf("ListGroups = %+v, %v", groups, err)
	}
	one, err := client.Record(c.GetGroupDetails(ctx, technitium.GetGroupDetailsOptions{Group: name, IncludeUsers: new(true)}))
	if err != nil || one.Name != name || len(one.Members) != 0 || !slices.Contains(one.Users, "admin") {
		t.Errorf("GetGroupDetails = %+v, %v", one, err)
	}

	// renamed, its description cleared and a member put in, all at once; then emptied again
	changed, err := setGroup(ctx, c, name, technitium.GroupChange{NewName: name + "-renamed", Description: new(""), Members: []string{"admin"}})
	if err != nil || changed.Name != name+"-renamed" || changed.Description != "" || !slices.Equal(changed.Members, []string{"admin"}) {
		t.Fatalf("SetGroupDetails = %+v, %v", changed, err)
	}
	if admin, err := client.Record(c.GetUserDetails(ctx, technitium.GetUserDetailsOptions{User: "admin"})); err != nil || !slices.Contains(admin.MemberOfGroups, name+"-renamed") {
		t.Errorf("the account put in the group is in %v, %v", admin.MemberOfGroups, err)
	}
	if changed, err = setGroup(ctx, c, name+"-renamed", technitium.GroupChange{Members: []string{}}); err != nil || len(changed.Members) != 0 {
		t.Errorf("emptied = %+v, %v", changed, err)
	}
	if err := deleteGroup(ctx, c, name+"-renamed"); err != nil {
		t.Errorf("DeleteGroup = %v", err)
	}
	if _, err := c.GetGroupDetails(ctx, technitium.GetGroupDetailsOptions{Group: name + "-renamed"}); err == nil {
		t.Error("a group that was deleted was read")
	}
}

// Who may do what in a section, and with one zone: read, set for one
// account, seen to hold when that account asks, and taken away again.
func TestPermissions(t *testing.T) {
	t.Parallel()

	c := first(t)
	ctx := t.Context()
	const name, z = "it-permitted", "permissions.it.test"
	as := reader(t, c, name)
	zone(t, c, z)

	listed, err := client.Record(c.ListPermissions(ctx))
	all := listed.Permissions
	if err != nil || len(all) < 10 {
		t.Fatalf("ListPermissions = %d sections, %v", len(all), err)
	}
	for _, section := range all {
		if !slices.ContainsFunc(section.GroupPermissions, func(g technitium.PermissionDetailsGroupPermissions) bool {
			return g.Name == "Administrators" && g.CanView && g.CanModify && g.CanDelete
		}) {
			t.Errorf("the administrators may not do everything in %s: %+v", section.Section, section.GroupPermissions)
		}
	}
	before, err := client.Record(c.GetPermissionDetails(ctx, technitium.GetPermissionDetailsOptions{Section: "Zones", IncludeUsersAndGroups: new(true)}))
	if err != nil || before.Section != "Zones" || !slices.Contains(before.Users, name) || !slices.Contains(before.Groups, "Administrators") || slices.ContainsFunc(before.UserPermissions, func(u technitium.PermissionDetailsUserPermissions) bool { return u.Username == name }) {
		t.Fatalf("GetPermissionDetails = %+v, %v", before, err)
	}

	// the section: everyone may view it, which is listing the zones one may view oneself - none, for an account given nothing - and making one takes more
	sees := func() []string {
		t.Helper()
		zones, listErr := testenv.Zones(ctx, as)
		if listErr != nil {
			t.Fatalf("the account could not list the zones: %v", listErr)
		}
		names := make([]string, 0, len(zones))
		for _, held := range zones {
			names = append(names, held.Name)
		}

		return names
	}

	everyoneViews := func(g technitium.PermissionDetailsGroupPermissions) bool {
		return g.Name == "Everyone" && g.CanView && !g.CanModify
	}
	if !slices.ContainsFunc(before.GroupPermissions, everyoneViews) {
		t.Errorf("everyone may not view the zones section and no more: %+v", before.GroupPermissions)
	}
	if got := sees(); len(got) != 0 {
		t.Errorf("an account given nothing sees the zones %v", got)
	}
	if err := testenv.CreateZone(ctx, as, technitium.NewZone{Name: "made.permissions.it.test", Type: technitium.ZonePrimary}); err == nil {
		_ = testenv.DeleteZone(ctx, c, "made.permissions.it.test")
		t.Error("an account that may only view the zones section made a zone")
	}
	after, err := setSection(ctx, c, "Zones", technitium.AccessChange{Users: append(slices.Clone(before.UserPermissions), technitium.PermissionDetailsUserPermissions{Username: name, CanView: true, CanModify: true})})
	if err != nil || !slices.ContainsFunc(after.UserPermissions, func(u technitium.PermissionDetailsUserPermissions) bool {
		return u.Username == name && u.CanView && u.CanModify && !u.CanDelete
	}) || !slices.Equal(after.GroupPermissions, before.GroupPermissions) {
		t.Fatalf("SetPermissionDetails = %+v, %v", after, err)
	}
	t.Cleanup(func() {
		_, _ = setSection(noCancel(t), c, "Zones", technitium.AccessChange{Users: before.UserPermissions})
		_ = testenv.DeleteZone(noCancel(t), c, "made.permissions.it.test")
	})
	if err := testenv.CreateZone(ctx, as, technitium.NewZone{Name: "made.permissions.it.test", Type: technitium.ZonePrimary}); err != nil {
		t.Errorf("an account that may modify the zones section could not make a zone: %v", err)
	}
	// the zone it made is its own to see; the one the administrator made is still not
	if got := sees(); !slices.Equal(got, []string{"made.permissions.it.test"}) {
		t.Errorf("the account sees the zones %v, want the one it made", got)
	}

	// one zone's own: the account may change this zone's records once it is given the zone, and may not delete it
	forZone, err := client.Record(c.GetZonePermissions(ctx, technitium.GetZonePermissionsOptions{Zone: z, IncludeUsersAndGroups: new(true)}))
	if err != nil || forZone.Section != "Zones" || forZone.SubItem != z || !slices.Contains(forZone.Users, name) || !slices.ContainsFunc(forZone.UserPermissions, func(u technitium.PermissionDetailsUserPermissions) bool { return u.Username == "admin" && u.CanDelete }) {
		t.Fatalf("GetZonePermissions = %+v, %v", forZone, err)
	}
	if err := testenv.AddRecord(ctx, as, technitium.NewRecord{Zone: z, Name: "a." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.7.7.7"}}); err == nil {
		t.Error("an account given nothing in the zone added a record to it")
	}
	set, err := setZoneAccess(ctx, c, z, technitium.AccessChange{Users: append(slices.Clone(forZone.UserPermissions), technitium.PermissionDetailsUserPermissions{Username: name, CanView: true, CanModify: true})})
	if err != nil || set.SubItem != z || !slices.ContainsFunc(set.UserPermissions, func(u technitium.PermissionDetailsUserPermissions) bool {
		return u.Username == name && u.CanView && u.CanModify && !u.CanDelete
	}) || !slices.Equal(set.GroupPermissions, forZone.GroupPermissions) {
		t.Fatalf("SetZonePermissions = %+v, %v", set, err)
	}
	if err := testenv.AddRecord(ctx, as, technitium.NewRecord{Zone: z, Name: "a." + z, Type: "A", Data: technitium.RData{"ipAddress": "10.7.7.7"}}); err != nil {
		t.Errorf("an account that may modify the zone could not add a record to it: %v", err)
	}
	if got := sees(); !slices.Contains(got, z) {
		t.Errorf("the account sees the zones %v, want the one it was given among them", got)
	}
	if err := testenv.DeleteZone(ctx, as, z); err == nil {
		t.Error("an account that may not delete the zone deleted it")
	}

	// a list given with nobody in it is nobody's
	cleared, err := setZoneAccess(ctx, c, z, technitium.AccessChange{Users: []technitium.PermissionDetailsUserPermissions{}})
	if err != nil || len(cleared.UserPermissions) != 0 || !slices.Equal(cleared.GroupPermissions, forZone.GroupPermissions) {
		t.Errorf("cleared = %+v, %v", cleared, err)
	}
	if got := sees(); slices.Contains(got, z) {
		t.Errorf("the account still sees the zone it was taken off: %v", got)
	}
	if after, err = setSection(ctx, c, "Zones", technitium.AccessChange{Users: before.UserPermissions}); err != nil || slices.ContainsFunc(after.UserPermissions, func(u technitium.PermissionDetailsUserPermissions) bool { return u.Username == name }) {
		t.Errorf("put back = %+v, %v", after, err)
	}
	if _, err := c.GetPermissionDetails(ctx, technitium.GetPermissionDetailsOptions{Section: "NoSuchSection"}); err == nil {
		t.Error("a section that is not one was read")
	}
}

// Single sign-on is read, and what of it can be set without a provider to
// sign in through is set and read back.
//
// It does not run beside the other tests: a change to single sign-on can
// have the server restart its console.
//
//nolint:paralleltest // it changes single sign-on, which can restart the console every other test is asking
func TestSSO(t *testing.T) {
	ready(t)
	c := first(t)
	ctx := t.Context()

	before, err := client.Record(c.GetSSOConfig(ctx, technitium.GetSSOConfigOptions{IncludeGroups: new(true)}))
	if err != nil || before.SsoEnabled || !slices.Contains(before.LocalGroups, "Administrators") {
		t.Fatalf("GetSSOConfig = %+v, %v", before, err)
	}
	after, err := setSSO(ctx, c, technitium.SSOChange{AllowSignupOnlyForMappedUsers: new(!before.SsoAllowSignupOnlyForMappedUsers), GroupMap: []technitium.SsoConfigSsoGroupMap{{RemoteGroup: "it-remote", LocalGroup: "DNS Administrators"}}})
	if err != nil || after.SsoAllowSignupOnlyForMappedUsers == before.SsoAllowSignupOnlyForMappedUsers || len(after.SsoGroupMap) != 1 || after.SsoGroupMap[0].RemoteGroup != "it-remote" || after.SsoGroupMap[0].LocalGroup != "DNS Administrators" {
		t.Errorf("SetSSOConfig = %+v, %v", after, err)
	}
	back, err := setSSO(ctx, c, technitium.SSOChange{AllowSignupOnlyForMappedUsers: new(before.SsoAllowSignupOnlyForMappedUsers), GroupMap: []technitium.SsoConfigSsoGroupMap{}})
	if err != nil || back.SsoAllowSignupOnlyForMappedUsers != before.SsoAllowSignupOnlyForMappedUsers || len(back.SsoGroupMap) != 0 {
		t.Errorf("put back = %+v, %v", back, err)
	}

	// the two calls a cluster's nodes make of each other: a server in no cluster has no use for them and says so, and one in a cluster takes them only under the cluster's own token
	want := "Cluster is not initialized"
	if world.Topology == testenv.Cluster {
		want = ""
	}
	options, err := technitium.SSOUserOptions("it-sso", "sub-1", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.CreateSSOUser(ctx, options); err == nil || !strings.Contains(err.Error(), want) {
		_ = deleteUser(ctx, c, "it-sso")
		t.Errorf("CreateSSOUser under an administrator's token = %v", err)
	}
	change, err := technitium.SSOUserChangeOptions("it-sso", "", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.SetSSOUser(ctx, change); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("SetSSOUser under an administrator's token = %v", err)
	}
}
