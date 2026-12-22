package technitium

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/katbyte/pandorest/client"
)

// This file is written by hand, beside the generated ones: sessions, and the changes to accounts, groups, permissions and single sign-on that
// the server takes as tables and lists in one value.

// WithToken is the client sending another token, a session signed in as an account, sharing this one's connections and settings.
func (c *Client) WithToken(token string) *Client {
	return &Client{Client: c.Client.As(client.Bearer(token), token)}
}

// Anonymous is the client sending no token, for signing in and for a token made by an account's name and password: a call that carries a
// session is taken as that session's account, whatever account it names.
func (c *Client) Anonymous() *Client {
	return &Client{Client: c.Client.As(client.AuthorizerFunc(func(*http.Request) {}))}
}

// SessionAPIToken is the type of a session that is an API token.
const SessionAPIToken = "ApiToken"

// The rounds a new password may be hashed with.
const (
	MinPasswordIterations = 100000
	MaxPasswordIterations = 1000000
)

// names is a list as the server takes it in one value, comma separated: "" for nil, which leaves it as it is, and a lone comma for an empty
// one, which the server reads as no names at all, passing over the empty ones.
func names(list []string) string {
	if list != nil && len(list) == 0 {
		return ","
	}

	return strings.Join(list, ",")
}

// joined is a list as the server takes it in one value, comma separated, where an empty one clears it: nil leaves it as it is, and none
// sends an empty value.
func joined(list []string) *string {
	if list == nil {
		return nil
	}

	return new(strings.Join(list, ","))
}

// given is text that leaves what it sets as it is when it is empty.
func given(text string) *string {
	if text == "" {
		return nil
	}

	return new(text)
}

// UserChange is what to change of an account, as an administrator: what is left empty is left as it is.
type UserChange struct {
	DisplayName string
	NewUsername string
	// DisableTwoFactor takes the account's second factor off, for one whose device is lost
	DisableTwoFactor bool
	Disabled         *bool
	// SessionTimeoutSeconds is how long a session lasts with nothing using it
	SessionTimeoutSeconds int
	// NewPassword sets the password, hashed with Iterations rounds when they are given
	NewPassword string
	Iterations  int
	// MemberOfGroups are every group the account is to be in: nil leaves its groups as they are
	MemberOfGroups []string
}

// Options are the change to the account named user.
func (c UserChange) Options(user string) (SetUserDetailsOptions, error) {
	const path = "admin/users/set"
	if user == "" {
		return SetUserDetailsOptions{}, errors.New(path + ": which account")
	}
	if c.Iterations != 0 && (c.NewPassword == "" || c.Iterations < MinPasswordIterations || c.Iterations > MaxPasswordIterations) {
		return SetUserDetailsOptions{}, errors.New(path + ": the rounds are those a new password is hashed with, between 100000 and 1000000")
	}
	out := SetUserDetailsOptions{User: user, DisplayName: given(c.DisplayName), NewUser: c.NewUsername, Disabled: c.Disabled, NewPass: c.NewPassword, MemberOfGroups: joined(c.MemberOfGroups)}
	if c.DisableTwoFactor {
		out.TotpEnabled = new(false)
	}
	if c.SessionTimeoutSeconds != 0 {
		out.SessionTimeoutSeconds = new(c.SessionTimeoutSeconds)
	}
	if c.Iterations != 0 {
		out.Iterations = new(c.Iterations)
	}
	if out == (SetUserDetailsOptions{User: user}) {
		return out, errors.New(path + ": which of the account: nothing was given to set")
	}

	return out, nil
}

// GroupChange is what to change of a group: what is left empty is left as it is.
type GroupChange struct {
	NewName string
	// Description is the group's description, nil to leave it and "" to take it off
	Description *string
	// Members are every account the group is to have: nil leaves them as they are
	Members []string
}

// Options are the change to the group named group.
func (c GroupChange) Options(group string) (SetGroupDetailsOptions, error) {
	const path = "admin/groups/set"
	if group == "" {
		return SetGroupDetailsOptions{}, errors.New(path + ": which group")
	}
	out := SetGroupDetailsOptions{Group: group, NewGroup: c.NewName, Description: c.Description, Members: names(c.Members)}
	if out == (SetGroupDetailsOptions{Group: group}) {
		return out, errors.New(path + ": which of the group: nothing was given to set")
	}

	return out, nil
}

// AccessChange is who may do what with a section or a zone: each list given is every account or group that is to have a say, and nil leaves
// that list as it is.
type AccessChange struct {
	Users  []PermissionDetailsUserPermissions
	Groups []PermissionDetailsGroupPermissions
}

// tables are the change as the server takes it: a row of name, view, modify and delete for each, all separated by |. Nobody is one blank row,
// which the server passes over.
func (a AccessChange) tables(path string) (users, groups string, err error) {
	if a.Users == nil && a.Groups == nil {
		return "", "", errors.New(path + ": whose permissions: neither accounts nor groups were given")
	}
	row := func(name string, view, modify, del bool) ([]string, error) {
		if name == "" || strings.Contains(name, "|") {
			return nil, errors.New(path + ": a permission is given to an account or a group by its name, which has no | in it")
		}

		return []string{name, strconv.FormatBool(view), strconv.FormatBool(modify), strconv.FormatBool(del)}, nil
	}
	if a.Users != nil {
		cells := []string{"", "", "", ""}
		if len(a.Users) > 0 {
			cells = nil
		}
		for _, u := range a.Users {
			r, err := row(u.Username, u.CanView, u.CanModify, u.CanDelete)
			if err != nil {
				return "", "", err
			}
			cells = append(cells, r...)
		}
		users = strings.Join(cells, "|")
	}
	if a.Groups != nil {
		cells := []string{"", "", "", ""}
		if len(a.Groups) > 0 {
			cells = nil
		}
		for _, g := range a.Groups {
			r, err := row(g.Name, g.CanView, g.CanModify, g.CanDelete)
			if err != nil {
				return "", "", err
			}
			cells = append(cells, r...)
		}
		groups = strings.Join(cells, "|")
	}

	return users, groups, nil
}

// SectionOptions are the change to who may do what in a section of the server: Zones, Settings, Administration.
func (a AccessChange) SectionOptions(section string) (SetPermissionDetailsOptions, error) {
	const path = "admin/permissions/set"
	if section == "" {
		return SetPermissionDetailsOptions{}, errors.New(path + ": which section")
	}
	users, groups, err := a.tables(path)

	return SetPermissionDetailsOptions{Section: section, UserPermissions: users, GroupPermissions: groups}, err
}

// ZoneOptions are the change to who may do what with one zone.
func (a AccessChange) ZoneOptions(zone string) (SetZonePermissionsOptions, error) {
	const path = "zones/permissions/set"
	if zone == "" {
		return SetZonePermissionsOptions{}, errors.New(path + ": which zone")
	}
	users, groups, err := a.tables(path)

	return SetZonePermissionsOptions{Zone: zone, UserPermissions: users, GroupPermissions: groups}, err
}

// SSOChange is what to change of single sign-on: what is left nil or empty is left as it is.
type SSOChange struct {
	Enabled *bool
	// Authority, ClientID and MetadataAddress are taken off with ""
	Authority, ClientID, MetadataAddress *string
	// ClientSecret is set and never read back
	ClientSecret                  string
	AllowSignup                   *bool
	AllowSignupOnlyForMappedUsers *bool
	// GroupMap is every group at the provider mapped to a group here: nil leaves the map as it is, and an empty one maps none
	GroupMap []SsoConfigSsoGroupMap
}

// Options are the change as the server takes it.
func (c SSOChange) Options() (SetSSOConfigOptions, error) {
	const path = "admin/sso/set"
	out := SetSSOConfigOptions{SsoEnabled: c.Enabled, SsoAuthority: c.Authority, SsoClientId: c.ClientID, SsoMetadataAddress: c.MetadataAddress, SsoClientSecret: given(c.ClientSecret), SsoAllowSignup: c.AllowSignup, SsoAllowSignupOnlyForMappedUsers: c.AllowSignupOnlyForMappedUsers}
	if c.GroupMap != nil {
		cells := []string{"false"}
		if len(c.GroupMap) > 0 {
			cells = nil
		}
		for _, m := range c.GroupMap {
			if m.RemoteGroup == "" || m.LocalGroup == "" || strings.Contains(m.RemoteGroup+m.LocalGroup, "|") {
				return out, errors.New(path + ": a group is mapped by its name at the provider and a group's name here, neither with a | in it")
			}
			cells = append(cells, m.RemoteGroup, m.LocalGroup)
		}
		out.SsoGroupMap = strings.Join(cells, "|")
	}
	if out == (SetSSOConfigOptions{}) {
		return out, errors.New(path + ": which of single sign-on: nothing was given to set")
	}

	return out, nil
}

// SSOUserOptions are a new account that signs in through single sign-on: its name, what the provider knows the person by, and its groups.
func SSOUserOptions(user, identifier, displayName string, groups []string) (CreateSSOUserOptions, error) {
	const path = "admin/sso/users/create"
	if user == "" || identifier == "" {
		return CreateSSOUserOptions{}, errors.New(path + ": an account for single sign-on is made with a name and what the provider knows the person by")
	}
	return CreateSSOUserOptions{User: user, SsoIdentifier: identifier, DisplayName: displayName, MemberOfGroups: joined(groups)}, nil
}

// SSOUserChangeOptions are a change to an account that signs in through single sign-on: what is left empty is left as it is.
func SSOUserChangeOptions(user, newUser, displayName string, groups []string) (SetSSOUserOptions, error) {
	const path = "admin/sso/users/set"
	if user == "" {
		return SetSSOUserOptions{}, errors.New(path + ": which account")
	}
	out := SetSSOUserOptions{User: user, NewUser: newUser, DisplayName: given(displayName), MemberOfGroups: joined(groups)}
	if out == (SetSSOUserOptions{User: user}) {
		return out, errors.New(path + ": which of the account: nothing was given to set")
	}

	return out, nil
}
