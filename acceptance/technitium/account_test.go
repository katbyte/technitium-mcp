//go:build acceptance

package technitium_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: the hash a one-time code is defined with (RFC 6238)
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// login signs in as an account, giving a client that works under the session and what the server says of it.
func login(ctx context.Context, c *technitium.Client, user, pass, totp string) (*technitium.Client, technitium.LoginAnswer, error) {
	who, err := client.Record(c.Anonymous().Login(ctx, technitium.LoginOptions{User: user, Pass: pass, Totp: totp, IncludeInfo: new(true)}))
	if err == nil && who.Token == "" {
		err = errors.New("the server said ok and gave no session")
	}
	if err != nil {
		return nil, who, err
	}

	return c.WithToken(who.Token), who, nil
}

// setUser changes an account, as an administrator.
func setUser(ctx context.Context, c *technitium.Client, name string, change technitium.UserChange) (technitium.UserDetails, error) {
	options, err := change.Options(name)
	if err != nil {
		return technitium.UserDetails{}, err
	}

	return client.Record(c.SetUserDetails(ctx, options))
}

// userOf is an account as an administrator reads it.
func userOf(ctx context.Context, c *technitium.Client, name string, groups bool) (technitium.UserDetails, error) {
	return client.Record(c.GetUserDetails(ctx, technitium.GetUserDetailsOptions{User: name, IncludeGroups: new(groups)}))
}

// code is the one-time code an authenticator app shows for a secret at a
// time (RFC 6238: six digits, a new one every thirty seconds).
func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()

	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		t.Fatalf("the secret is not base32: %v", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30)) //nolint:gosec // G115: the time is after 1970
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	at4 := sum[len(sum)-1] & 0x0f

	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at4:at4+4])&0x7fffffff)%1000000)
}

// An account from its making to its deletion: signed in as, given tokens,
// its password changed, a second factor put on and taken off, its sessions
// ended one by one.
func TestAccountLife(t *testing.T) {
	t.Parallel()

	c := first(t)
	ctx := t.Context()
	const name, pass, newPass = "it-account", "a first passw0rd", "a second passw0rd"
	_ = deleteUser(ctx, c, name)
	_ = deleteUser(ctx, c, name+"-renamed")

	made, err := client.Record(c.CreateUser(ctx, technitium.CreateUserOptions{User: name, Pass: pass, DisplayName: "An Account"}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deleteUser(noCancel(t), c, name) })
	if made.Username != name || made.DisplayName != "An Account" || made.Disabled || made.IsSsoUser {
		t.Errorf("CreateUser = %+v", made)
	}
	if _, err := c.CreateUser(ctx, technitium.CreateUserOptions{User: name, Pass: pass}); err == nil {
		t.Error("the account was made twice")
	}
	listed, err := client.Record(c.ListUsers(ctx))
	users := listed.Users
	if err != nil || !slices.ContainsFunc(users, func(u technitium.UserDetails) bool { return u.Username == name }) || !slices.ContainsFunc(users, func(u technitium.UserDetails) bool { return u.Username == "admin" }) {
		t.Errorf("ListUsers = %+v, %v", users, err)
	}
	one, err := userOf(ctx, c, name, true)
	if err != nil || one.Username != name || one.TotpEnabled || one.SessionTimeoutSeconds == 0 || !slices.Contains(one.Groups, "Administrators") || len(one.Sessions) != 0 {
		t.Errorf("GetUserDetails = %+v, %v", one, err)
	}
	if _, err := userOf(ctx, c, "it-nobody", false); err == nil {
		t.Error("an account that is not there was read")
	}

	// signed in, the account works under a session of its own
	session, who, err := login(ctx, c, name, pass, "")
	if err != nil {
		t.Fatal(err)
	}
	if who.Username != name || who.DisplayName != "An Account" || who.TotpEnabled || who.Info == nil || who.Info.Version == "" || len(who.Info.Permissions) == 0 {
		t.Errorf("signed in as %+v", who)
	}
	if _, _, err := login(ctx, c, name, "not its password", ""); err == nil {
		t.Error("the account signed in with a wrong password")
	}
	profile, err := client.Record(session.GetUserProfileDetails(ctx))
	if err != nil || profile.Username != name || len(profile.Sessions) != 1 || !profile.Sessions[0].IsCurrentSession || profile.Sessions[0].Type != "Standard" || profile.Sessions[0].PartialToken == "" || profile.RecentSessionLoggedOn.IsZero() {
		t.Errorf("GetUserProfileDetails = %+v, %v", profile, err)
	}
	if profile, err = client.Record(session.SetUserProfileDetails(ctx, technitium.SetUserProfileDetailsOptions{DisplayName: new("Its Own Name"), SessionTimeoutSeconds: new(900)})); err != nil || profile.DisplayName != "Its Own Name" || profile.SessionTimeoutSeconds != 900 {
		t.Errorf("SetUserProfileDetails = %+v, %v", profile, err)
	}
	// an API token is refused what is the account's own to change
	if _, err := c.SetUserProfileDetails(ctx, technitium.SetUserProfileDetailsOptions{DisplayName: new("By A Token")}); err == nil {
		t.Error("an API token changed its account's profile")
	}

	// tokens: one made under the session, one with the password, one by the administrator, and one that works once
	madeToken, err := client.Record(session.UserCreateAPIToken(ctx, technitium.UserCreateAPITokenOptions{TokenName: "it-session-made"}))
	token := madeToken.Token
	if err != nil || len(token) < 32 {
		t.Fatalf("UserCreateAPIToken = %d characters, %v", len(token), err)
	}
	byToken := c.WithToken(token)
	if s, err := client.Record(byToken.GetSessionInfo(ctx)); err != nil || s.Username != name || s.TokenName != "it-session-made" {
		t.Errorf("the token's session = %+v, %v", s, err)
	}
	if _, err := c.Anonymous().UserCreateAPIToken(ctx, technitium.UserCreateAPITokenOptions{User: name, Pass: pass, TokenName: "it-password-made"}); err != nil {
		t.Errorf("UserCreateAPIToken with a password = %v", err)
	}
	if _, err := c.AdministrationCreateAPIToken(ctx, technitium.AdministrationCreateAPITokenOptions{User: name, TokenName: "it-admin-made"}); err != nil {
		t.Errorf("AdministrationCreateAPIToken = %v", err)
	}
	once, err := client.Record(session.CreateSingleUseAPIToken(ctx))
	if err != nil || once.Token == "" {
		t.Fatalf("CreateSingleUseAPIToken = %+v, %v", once, err)
	}
	single := c.WithToken(once.Token)
	if s, err := client.Record(single.GetSessionInfo(ctx)); err != nil || s.Username != name {
		t.Errorf("the single use token's first call = %+v, %v", s, err)
	}
	if _, err := single.GetSessionInfo(ctx); !technitium.IsInvalidToken(err) {
		t.Errorf("the single use token's second call = %v, want it refused", err)
	}

	// its sessions: the one signed in and the three tokens; one ended by the account itself, one by the administrator
	one, err = userOf(ctx, c, name, false)
	if err != nil {
		t.Fatal(err)
	}
	partial := func(tokenName string) string {
		t.Helper()
		for _, s := range one.Sessions {
			if s.TokenName == tokenName {
				return s.PartialToken
			}
		}
		t.Fatalf("the account has no token named %s among %+v", tokenName, one.Sessions)

		return ""
	}
	if len(one.Sessions) != 4 {
		t.Errorf("the account's sessions = %+v, want the one signed in and three tokens", one.Sessions)
	}
	if _, err := session.DeleteUserSession(ctx, technitium.DeleteUserSessionOptions{PartialToken: partial("it-password-made")}); err != nil {
		t.Errorf("DeleteUserSession = %v", err)
	}
	if _, err := c.DeleteSession(ctx, technitium.DeleteSessionOptions{PartialToken: partial("it-admin-made")}); err != nil {
		t.Errorf("DeleteSession = %v", err)
	}
	if after, err := userOf(ctx, c, name, false); err != nil || len(after.Sessions) != 2 {
		t.Errorf("after two were ended the account's sessions = %+v, %v", after.Sessions, err)
	}
	all, err := client.Record(c.ListSessions(ctx))
	if err != nil || !slices.ContainsFunc(all.Sessions, func(s technitium.UserSessionDetails) bool {
		return s.TokenName == "it-session-made" && s.PartialToken != "" && strings.HasPrefix(token, s.PartialToken)
	}) {
		t.Errorf("ListSessions = %+v, %v", all, err)
	}

	// its password, changed by itself under its session
	if _, err := session.ChangePassword(ctx, technitium.ChangePasswordOptions{Pass: "not its password", NewPass: newPass}); err == nil {
		t.Error("the password was changed without the one it had")
	}
	if _, err := session.ChangePassword(ctx, technitium.ChangePasswordOptions{Pass: pass, NewPass: newPass, Iterations: new(technitium.MinPasswordIterations)}); err != nil {
		t.Fatalf("ChangePassword = %v", err)
	}
	if _, _, err := login(ctx, c, name, pass, ""); err == nil {
		t.Error("the old password still signs in")
	}

	// a second factor: begun, switched on with a code made from its secret, asked for at signing in, and taken off
	setup, err := client.Record(session.Initialize2FA(ctx))
	if err != nil || setup.Secret == "" || setup.QrCodePngImage == "" || setup.TotpEnabled {
		t.Fatalf("Initialize2FA = %v with a secret of %d characters", err, len(setup.Secret))
	}
	if _, err := session.Enable2FA(ctx, technitium.Enable2FAOptions{Totp: "000000"}); err == nil {
		t.Error("a second factor was switched on with a made-up code")
	}
	if _, err := session.Enable2FA(ctx, technitium.Enable2FAOptions{Totp: code(t, setup.Secret, time.Now())}); err != nil {
		t.Fatalf("Enable2FA = %v", err)
	}
	if _, _, err := login(ctx, c, name, newPass, ""); err == nil {
		t.Error("the account signed in without its second factor")
	}
	again, who, err := login(ctx, c, name, newPass, code(t, setup.Secret, time.Now()))
	if err != nil || !who.TotpEnabled {
		t.Fatalf("signing in with a code = %+v, %v", who, err)
	}
	if _, err := again.Disable2FA(ctx); err != nil {
		t.Errorf("Disable2FA = %v", err)
	}
	if _, err := again.Logout(ctx); err != nil {
		t.Errorf("Logout = %v", err)
	}
	if _, err := again.GetUserProfileDetails(ctx); !technitium.IsInvalidToken(err) {
		t.Errorf("a session that was ended = %v, want its token refused", err)
	}

	// the administrator's changes: renamed, its password reset, switched off - which ends what it had open - and on
	changed, err := setUser(ctx, c, name, technitium.UserChange{NewUsername: name + "-renamed", DisplayName: "Renamed", SessionTimeoutSeconds: 1200, NewPassword: pass, MemberOfGroups: []string{"DNS Administrators"}})
	if err != nil || changed.Username != name+"-renamed" || changed.DisplayName != "Renamed" || changed.SessionTimeoutSeconds != 1200 || !slices.Equal(changed.MemberOfGroups, []string{"DNS Administrators"}) {
		t.Fatalf("SetUserDetails = %+v, %v", changed, err)
	}
	t.Cleanup(func() { _ = deleteUser(noCancel(t), c, name+"-renamed") })
	if _, _, err := login(ctx, c, name+"-renamed", pass, ""); err != nil {
		t.Errorf("the reset password does not sign in: %v", err)
	}
	// switched off, whoever was signed in as it is signed out; its API tokens are kept, and refused until it is back on
	if changed, err = setUser(ctx, c, name+"-renamed", technitium.UserChange{Disabled: new(true), MemberOfGroups: []string{}}); err != nil || !changed.Disabled || len(changed.MemberOfGroups) != 0 || len(changed.Sessions) != 1 || changed.Sessions[0].Type != technitium.SessionAPIToken {
		t.Errorf("switched off = %+v, %v", changed, err)
	}
	if _, err := byToken.GetSessionInfo(ctx); err == nil {
		t.Error("a token of an account that was switched off still works")
	}
	if _, _, err := login(ctx, c, name+"-renamed", pass, ""); err == nil {
		t.Error("an account that was switched off signed in")
	}
	if changed, err = setUser(ctx, c, name+"-renamed", technitium.UserChange{Disabled: new(false)}); err != nil || changed.Disabled {
		t.Errorf("switched on = %+v, %v", changed, err)
	}
	if s, err := client.Record(byToken.GetSessionInfo(ctx)); err != nil || s.Username != name+"-renamed" {
		t.Errorf("its token once it was back on = %+v, %v", s, err)
	}

	if err := deleteUser(ctx, c, name+"-renamed"); err != nil {
		t.Errorf("DeleteUser = %v", err)
	}
	if err := deleteUser(ctx, c, name+"-renamed"); err == nil {
		t.Error("the account was deleted twice")
	}
}
