package technitium_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// This file is written by hand, beside the generated tests.

// Options built by hand refuse what the server would refuse, or would take as something else, before anything is sent.
func TestOptionsRefuseWhatIsMissing(t *testing.T) {
	t.Parallel()

	// errOf is the error of options built: the options themselves are not looked at
	errOf := func(_ any, err error) error { return err }
	ecdsa := technitium.KeyOptions{Algorithm: technitium.AlgorithmECDSA, Curve: "P256"}
	for name, err := range map[string]error{
		"signing without a zone":             errOf(technitium.Signing{KeyOptions: ecdsa}.Options("")),
		"signing without an algorithm":       errOf(technitium.Signing{}.Options("z.test")),
		"RSA without a hash":                 errOf(technitium.Signing{Algorithm: technitium.AlgorithmRSA}.Options("z.test")),
		"ECDSA without a curve":              errOf(technitium.Signing{Algorithm: technitium.AlgorithmECDSA}.Options("z.test")),
		"RSA without key sizes":              errOf(technitium.Signing{Algorithm: technitium.AlgorithmRSA, HashAlgorithm: "SHA256"}.Options("z.test")),
		"a key without its type":             errOf(technitium.NewSigningKey{KeyOptions: ecdsa}.Options("z.test")),
		"an RSA key without its size":        errOf(technitium.NewSigningKey{Algorithm: technitium.AlgorithmRSA, HashAlgorithm: "SHA256", KeyType: technitium.ZoneSigningKey}.Options("z.test")),
		"a rollover without a key":           errOf(technitium.KeyRollover("z.test", 0, 30)),
		"a rollover past a year":             errOf(technitium.KeyRollover("z.test", 1234, 366)),
		"a single sign-on user, unnamed":     errOf(technitium.SSOUserOptions("", "sub-1", "", nil)),
		"a single sign-on user, unknown":     errOf(technitium.SSOUserOptions("it-sso", "", "", nil)),
		"a change to no single sign-on user": errOf(technitium.SSOUserChangeOptions("", "x", "", nil)),
		"a change of nothing":                errOf(technitium.SSOUserChangeOptions("it-sso", "", "", nil)),
	} {
		if err == nil {
			t.Errorf("%s was taken", name)
		}
	}

	signing, err := technitium.Signing{KeyOptions: ecdsa, DNSKeyTTL: 3600, NXProof: technitium.ProofNSEC3, Iterations: 1}.Options("z.test")
	if err != nil || signing.DnsKeyTtl != "3600" || signing.Iterations == nil || *signing.Iterations != 1 || signing.KskKeySize != nil {
		t.Errorf("signing = %+v, %v", signing, err)
	}
	rollover, err := technitium.KeyRollover("z.test", 1234, 0)
	if err != nil || *rollover.KeyTag != 1234 || *rollover.RolloverDays != 0 {
		t.Errorf("a rollover of never = %+v, %v", rollover, err)
	}
	user, err := technitium.SSOUserChangeOptions("it-sso", "", "", []string{"Everyone", "DNS Administrators"})
	if err != nil || user.MemberOfGroups == nil || *user.MemberOfGroups != "Everyone,DNS Administrators" {
		t.Errorf("a change of groups = %+v, %v", user, err)
	}
}

// A file the server will not give is answered with a refusal in its place, which is the call's error, worded as every other; a file that is JSON is
// the file.
func TestARefusedFile(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.URL.Query().Get("zone") == "nowhere.test" {
			_, _ = io.WriteString(w, `{"status":"error","errorMessage":"No such zone was found: nowhere.test"}`)

			return
		}
		_, _ = io.WriteString(w, `{"zones":[]}`)
	}))
	t.Cleanup(server.Close)
	c, err := technitium.New(server.URL, "a-token")
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.ExportZone(t.Context(), technitium.ExportZoneOptions{Zone: "nowhere.test"})
	var refused *client.OutcomeError
	if !errors.As(err, &refused) || refused.Message != "No such zone was found: nowhere.test" || err.Error() != "zones/export: No such zone was found: nowhere.test" {
		t.Errorf("a refusal = %v", err)
	}
	res, err := c.ExportZone(t.Context(), technitium.ExportZoneOptions{Zone: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := res.Bytes(1 << 20); err != nil || string(got) != `{"zones":[]}` {
		t.Errorf("a file that is JSON = %q, %v", got, err)
	}
}

// A time is read as the server writes it, and the time it writes for never is no time.
func TestTimes(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]bool{`"2025-05-01T10:00:00.1234567Z"`: true, `"2025-05-01T10:00:00Z"`: true, `"2025-05-01T10:00:00.5+10:00"`: true, `"2025-05-01T10:00:00"`: true, `"0001-01-01T00:00:00"`: false, `""`: false, `null`: false} {
		var got technitium.Time
		if err := json.Unmarshal([]byte(in), &got); err != nil || got.IsZero() == want {
			t.Errorf("%s read as %v, %v", in, got, err)
		}
	}
	var bad technitium.Time
	if err := json.Unmarshal([]byte(`"soon"`), &bad); err == nil {
		t.Errorf(`"soon" read as %v`, bad)
	}
}
