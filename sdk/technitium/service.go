package technitium

import (
	"cmp"
	"strings"

	"github.com/katbyte/go-kt/version"
	"github.com/katbyte/pandorest/client"
)

// service is what is Technitium's own about being talked to, which the base client every generated method sends through is made from (see New):
// what it is called, and how it says a call was refused. This file is written by hand and lives beside the generated ones; everything else in
// the package is pandorest's.
var service = client.Service{
	Name:      "Technitium",
	UserAgent: "technitium-mcp/" + version.Version,
	Example:   "http://nas:5380", //nolint:revive // the console answers plain HTTP on 5380 until it is given a certificate
	// it answers every call 200, and says in status whether it worked; the server that answered is worth keeping, in a cluster
	Outcome: &client.Outcome{
		Field: "status",
		//nolint:gosec // G101: the names of the server's refusals, not credentials
		Failures: map[string]string{
			"error":         "the server refused the call",
			"invalid-token": "the API token was refused: it is wrong, its session was deleted, or the server is older than 15.0 and does not read the Authorization header",
			"2fa-required":  "the account asks for a one-time code, which an API token never needs: use a token made under Administration, Sessions",
		},
		Message:  "errorMessage",
		Details:  []string{"innerErrorMessage", "server"},
		Describe: describe,
		Again:    busy,
	},
	// the calls about the session answer beside status, not under response
	BareAnswers: true,
	// passwords under short names, one-time codes, a second factor's secret as a picture, private keys, and transfer keys with their secrets
	SecretNames: []string{"pass", "newPass", "token", "totp", "primaryNodeTotp", "qrCodePngImage", "pemKskPrivateKey", "pemZskPrivateKey", "pemPrivateKey", "tsigKeys"},
	// a redirect means something sits in front of the API: the console's own move to https, a proxy, a login page
	RedirectAdvice: "set the server url to the address the Technitium web console itself answers on",
	WebPageAdvice:  "check the server url",
	// a whole zone of a few hundred thousand records fits
	MaxResponse: 64 << 20,
}

// describe is a refusal as the tools have always said one, which people and models read: the call, the server's own words, the cause under
// them, and for a refused token what to do about it. zones/list: Access was denied.
func describe(e *client.OutcomeError) string {
	msg := strings.TrimPrefix(e.Path, "/api/") + ": " + cmp.Or(e.Message, "the server answered "+e.Value)
	if inner := e.Details["innerErrorMessage"]; inner != "" && inner != e.Message {
		msg += " (" + inner + ")"
	}
	if e.Value != "error" && e.Meaning != "" {
		msg += " (" + e.Meaning + ")"
	}

	return msg
}

// busy reports whether a read was refused because the server was changing what it was asked for: a zone read while a record is written to it
// is refused in the server's own words, and read again a moment later is given whole.
func busy(e *client.OutcomeError) bool {
	return strings.Contains(e.Message, "Operation is not valid due to the current state of the object")
}

// IsInvalidToken reports whether err is the server refusing the API token.
func IsInvalidToken(err error) bool {
	return client.OutcomeValue(err) == "invalid-token"
}
