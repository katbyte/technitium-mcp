package main

import (
	"github.com/katbyte/pandorest"
	"github.com/katbyte/pandorest/config"
	"github.com/katbyte/pandorest/importer/workarounds"
)

// services is the one API generated here, from the document spec writes.
var services = []config.Service{{
	Name:    service,
	Package: "technitium",
	Output:  "sdk/technitium",
	// the document is this repository's own, and each operationId is the call's title in the API document: ListZones
	Naming: config.OperationIDNaming,
	Auth:   "Bearer",
	// a field the document requires is always there: an answer keeps its zero when encoded again, and a change always sends it
	SendRequired: true,
	// what is Technitium's own about being talked to is sdk/technitium/service.go, written by hand beside the generated files
	ClientService: "service",
	// every answer but a few is under response, beside the status that says whether the call worked
	AnswerIn: "response",
	NewDoc:   "New returns a client for the Technitium DNS Server at baseURL (scheme, host and port) that authenticates with an API token, made\nunder Administration → Sessions, or a session's token. The options are the base client's: client.WithLog to trace what is sent,\nclient.WithTransport to send it through a transport of the caller's own.",
	Notes:    "Technitium answers every call 200, and says in the answer whether it worked: a refusal is a *client.OutcomeError holding its message.\nA change sends its fields in the body, so a password or a key stays out of the web address.",
	// a change's fields go in the body, never the address
	FormFields: true,
	// a record's data and the server's settings are set by the names the server knows them by
	OptionsByName: true,
	// .NET writes a time with as many decimals as it needs and a zone, or no zone for one of no kind, as its "never" is
	Dates: config.Dates{Send: "2006-01-02T15:04:05.9999999Z07:00", Read: []string{"2006-01-02T15:04:05.9999999"}},
	// the two lists that page count from 1
	Paging:  &config.Paging{Start: "pageNumber", Limit: "zonesPerPage", Items: "zones", Total: "totalZones", ByPage: true},
	Pagings: []config.Paging{{Start: "pageNumber", Limit: "entriesPerPage", Items: "entries", Total: "totalEntries", ByPage: true}},
}}

// fixes say what the document spec writes cannot.
var fixes = []workarounds.Workaround{}

// generation is what sdk/technitium is generated from.
func generation() pandorest.Config {
	return pandorest.Config{Services: services, Workarounds: fixes}
}
