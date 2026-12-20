package technitium

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// An answer read as it arrives comes out as encoding/json would read it whole: its lists, the fields beside them, a null list, an empty one, and
// the envelope's fields in any order.
func TestAnAnswerReadAsItArrivesIsReadWhole(t *testing.T) {
	t.Parallel()

	const records = `{"zone":{"name":"example.com","type":"Primary","dnssecStatus":"Unsigned"},"records":[
		{"name":"example.com","type":"NS","ttl":3600,"rData":{"nameServer":"ns1.example.com"},"glueRecords":["10.0.0.1","10.0.0.2"]},
		{"name":"a.example.com","type":"A","ttl":60,"disabled":true,"comments":"x","rData":{"ipAddress":"10.0.0.4"},"glueRecords":null},
		{"name":"b.example.com","type":"TXT","ttl":60,"rData":{"text":"v=spf1 -all","splitText":false},"glueRecords":[]}]}`
	const logPage = `{"pageNumber":2,"totalPages":9,"totalEntries":170,"entries":[{"rowNumber":21,"timestamp":"2026-12-20T02:49:00Z","clientIpAddress":"10.0.0.9","qname":"a.example.com","qtype":"A","answer":"10.0.0.4"}]}`

	for name, c := range map[string]struct {
		response string
		into     func() any
	}{
		"a zone's records":                 {records, func() any { return &ZoneRecords{} }},
		"a page of the query log":          {logPage, func() any { return &LogPage{} }},
		"a list of no rows":                {`{"zone":{"name":"example.com"},"records":[]}`, func() any { return &ZoneRecords{} }},
		"a null list":                      {`{"zone":{"name":"example.com"},"records":null}`, func() any { return &ZoneRecords{} }},
		"a list as the whole answer":       {`[{"name":"a.example.com","type":"A"},{"name":"b.example.com","type":"A"}]`, func() any { return &[]Record{} }},
		"settings, which are no record":    {`{"dnsServerDomain":"ns1","forwarders":["1.1.1.1"],"cacheMaximumEntries":10000}`, func() any { return &map[string]any{} }},
		"a field named by its Go name too": {`{"Zone":{"name":"example.com"},"Records":[{"name":"a.example.com"}]}`, func() any { return &ZoneRecords{} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want := c.into()
			if err := json.Unmarshal([]byte(c.response), want); err != nil {
				t.Fatal(err)
			}

			for _, answer := range []string{
				`{"response":` + c.response + `,"server":"ns1","status":"ok"}`,
				`{"status":"ok","server":"ns1","stackTrace":{"a":[1,[2]]},"response":` + c.response + `}`,
			} {
				got := c.into()
				if err := readAnswer("zones/records/get", strings.NewReader(answer), nil, got); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("read as it arrives = %+v, want %+v", got, want)
				}
			}
		})
	}
}

// A refusal is the server's error, and an answer that went wrong leaves what it was read into as it was.
func TestAnAnswerReadAsItArrivesThatFails(t *testing.T) {
	t.Parallel()

	kept := ZoneRecords{Zone: Zone{Name: "kept.example"}}
	for name, c := range map[string]struct {
		answer string
		says   string
	}{
		"a refusal":                 {`{"status":"error","errorMessage":"No such zone.","innerErrorMessage":"gone","server":"ns2"}`, "No such zone. (gone)"},
		"a refusal after an answer": {`{"response":{"records":[{"name":"a.example.com"}]},"status":"error","errorMessage":"Late."}`, "Late."},
		"ok and no answer":          {`{"status":"ok"}`, "sent nothing where an answer belongs"},
		"ok and a null answer":      {`{"status":"ok","response":null}`, "sent nothing where an answer belongs"},
		"no JSON":                   {`pong`, "not the API's JSON"},
		"cut off":                   {`{"status":"ok","response":{"records":[{"name":"a.exa`, "unexpected EOF"},
		"more after the answer":     {`{"status":"ok","response":{}} {}`, "more follows the answer"},
		"a row of the wrong kind":   {`{"status":"ok","response":{"records":["a.example.com"]}}`, "reading the answer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := kept
			err := readAnswer("zones/records/get", strings.NewReader(c.answer), []byte(c.answer), &got)
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("error = %v, want it to say %q", err, c.says)
			}
			if !reflect.DeepEqual(got, kept) {
				t.Errorf("what it was read into became %+v", got)
			}
		})
	}

	var apiErr *APIError
	if err := readAnswer("zones/list", strings.NewReader(`{"status":"error","errorMessage":"No.","server":"ns2"}`), nil, nil); !errors.As(err, &apiErr) || apiErr.Node != "ns2" {
		t.Errorf("a refusal of a call that wants no answer = %v, want the server's error from ns2", err)
	}
	if err := readAnswer("zones/delete", strings.NewReader(`{"status":"ok","response":{"big":[1,2,3]}}`), nil, nil); err != nil {
		t.Errorf("an ok to a call that wants no answer = %v", err)
	}
}
