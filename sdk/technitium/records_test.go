package technitium_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

// This file is written by hand, beside the generated tests.

// record is a record as the server writes one.
func record(t *testing.T, raw string) *technitium.Record {
	t.Helper()

	var rec technitium.Record
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}

	return &rec
}

// formOf is what a call's options send.
func formOf(options interface{ ToForm() *client.QueryParams }) url.Values {
	return options.ToForm().Values()
}

// recordParams are what a call sends without what every record call carries, as name=value in the order of their names.
func recordParams(sent url.Values) string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(sent)) {
		if !slices.Contains([]string{"domain", "type", "zone", "ttl", "disable", "comments", "expiryTtl"}, name) {
			out = append(out, name+"="+sent.Get(name))
		}
	}

	return strings.Join(out, " ")
}

// Every type the server has a layout for is read from one line, added, changed and deleted with the parameters the server reads for the type,
// from the data as the server gives it back.
func TestEveryRecordTypeIsWritten(t *testing.T) {
	t.Parallel()

	const hash = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
	for recordType, tc := range map[string]struct {
		// value is the record on one line, read is its data as a server gives it back, and the rest are the parameters each call must carry
		value                   string
		read                    string
		added, changed, deleted string
	}{
		"A":     {"10.0.0.4", `{"ipAddress":"10.0.0.4"}`, "ipAddress=10.0.0.4", "ipAddress=10.0.0.4 newIpAddress=10.0.0.4", "ipAddress=10.0.0.4"},
		"NS":    {"ns1.example.com", `{"nameServer":"ns1.example.com"}`, "nameServer=ns1.example.com", "glue=10.0.0.2,10.0.0.3 nameServer=ns1.example.com newNameServer=ns1.example.com", "nameServer=ns1.example.com"},
		"CNAME": {"a.example.com", `{"cname":"a.example.com"}`, "cname=a.example.com", "cname=a.example.com", ""},
		"PTR":   {"x.example.com", `{"ptrName":"x.example.com"}`, "ptrName=x.example.com", "newPtrName=x.example.com ptrName=x.example.com", "ptrName=x.example.com"},
		"DNAME": {"other.example", `{"dname":"other.example"}`, "dname=other.example", "dname=other.example", ""},
		"MX":    {"10 mail.example.com", `{"preference":10,"exchange":"mail.example.com"}`, "exchange=mail.example.com preference=10", "exchange=mail.example.com newExchange=mail.example.com newPreference=10 preference=10", "exchange=mail.example.com preference=10"},
		"TXT":   {"v=spf1 -all", `{"text":"v=spf1 -all","splitText":false,"characterStrings":["v=spf1 -all"],"characterStringsBase64":["dj1zcGYxIC1hbGw="]}`, "text=v=spf1 -all", "characterStringsBase64=dj1zcGYxIC1hbGw= newCharacterStringsBase64=dj1zcGYxIC1hbGw=", "characterStringsBase64=dj1zcGYxIC1hbGw="},
		"RP":    {"admin@example.com info.example.com", `{"mailbox":"admin@example.com","txtDomain":"info.example.com"}`, "mailbox=admin@example.com txtDomain=info.example.com", "mailbox=admin@example.com newMailbox=admin@example.com newTxtDomain=info.example.com txtDomain=info.example.com", "mailbox=admin@example.com txtDomain=info.example.com"},
		"SRV":   {"1 2 5060 a.example.com", `{"priority":1,"weight":2,"port":5060,"target":"a.example.com"}`, "port=5060 priority=1 target=a.example.com weight=2", "newPort=5060 newPriority=1 newTarget=a.example.com newWeight=2 port=5060 priority=1 target=a.example.com weight=2", "port=5060 priority=1 target=a.example.com weight=2"},
		// what may be nothing is left out when it is, which the server reads as nothing
		"NAPTR": {`100 10 "S" "SIP+D2U" "" _sip._udp.example.com`, `{"order":100,"preference":10,"flags":"S","services":"SIP+D2U","regexp":"","replacement":"_sip._udp.example.com"}`, "naptrFlags=S naptrOrder=100 naptrPreference=10 naptrReplacement=_sip._udp.example.com naptrServices=SIP+D2U", "naptrFlags=S naptrNewFlags=S naptrNewOrder=100 naptrNewPreference=10 naptrNewReplacement=_sip._udp.example.com naptrNewServices=SIP+D2U naptrOrder=100 naptrPreference=10 naptrReplacement=_sip._udp.example.com naptrServices=SIP+D2U", "naptrFlags=S naptrOrder=100 naptrPreference=10 naptrReplacement=_sip._udp.example.com naptrServices=SIP+D2U"},
		"DS":    {"12345 ECDSAP256SHA256 SHA256 " + hash, `{"keyTag":12345,"algorithm":"ECDSAP256SHA256","algorithmNumber":13,"digestType":"SHA256","digestTypeNumber":2,"digest":"` + hash + `"}`, "algorithm=ECDSAP256SHA256 digest=" + hash + " digestType=SHA256 keyTag=12345", "algorithm=ECDSAP256SHA256 digest=" + hash + " digestType=SHA256 keyTag=12345 newAlgorithm=ECDSAP256SHA256 newDigest=" + hash + " newDigestType=SHA256 newKeyTag=12345", "algorithm=ECDSAP256SHA256 digest=" + hash + " digestType=SHA256 keyTag=12345"},
		"SSHFP": {"Ed25519 SHA256 " + hash, `{"algorithm":"Ed25519","fingerprintType":"SHA256","fingerprint":"` + hash + `"}`, "sshfpAlgorithm=Ed25519 sshfpFingerprint=" + hash + " sshfpFingerprintType=SHA256", "newSshfpAlgorithm=Ed25519 newSshfpFingerprint=" + hash + " newSshfpFingerprintType=SHA256 sshfpAlgorithm=Ed25519 sshfpFingerprint=" + hash + " sshfpFingerprintType=SHA256", "sshfpAlgorithm=Ed25519 sshfpFingerprint=" + hash + " sshfpFingerprintType=SHA256"},
		"TLSA":  {"DANE-EE SPKI SHA2-256 " + hash, `{"certificateUsage":"DANE-EE","selector":"SPKI","matchingType":"SHA2-256","certificateAssociationData":"` + hash + `"}`, "tlsaCertificateAssociationData=" + hash + " tlsaCertificateUsage=DANE-EE tlsaMatchingType=SHA2-256 tlsaSelector=SPKI", "newTlsaCertificateAssociationData=" + hash + " newTlsaCertificateUsage=DANE-EE newTlsaMatchingType=SHA2-256 newTlsaSelector=SPKI tlsaCertificateAssociationData=" + hash + " tlsaCertificateUsage=DANE-EE tlsaMatchingType=SHA2-256 tlsaSelector=SPKI", "tlsaCertificateAssociationData=" + hash + " tlsaCertificateUsage=DANE-EE tlsaMatchingType=SHA2-256 tlsaSelector=SPKI"},
		"SVCB":  {"1 h.example.com alpn=h2,h3 port=53443", `{"svcPriority":1,"svcTargetName":"h.example.com","svcParams":{"alpn":"h2,h3","port":"53443"},"autoIpv4Hint":false,"autoIpv6Hint":false}`, "svcParams=alpn|h2,h3|port|53443 svcPriority=1 svcTargetName=h.example.com", "autoIpv4Hint=false autoIpv6Hint=false newSvcParams=alpn|h2,h3|port|53443 newSvcPriority=1 newSvcTargetName=h.example.com svcParams=alpn|h2,h3|port|53443 svcPriority=1 svcTargetName=h.example.com", "svcParams=alpn|h2,h3|port|53443 svcPriority=1 svcTargetName=h.example.com"},
		// the root as a target is read back as nothing and sent as a dot, and no parameters are sent as false
		"HTTPS": {"1 .", `{"svcPriority":1,"svcTargetName":"","svcParams":{},"autoIpv4Hint":true,"autoIpv6Hint":false}`, "svcParams=false svcPriority=1 svcTargetName=.", "autoIpv4Hint=true autoIpv6Hint=false newSvcParams=false newSvcPriority=1 newSvcTargetName=. svcParams=false svcPriority=1 svcTargetName=.", "svcParams=false svcPriority=1 svcTargetName=."},
		"URI":   {"10 1 https://example.com/", `{"priority":10,"weight":1,"uri":"https://example.com/"}`, "uri=https://example.com/ uriPriority=10 uriWeight=1", "newUri=https://example.com/ newUriPriority=10 newUriWeight=1 uri=https://example.com/ uriPriority=10 uriWeight=1", "uri=https://example.com/ uriPriority=10 uriWeight=1"},
		"CAA":   {"0 issue letsencrypt.org", `{"flags":0,"tag":"issue","value":"letsencrypt.org"}`, "flags=0 tag=issue value=letsencrypt.org", "flags=0 newFlags=0 newTag=issue newValue=letsencrypt.org tag=issue value=letsencrypt.org", "flags=0 tag=issue value=letsencrypt.org"},
		"ANAME": {"a.example.com", `{"aname":"a.example.com"}`, "aname=a.example.com", "aname=a.example.com newAName=a.example.com", "aname=a.example.com"},
		// what a forwarder is reached through is sent with every change: the server resets what an update leaves out
		"FWD": {"Tls 9.9.9.9", `{"protocol":"Tls","forwarder":"9.9.9.9","priority":5,"dnssecValidation":true,"proxyType":"NoProxy"}`, "forwarder=9.9.9.9 protocol=Tls", "dnssecValidation=true forwarder=9.9.9.9 forwarderPriority=5 newForwarder=9.9.9.9 newProtocol=Tls protocol=Tls proxyType=NoProxy", "forwarder=9.9.9.9 protocol=Tls"},
		// an app's name may hold spaces; which app and which part cannot be changed, only what it is told
		"APP": {"Split Horizon SplitHorizon.SimpleAddress", `{"appName":"Split Horizon","classPath":"SplitHorizon.SimpleAddress","data":"{\"public\":[\"203.0.113.4\"]}"}`, "appName=Split Horizon classPath=SplitHorizon.SimpleAddress", `appName=Split Horizon classPath=SplitHorizon.SimpleAddress recordData={"public":["203.0.113.4"]}`, ""},
		// a type the server has no layout for is its bytes in hex
		"LOC": {"01:02:03", `{"value":"01:02:03"}`, "rdata=01:02:03", "newRData=01:02:03 rdata=01:02:03", "rdata=01:02:03"},
	} {
		t.Run(recordType, func(t *testing.T) {
			t.Parallel()

			data, err := technitium.ParseValue(recordType, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			added, err := technitium.NewRecord{Zone: "example.com", Name: "x.example.com", Type: recordType, TTL: 300, Data: data}.Options()
			if err != nil {
				t.Fatal(err)
			}
			if got := recordParams(formOf(added)); got != tc.added {
				t.Errorf("added with\n  %s\nwant\n  %s", got, tc.added)
			}

			// the value on one line is the same read from the server as parsed, which is how a tool knows a record it was asked for
			held := record(t, `{"name":"x.example.com","type":"`+recordType+`","ttl":300,"rData":`+tc.read+`,"glueRecords":["10.0.0.2","10.0.0.3"]}`)
			if got, want := held.Value(), data.Value(recordType); got != want || got != tc.value {
				t.Errorf("Value() = %q from the server and %q as parsed, want %q", got, want, tc.value)
			}

			// changed with nothing changed but its TTL: every field is sent as it was, its options with it
			want := technitium.UpdateOf(held)
			want.TTL = 600
			changed, err := want.Options("example.com", held)
			if err != nil {
				t.Fatal(err)
			}
			if got := recordParams(formOf(changed)); got != tc.changed {
				t.Errorf("changed with\n  %s\nwant\n  %s", got, tc.changed)
			}
			if got := formOf(changed).Get("ttl"); got != "600" {
				t.Errorf("changed with ttl %q", got)
			}

			deleted, err := held.DeleteOptions("example.com", false)
			if err != nil {
				t.Fatal(err)
			}
			if got := recordParams(formOf(deleted)); got != tc.deleted {
				t.Errorf("deleted with\n  %s\nwant\n  %s", got, tc.deleted)
			}
		})
	}
}

// What is an option of a record and no part of its value is sent when it is given, under the name the server reads it back as or the one it
// takes.
func TestRecordOptions(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		rec  technitium.NewRecord
		want string
	}{
		"an address with its PTR, the zone for it and the hints":  {technitium.NewRecord{Name: "x.example.com", Type: "A", Data: technitium.RData{"ipAddress": "10.0.0.4"}, PTR: true, CreatePTRZone: true, UpdateSVCBHints: true, Overwrite: true}, "createPtrZone=true ipAddress=10.0.0.4 overwrite=true ptr=true updateSvcbHints=true"},
		"a name server with glue":                                 {technitium.NewRecord{Name: "sub.example.com", Type: "NS", Data: technitium.RData{"nameServer": "ns.sub.example.com", "glue": "10.0.0.9"}}, "glue=10.0.0.9 nameServer=ns.sub.example.com"},
		"text split at its line ends":                             {technitium.NewRecord{Name: "x.example.com", Type: "TXT", Data: technitium.RData{"text": "one\ntwo", "splitText": true}}, "splitText=true text=one\ntwo"},
		"text as its strings exactly":                             {technitium.NewRecord{Name: "x.example.com", Type: "TXT", Data: technitium.RData{"characterStringsBase64": []string{"b25l", "dHdv"}}}, "characterStringsBase64=b25l,dHdv"},
		"a forwarder through a proxy, by the names it is sent as": {technitium.NewRecord{Name: "x.example.com", Type: "FWD", Data: technitium.RData{"protocol": "Https", "forwarder": "https://dns.example/dns-query", "forwarderPriority": 2, "dnssecValidation": true, "proxyType": "Socks5", "proxyAddress": "10.0.0.9", "proxyPort": 1080, "proxyUsername": "u", "proxyPassword": "pr0xy-5ecre7"}}, "dnssecValidation=true forwarder=https://dns.example/dns-query forwarderPriority=2 protocol=Https proxyAddress=10.0.0.9 proxyPassword=pr0xy-5ecre7 proxyPort=1080 proxyType=Socks5 proxyUsername=u"},
		"an app with what it is told":                             {technitium.NewRecord{Name: "x.example.com", Type: "APP", Data: technitium.RData{"appName": "Split Horizon", "classPath": "SplitHorizon.SimpleAddress", "recordData": `{"private":["10.0.0.4"]}`}}, `appName=Split Horizon classPath=SplitHorizon.SimpleAddress recordData={"private":["10.0.0.4"]}`},
		"a service that keeps its own hints":                      {technitium.NewRecord{Name: "x.example.com", Type: "HTTPS", Data: technitium.RData{"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn=h2", "autoIpv4Hint": true, "autoIpv6Hint": true}}, "autoIpv4Hint=true autoIpv6Hint=true svcParams=alpn|h2 svcPriority=1 svcTargetName=."},
	} {
		if options, err := tc.rec.Options(); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got := recordParams(formOf(options)); got != tc.want {
			t.Errorf("%s: added with\n  %s\nwant\n  %s", name, got, tc.want)
		}
	}

	// a forwarder that goes through a proxy is changed with the proxy sent again, password and all: the server resets what is left out
	forwarder := record(t, `{"name":"x.example.com","type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.53","priority":0,"dnssecValidation":false,"proxyType":"Socks5","proxyAddress":"192.0.2.9","proxyPort":1080,"proxyUsername":"u","proxyPassword":"pr0xy-5ecre7"}}`)
	through, err := technitium.UpdateOf(forwarder).Options("", forwarder)
	if err != nil {
		t.Fatal(err)
	}
	if got := recordParams(formOf(through)); got != "dnssecValidation=false forwarder=192.0.2.53 forwarderPriority=0 newForwarder=192.0.2.53 newProtocol=Udp protocol=Udp proxyAddress=192.0.2.9 proxyPassword=pr0xy-5ecre7 proxyPort=1080 proxyType=Socks5 proxyUsername=u" {
		t.Errorf("a forwarder through a proxy was changed with %s", got)
	}
	if shown := forwarder.Options(); shown["proxyPassword"] != "" || shown["proxyUsername"] != "u" {
		t.Errorf("a forwarder's options as shown = %v, want the password left out", shown)
	}

	// a TXT record's text changed: the record is named by its strings as they are, and given its new text
	held := record(t, `{"name":"x.example.com","type":"TXT","ttl":300,"rData":{"text":"onetwo","splitText":true,"characterStringsBase64":["b25l","dHdv"]}}`)
	want := technitium.UpdateOf(held)
	want.Data["text"] = "three"
	want.PTR, want.CreatePTRZone, want.UpdateSVCBHints = true, true, true
	changed, err := want.Options("", held)
	if err != nil {
		t.Fatal(err)
	}
	if got := recordParams(formOf(changed)); got != "characterStringsBase64=b25l,dHdv createPtrZone=true newSplitText=true newText=three ptr=true updateSvcbHints=true" {
		t.Errorf("a TXT record's text was changed with %s", got)
	}
}

// A record's options are read by the names the API takes them under, and set under them, whatever the server calls each when it gives it back.
func TestRecordOptionsByName(t *testing.T) {
	t.Parallel()

	held := record(t, `{"type":"FWD","rData":{"protocol":"Udp","forwarder":"192.0.2.53","priority":5,"dnssecValidation":true,"proxyType":"NoProxy"}}`)
	if got := held.Options(); len(got) != 3 || got["forwarderPriority"] != "5" || got["dnssecValidation"] != "true" || got["proxyType"] != "NoProxy" {
		t.Errorf("a forwarder's options = %v", got)
	}
	ns := record(t, `{"type":"NS","rData":{"nameServer":"ns.example.com"},"glueRecords":["192.0.2.2","192.0.2.3"]}`)
	if got := ns.Options(); got["glue"] != "192.0.2.2,192.0.2.3" {
		t.Errorf("a name server's options = %v", got)
	}
	if got := record(t, `{"type":"A","rData":{"ipAddress":"192.0.2.4"}}`).Options(); len(got) != 0 || len(technitium.OptionNames("A")) != 0 {
		t.Errorf("an address has options: %v", got)
	}
	if got := technitium.OptionNames("APP"); !slices.Equal(got, []string{"recordData"}) {
		t.Errorf("an APP record's options = %v", got)
	}

	data := technitium.UpdateOf(held).Data
	if err := technitium.SetOption(data, "FWD", "forwarderPriority", "7"); err != nil || data["priority"] != "7" || data["forwarderPriority"] != nil {
		t.Errorf("SetOption = %v, leaving %v", err, data)
	}
	for want, call := range map[string]error{
		"a FWD record has no option named glue: it has forwarderPriority": technitium.SetOption(data, "FWD", "glue", "x"),
		"a MX record has no options beside its value":                     technitium.SetOption(data, "MX", "glue", "x"),
	} {
		if call == nil || !strings.Contains(call.Error(), want) {
			t.Errorf("SetOption = %v, want %q in it", call, want)
		}
	}
}

// An update sends which record it is, by its data as it is, and everything it is to be afterwards: the server resets a TTL, a comment or a
// disabled state an update leaves out, so none is ever left out.
func TestUpdateRecord(t *testing.T) {
	t.Parallel()

	current := record(t, `{"name":"a.example.com","type":"A","ttl":300,"comments":"the emby vm","rData":{"ipAddress":"10.0.0.4"}}`)
	want := technitium.UpdateOf(current)
	want.Data["ipAddress"], want.Name, want.Disabled = "10.0.0.7", "b.example.com", true
	if current.RData.IpAddress != "10.0.0.4" {
		t.Fatal("changing what UpdateOf returned changed the record it was made from")
	}
	options, err := want.Options("example.com", current)
	if err != nil {
		t.Fatal(err)
	}
	sent := formOf(options)
	for param, value := range map[string]string{"zone": "example.com", "domain": "a.example.com", "newDomain": "b.example.com", "type": "A", "ipAddress": "10.0.0.4", "newIpAddress": "10.0.0.7", "ttl": "300", "disable": "true", "comments": "the emby vm", "expiryTtl": "0"} {
		if sent.Get(param) != value {
			t.Errorf("the record was updated with %s=%q, want %q (%v)", param, sent.Get(param), value, sent)
		}
	}

	// a record changed in nothing but its TTL still says what it keeps, and is not renamed to the name it has
	same := technitium.UpdateOf(current)
	same.TTL = 600
	options, err = same.Options("", current)
	if err != nil {
		t.Fatal(err)
	}
	if sent := formOf(options); sent.Has("newDomain") || sent.Has("zone") || sent.Get("ttl") != "600" || sent.Get("comments") != "the emby vm" || sent.Get("disable") != "false" || sent.Get("newIpAddress") != "10.0.0.4" {
		t.Errorf("a TTL alone was changed with %v", sent)
	}

	// each type's new data goes in the parameters the API names for it
	for name, tc := range map[string]struct {
		current string
		want    technitium.RData
		params  map[string]string
	}{
		"MX":    {`{"preference":10,"exchange":"old.example.com"}`, technitium.RData{"preference": 20, "exchange": "new.example.com"}, map[string]string{"preference": "10", "exchange": "old.example.com", "newPreference": "20", "newExchange": "new.example.com"}},
		"SRV":   {`{"priority":1,"weight":2,"port":80,"target":"a.example.com"}`, technitium.RData{"priority": 3, "weight": 4, "port": 443, "target": "b.example.com"}, map[string]string{"newPriority": "3", "newWeight": "4", "newPort": "443", "newTarget": "b.example.com", "target": "a.example.com"}},
		"TXT":   {`{"text":"old"}`, technitium.RData{"text": "new text"}, map[string]string{"text": "old", "newText": "new text"}},
		"NS":    {`{"nameServer":"ns1"}`, technitium.RData{"nameServer": "ns2"}, map[string]string{"nameServer": "ns1", "newNameServer": "ns2"}},
		"PTR":   {`{"ptrName":"a.example.com"}`, technitium.RData{"ptrName": "b.example.com"}, map[string]string{"ptrName": "a.example.com", "newPtrName": "b.example.com"}},
		"ANAME": {`{"aname":"a.example.com"}`, technitium.RData{"aname": "b.example.com"}, map[string]string{"aname": "a.example.com", "newAName": "b.example.com"}},
		"CAA":   {`{"flags":0,"tag":"issue","value":"a.org"}`, technitium.RData{"flags": 0, "tag": "issue", "value": "b.org"}, map[string]string{"value": "a.org", "newValue": "b.org", "newTag": "issue", "newFlags": "0"}},
		// a name's one CNAME, or DNAME, is named by nothing but the name
		"CNAME": {`{"cname":"a.example.com"}`, technitium.RData{"cname": "b.example.com"}, map[string]string{"cname": "b.example.com"}},
		"DNAME": {`{"dname":"a.example.com"}`, technitium.RData{"dname": "b.example.com"}, map[string]string{"dname": "b.example.com"}},
	} {
		rec := record(t, `{"name":"x.example.com","type":"`+name+`","ttl":60,"rData":`+tc.current+`}`)
		change := technitium.UpdateOf(rec)
		change.Data = tc.want
		options, err := change.Options("", rec)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}
		sent := formOf(options)
		for param, value := range tc.params {
			if sent.Get(param) != value {
				t.Errorf("%s was updated with %s=%q, want %q (%v)", name, param, sent.Get(param), value, sent)
			}
		}
	}

	// what cannot be sent whole is refused
	for name, tc := range map[string]struct {
		current string
		want    technitium.RData
	}{
		"no name":                {`{"type":"A","rData":{"ipAddress":"10.0.0.4"}}`, technitium.RData{"ipAddress": "10.0.0.7"}},
		"which record is unsaid": {`{"name":"a.example.com","type":"A"}`, technitium.RData{"ipAddress": "10.0.0.7"}},
		"no new data":            {`{"name":"a.example.com","type":"A","rData":{"ipAddress":"10.0.0.4"}}`, technitium.RData{}},
		"a type it cannot write": {`{"name":"a.example.com","type":"NSEC3","rData":{"salt":"AB"}}`, technitium.RData{"salt": "CD"}},
	} {
		if _, err := (technitium.RecordUpdate{Data: tc.want}).Options("", record(t, tc.current)); err == nil {
			t.Errorf("%s: the update was made", name)
		}
	}
}

// A record is added with its PTR, and with a time after which the server deletes it, when asked.
func TestAddRecordWithItsPTR(t *testing.T) {
	t.Parallel()

	options, err := technitium.NewRecord{Name: "a.example.com", Type: "A", PTR: true, ExpiryTTL: 86400, Data: technitium.RData{"ipAddress": "10.0.0.4"}}.Options()
	if err != nil {
		t.Fatal(err)
	}
	if sent := formOf(options); sent.Get("ptr") != "true" || sent.Get("expiryTtl") != "86400" {
		t.Errorf("the record was added with %v", sent)
	}
}

// An SOA is changed with every field sent, its serial as it stands, and its TTL and comment kept.
func TestSOAOptions(t *testing.T) {
	t.Parallel()

	held := record(t, `{"name":"example.com","type":"SOA","ttl":900,"comments":"apex","rData":{"primaryNameServer":"ns1.example.com","responsiblePerson":"hostmaster.example.com","serial":4000000000,"refresh":900,"retry":300,"expire":604800,"minimum":0,"useSerialDateScheme":false}}`)
	soa := held.SOA()
	if soa.Serial != 4000000000 || soa.Minimum != 0 || held.Value() != "ns1.example.com hostmaster.example.com 4000000000 900 300 604800 0" {
		t.Fatalf("SOA() = %+v, Value() = %q", soa, held.Value())
	}
	soa.Refresh, soa.SerialByDate = 3600, true
	options, err := soa.Options("example.com", held)
	if err != nil {
		t.Fatal(err)
	}
	if got := recordParams(formOf(options)); got != "expire=604800 minimum=0 primaryNameServer=ns1.example.com refresh=3600 responsiblePerson=hostmaster.example.com retry=300 serial=4000000000 useSerialDateScheme=true" {
		t.Errorf("an SOA was changed with %s", got)
	}
	if sent := formOf(options); sent.Get("ttl") != "900" || sent.Get("comments") != "apex" {
		t.Errorf("an SOA was changed with %v", sent)
	}
}

// A record the server gives and never takes is shown with every field it has, even one at 0.
func TestReadOnlyRecordValue(t *testing.T) {
	t.Parallel()

	nsec3 := record(t, `{"type":"NSEC3PARAM","rData":{"hashAlgorithm":"SHA1","flags":"None","iterations":0,"salt":""}}`)
	if got := nsec3.Value(); got != "flags=None hashAlgorithm=SHA1 iterations=0 salt=" {
		t.Errorf("an NSEC3PARAM record = %q", got)
	}
}

// A value on one line reads back into the data it was written from.
func TestParseValue(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		recordType, value string
		want              map[string]string
	}{
		{"A", " 10.0.0.4 ", map[string]string{"ipAddress": "10.0.0.4"}},
		{"AAAA", "fd00::4", map[string]string{"ipAddress": "fd00::4"}},
		{"CNAME", "emby.example.com", map[string]string{"cname": "emby.example.com"}},
		{"MX", "10 mail.example.com", map[string]string{"preference": "10", "exchange": "mail.example.com"}},
		{"SRV", "1 2 5060 a.example.com", map[string]string{"priority": "1", "weight": "2", "port": "5060", "target": "a.example.com"}},
		{"TXT", "v=spf1 include:example.com -all", map[string]string{"text": "v=spf1 include:example.com -all"}},
		{"CAA", "0 issue letsencrypt.org; validationmethods=dns-01", map[string]string{"flags": "0", "tag": "issue", "value": "letsencrypt.org; validationmethods=dns-01"}},
		{"PTR", "emby.example.com", map[string]string{"ptrName": "emby.example.com"}},
		{"NS", "ns1.example.com", map[string]string{"nameServer": "ns1.example.com"}},
	} {
		got, err := technitium.ParseValue(tc.recordType, tc.value)
		if err != nil {
			t.Errorf("%s %q: %v", tc.recordType, tc.value, err)

			continue
		}
		text := map[string]string{}
		for field, v := range got {
			text[field] = fmt.Sprint(v)
		}
		if !maps.Equal(text, tc.want) {
			t.Errorf("ParseValue(%s, %q) = %v, want %v", tc.recordType, tc.value, got, tc.want)
		}
		// and written again it is the value it was read from
		if again := got.Value(tc.recordType); again != strings.TrimSpace(tc.value) {
			t.Errorf("%s %q written again = %q", tc.recordType, tc.value, again)
		}
	}

	for name, tc := range map[string]struct{ recordType, value, want string }{
		"no value":                        {"A", " ", "none was given"},
		"too few":                         {"MX", "mail.example.com", "is 1 of those"},
		"too many":                        {"A", "10.0.0.4 10.0.0.5", "is 2 words"},
		"a type not written":              {"RRSIG", "A 13 2 300", "a RRSIG record is not added, changed or deleted as other records are"},
		"a type with no layout, in words": {"LOC", "52 22 23.000 N", "takes one as its bytes in hex"},
		"an app with no class":            {"APP", "SplitHorizon", "is one word"},
		"a service with no target":        {"HTTPS", "1", "is 1 of those"},
	} {
		if _, err := technitium.ParseValue(tc.recordType, tc.value); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ParseValue(%s, %q) = %v, want an error saying %q", name, tc.recordType, tc.value, err, tc.want)
		}
	}

	if types := technitium.WritableTypes(); !slices.IsSorted(types) || !slices.Contains(types, "A") || !slices.Contains(types, "CNAME") || slices.Contains(types, "SOA") {
		t.Errorf("WritableTypes = %v", types)
	}
}
