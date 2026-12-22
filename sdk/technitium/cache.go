package technitium

import (
	"encoding/json"
	"strconv"
	"strings"
)

// This file is written by hand, beside the generated ones: a record the cache holds, read the way a zone's record is.

// Data is the cached record's data by field, as the server wrote it.
func (r *ListCachedZonesAnswerRecords) Data() RData {
	out := RData{}
	if r.RData == nil {
		return out
	}
	raw, err := json.Marshal(r.RData)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)

	return out
}

// Seconds is how long the cache keeps the record still, in seconds: the server writes it with its length in words, 3600 (1h).
func (r *ListCachedZonesAnswerRecords) Seconds() int {
	digits, _, _ := strings.Cut(strings.TrimSpace(r.Ttl), " ")
	n, _ := strconv.Atoi(digits)

	return n
}

// Negative is what the cache holds in place of an answer, NXDOMAIN say, and true when the record is one: a name the cache knows does not exist,
// or a failure it remembers for a while.
func (r *ListCachedZonesAnswerRecords) Negative() (string, bool) {
	if r.RData == nil || r.RData.DataType != "DnsSpecialCacheRecordData" {
		return "", false
	}
	said, _, _ := strings.Cut(strings.TrimPrefix(r.RData.Data, "NegativeCache: "), ";")

	return strings.TrimSpace(said), true
}

// Value is the record's data on one line, as a zone's record writes it, or what the cache holds in place of an answer.
func (r *ListCachedZonesAnswerRecords) Value() string {
	if said, negative := r.Negative(); negative {
		return said
	}
	data := r.Data()
	// the cache writes an SOA's times with their length in words: 900 (15m)
	if r.Type == "SOA" {
		for _, name := range soaFields {
			if text, ok := data[name].(string); ok && strings.Contains(text, " (") {
				data[name], _, _ = strings.Cut(text, " ")
			}
		}
	}

	return data.Value(r.Type)
}

// Source is the name server the cached answer came from, "" when the server does not say.
func (r *ListCachedZonesAnswerRecords) Source() string {
	if r.ResponseMetadata == nil {
		return ""
	}

	return r.ResponseMetadata.NameServer
}
