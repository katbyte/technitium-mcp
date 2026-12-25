package technitium

import (
	"errors"
	"time"
)

// This file is written by hand, beside the generated ones: apps, and searching the log of queries an app keeps.

// QueryLog is the class of the app's part that keeps a searchable log of queries, which a search of the log names it by; false for an app with none.
// A part that only writes queries out somewhere cannot be searched.
func (a *App) QueryLog() (classPath string, ok bool) {
	for _, part := range a.DnsApps {
		if part.IsQueryLogs {
			return part.ClassPath, true
		}
	}

	return "", false
}

// LogsQueries reports whether the app keeps a searchable log of queries.
func (a *App) LogsQueries() bool {
	_, logs := a.QueryLog()

	return logs
}

// AppConfigOptions are an app's configuration set whole, as text, or taken off with "": what the app reads it as is its own.
func AppConfigOptions(name, config string) (SetAppConfigOptions, error) {
	if name == "" {
		return SetAppConfigOptions{}, errors.New("apps/config/set: which app")
	}

	return SetAppConfigOptions{Name: name, Config: new(config)}, nil
}

// LogQuery is a search of the log of queries an app keeps: what is left empty is not searched by.
type LogQuery struct {
	// App and ClassPath name the app and its part that keeps the log (App.QueryLog)
	App, ClassPath string

	// Name is the name asked for, matched whole, with a * standing for any run of characters
	Name string
	// Client is one client's address, exactly
	Client string
	// Type and Class are a record type and class asked for, RCode how the query was answered, ResponseType where the answer came from, Protocol what
	// it came over
	Type, Class, RCode, ResponseType, Protocol string
	// Start and End are the time searched
	Start, End time.Time

	OldestFirst   bool
	Page, PerPage int
}

// filter is the search's app and filters, each as the server takes it.
func (q LogQuery) filter(path string) (start, end string, err error) {
	if q.App == "" || q.ClassPath == "" {
		return "", "", errors.New(path + ": whose log: it needs the app's name and the class of its part that keeps the log")
	}
	if !q.Start.IsZero() {
		start = q.Start.UTC().Format(time.RFC3339)
	}
	if !q.End.IsZero() {
		end = q.End.UTC().Format(time.RFC3339)
	}

	return start, end, nil
}

// Options are one page of the search, newest first unless OldestFirst.
func (q LogQuery) Options() (QueryLogsOptions, error) {
	start, end, err := q.filter("logs/query")
	if err != nil {
		return QueryLogsOptions{}, err
	}
	out := QueryLogsOptions{Name: q.App, ClassPath: q.ClassPath, Qname: q.Name, ClientIpAddress: q.Client, Qtype: q.Type, Qclass: q.Class, Rcode: q.RCode, ResponseType: q.ResponseType, Protocol: q.Protocol, Start: start, End: end, DescendingOrder: new(!q.OldestFirst)}
	if q.Page > 0 {
		out.PageNumber = new(q.Page)
	}
	if q.PerPage > 0 {
		out.EntriesPerPage = new(q.PerPage)
	}

	return out, nil
}

// ExportOptions are every entry the search finds, as a CSV file.
func (q LogQuery) ExportOptions() (ExportQueryLogsOptions, error) {
	start, end, err := q.filter("logs/export")
	if err != nil {
		return ExportQueryLogsOptions{}, err
	}

	return ExportQueryLogsOptions{Name: q.App, ClassPath: q.ClassPath, Qname: q.Name, ClientIpAddress: q.Client, Qtype: q.Type, Qclass: q.Class, Rcode: q.RCode, ResponseType: q.ResponseType, Protocol: q.Protocol, Start: start, End: end}, nil
}
