package technitium

import (
	"errors"
	"time"
)

// This file is written by hand, beside the generated ones: the window statistics are counted over, and the counts the charts hold.

// The windows the server keeps counts for.
const (
	StatsLastHour  = "LastHour"
	StatsLastDay   = "LastDay"
	StatsLastWeek  = "LastWeek"
	StatsLastMonth = "LastMonth"
	StatsLastYear  = "LastYear"

	statsCustom = "Custom"
)

// The lists of what leads that may be asked for longer than the ten the counts come with.
const (
	TopClients        = "TopClients"
	TopDomains        = "TopDomains"
	TopBlockedDomains = "TopBlockedDomains"
)

// StatsWindow is the time statistics are counted over: one the server keeps, or one's own from Start to End, which the server counts in whole
// days.
type StatsWindow struct {
	Type       string
	Start, End time.Time

	// EveryQueryType counts every record type by itself, where the server otherwise gives the leading ones and the rest as one
	EveryQueryType bool
	// NoReverseLookup lists clients by address alone, and OnlyRateLimited only those held back for asking too much
	NoReverseLookup, OnlyRateLimited bool
}

// span is the window as the server takes it.
func (w StatsWindow) span() (kind, start, end string, err error) {
	if w.Start.IsZero() != w.End.IsZero() {
		return "", "", "", errors.New("a window of one's own needs both its start and its end")
	}
	if !w.Start.IsZero() {
		if !w.End.After(w.Start) {
			return "", "", "", errors.New("a window ends after it starts")
		}

		return statsCustom, w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339), nil
	}

	if w.Type == "" {
		return StatsLastHour, "", "", nil
	}

	return w.Type, "", "", nil
}

// Options are the counts over the window, with their times in UTC.
func (w StatsWindow) Options() (GetStatsOptions, error) {
	kind, start, end, err := w.span()
	if err != nil {
		return GetStatsOptions{}, errors.New("dashboard/stats/get: " + err.Error())
	}
	out := GetStatsOptions{Type: kind, Start: start, End: end, Utc: new(true)}
	if w.EveryQueryType {
		out.DontTrimQueryTypeData = new(true)
	}

	return out, nil
}

// TopOptions are one list of what leads over the window, as long as limit, or the server's own length when limit is 0.
func (w StatsWindow) TopOptions(list string, limit int) (GetTopStatsOptions, error) {
	const path = "dashboard/stats/getTop: "
	kind, start, end, err := w.span()
	if err != nil {
		return GetTopStatsOptions{}, errors.New(path + err.Error())
	}
	if list != TopClients && list != TopDomains && list != TopBlockedDomains {
		return GetTopStatsOptions{}, errors.New(path + "which list: " + TopClients + ", " + TopDomains + " or " + TopBlockedDomains)
	}
	out := GetTopStatsOptions{Type: kind, Start: start, End: end, StatsType: list}
	if limit > 0 {
		out.Limit = new(limit)
	}
	if list == TopClients && w.NoReverseLookup {
		out.NoReverseLookup = new(true)
	}
	if list == TopClients && w.OnlyRateLimited {
		out.OnlyRateLimitedClients = new(true)
	}

	return out, nil
}

// WithTop puts the lists a longer ask gave in place of those the counts came with.
func (s *GetStatsAnswer) WithTop(top GetTopStatsAnswer) {
	if top.TopClients != nil {
		s.TopClients = make([]GetStatsAnswerTopClients, len(top.TopClients))
		for i, c := range top.TopClients {
			s.TopClients[i] = GetStatsAnswerTopClients(c)
		}
	}
	if top.TopDomains != nil {
		s.TopDomains = make([]GetStatsAnswerTopDomains, len(top.TopDomains))
		for i, d := range top.TopDomains {
			s.TopDomains[i] = GetStatsAnswerTopDomains(d)
		}
	}
	if top.TopBlockedDomains != nil {
		s.TopBlockedDomains = make([]GetStatsAnswerTopBlockedDomains, len(top.TopBlockedDomains))
		for i, d := range top.TopBlockedDomains {
			s.TopBlockedDomains[i] = GetStatsAnswerTopBlockedDomains(d)
		}
	}
}

// QueryTypes are how many queries asked for each record type, by its name.
func (s *GetStatsAnswer) QueryTypes() map[string]int {
	if s.QueryTypeChartData == nil || len(s.QueryTypeChartData.Datasets) == 0 {
		return map[string]int{}
	}

	return counts(s.QueryTypeChartData.Labels, s.QueryTypeChartData.Datasets[0].Data)
}

// Protocols are how many queries came over each protocol, by its name.
func (s *GetStatsAnswer) Protocols() map[string]int {
	if s.ProtocolTypeChartData == nil || len(s.ProtocolTypeChartData.Datasets) == 0 {
		return map[string]int{}
	}

	return counts(s.ProtocolTypeChartData.Labels, s.ProtocolTypeChartData.Datasets[0].Data)
}

// counts are a chart's values by their labels.
func counts(labels []string, data []int) map[string]int {
	out := map[string]int{}
	for i, label := range labels {
		if i < len(data) {
			out[label] = data[i]
		}
	}

	return out
}
