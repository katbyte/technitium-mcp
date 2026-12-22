package technitium

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"slices"
	"strings"
)

// This file is written by hand, beside the generated ones: a server's settings by the names it knows them by, its transfer keys, and what a
// backup holds.

// SettingNames are the names of every setting the server takes, as it knows them: every option of settings/set but the node it is sent to.
func SettingNames() []string {
	return slices.DeleteFunc(SetDNSSettingsOptions{}.Names(), func(name string) bool { return name == "node" })
}

// SettingsNeverRead are settings the server takes and never gives back by the same name: passwords, and the proxy, which it gives as one object.
var SettingsNeverRead = []string{"webServiceTlsCertificatePassword", "dnsTlsCertificatePassword", "proxyType", "proxyAddress", "proxyPort", "proxyUsername", "proxyPassword", "proxyBypass"}

// SettingsValues are a settings answer by the names the server gives them, with every password and secret taken out, at any depth, so nothing
// that prints them can print a credential.
func SettingsValues(answer any) (map[string]any, error) {
	raw, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	withoutSecrets(out)

	return out, nil
}

// secretSetting reports whether a setting's name says it holds a credential.
func secretSetting(name string) bool {
	name = strings.ToLower(name)

	return strings.HasSuffix(name, "password") || strings.HasSuffix(name, "secret")
}

// withoutSecrets takes every credential out of a value read from JSON, in place.
func withoutSecrets(value any) {
	switch v := value.(type) {
	case map[string]any:
		for name, inner := range v {
			if secretSetting(name) {
				delete(v, name)

				continue
			}
			withoutSecrets(inner)
		}
	case []any:
		for i := range v {
			withoutSecrets(v[i])
		}
	default:
	}
}

// SettingsOptions are settings to change, given by the server's own names with the values as text: a list comma separated, "false" for none.
func SettingsOptions(values map[string]string) (SetDNSSettingsOptions, error) {
	var out SetDNSSettingsOptions
	if len(values) == 0 {
		return out, errors.New("settings/set: which setting: nothing was given to set")
	}
	known := SettingNames()
	for name := range values {
		if !slices.Contains(known, name) {
			return out, fmt.Errorf("settings/set: there is no setting named %q: the names are the API's own, as the settings give them", name)
		}
	}

	err := setOptions(&out, values)

	return out, err
}

// PassedOver are the settings sent that the server's answer does not have, which a server older than the setting says nothing of: the rest were
// set.
func PassedOver(sent map[string]string, answer map[string]any) error {
	var passed []string
	for name := range sent {
		if _, has := answer[name]; !has && !slices.Contains(SettingsNeverRead, name) {
			passed = append(passed, name)
		}
	}
	if len(passed) == 0 {
		return nil
	}
	slices.Sort(passed)

	return fmt.Errorf("settings/set: the server (version %v) said ok and has no setting named %s: a later version of the server brought it. Anything else sent with it is set", answer["version"], strings.Join(passed, ", "))
}

// DefaultTSIGAlgorithm is the algorithm a transfer key is made with when none is named.
const DefaultTSIGAlgorithm = "hmac-sha256"

// WithTSIGKey are the keys with one set: its secret and algorithm replaced when one of the name is there, and added when not.
func WithTSIGKey(keys []DnsSettingsTsigKeys, name, sharedSecret, algorithm string) ([]DnsSettingsTsigKeys, error) {
	if name == "" || strings.ContainsAny(name+sharedSecret+algorithm, "|") {
		return nil, errors.New("settings/set: a transfer key has a name, and neither it nor its secret has a | in it")
	}
	algorithm = cmp.Or(algorithm, DefaultTSIGAlgorithm)
	out := slices.Clone(keys)
	for i := range out {
		if strings.EqualFold(out[i].KeyName, name) {
			out[i] = DnsSettingsTsigKeys{KeyName: out[i].KeyName, SharedSecret: sharedSecret, AlgorithmName: algorithm}

			return out, nil
		}
	}

	return append(out, DnsSettingsTsigKeys{KeyName: name, SharedSecret: sharedSecret, AlgorithmName: algorithm}), nil
}

// WithoutTSIGKey are the keys without the one of that name, and whether it was there.
func WithoutTSIGKey(keys []DnsSettingsTsigKeys, name string) ([]DnsSettingsTsigKeys, bool) {
	out := slices.DeleteFunc(slices.Clone(keys), func(k DnsSettingsTsigKeys) bool { return strings.EqualFold(k.KeyName, name) })

	return out, len(out) != len(keys)
}

// TSIGKeysOptions are the settings change that leaves the server with exactly these keys: a table of name, secret and algorithm rows, empty
// for none.
func TSIGKeysOptions(keys []DnsSettingsTsigKeys) SetDNSSettingsOptions {
	cells := make([]string, 0, 3*len(keys))
	for _, k := range keys {
		cells = append(cells, k.KeyName, k.SharedSecret, k.AlgorithmName)
	}

	return SetDNSSettingsOptions{TsigKeys: new(strings.Join(cells, "|"))}
}

// BackupItems are the parts of a server a backup holds, or a restore puts back.
type BackupItems struct {
	// AuthConfig is the accounts, groups and sessions with their tokens; ClusterConfig the cluster's own
	AuthConfig    bool
	ClusterConfig bool
	// WebServiceSettings, DNSSettings and LogSettings are the server's settings, in three parts
	WebServiceSettings bool
	DNSSettings        bool
	LogSettings        bool
	// Zones are the zones the server holds, AllowedZones and BlockedZones its own lists of names, BlockLists the lists it fetches
	Zones        bool
	AllowedZones bool
	BlockedZones bool
	BlockLists   bool
	// Apps are the DNS apps with their settings, Scopes the DHCP scopes with their leases
	Apps   bool
	Scopes bool
	// Stats are the dashboard's numbers, Logs the log files
	Stats bool
	Logs  bool
}

// Everything is every part of a server.
func Everything() BackupItems {
	return BackupItems{AuthConfig: true, ClusterConfig: true, WebServiceSettings: true, DNSSettings: true, LogSettings: true, Zones: true, AllowedZones: true, BlockedZones: true, BlockLists: true, Apps: true, Scopes: true, Stats: true, Logs: true}
}

// parts are the items as the parameters of a backup or a restore, by the server's names.
func (b BackupItems) parts(path string) (map[string]string, error) {
	out := map[string]string{}
	for name, wanted := range map[string]bool{"authConfig": b.AuthConfig, "clusterConfig": b.ClusterConfig, "webServiceSettings": b.WebServiceSettings, "dnsSettings": b.DNSSettings, "logSettings": b.LogSettings, "zones": b.Zones, "allowedZones": b.AllowedZones, "blockedZones": b.BlockedZones, "blockLists": b.BlockLists, "apps": b.Apps, "scopes": b.Scopes, "stats": b.Stats, "logs": b.Logs} {
		if wanted {
			out[name] = "true"
		}
	}
	if len(out) == 0 {
		return nil, errors.New(path + ": which parts of the server: none was asked for")
	}

	return out, nil
}

// BackupOptions are a backup of the parts asked for.
func (b BackupItems) BackupOptions() (BackupSettingsOptions, error) {
	var out BackupSettingsOptions
	parts, err := b.parts("settings/backup")
	if err != nil {
		return out, err
	}

	err = setOptions(&out, parts)

	return out, err
}

// RestoreOptions are a restore of the parts asked for, and with deleteExisting the server's own files of those parts are deleted first.
func (b BackupItems) RestoreOptions(deleteExisting bool) (RestoreSettingsOptions, error) {
	var out RestoreSettingsOptions
	parts, err := b.parts("settings/restore")
	if err != nil {
		return out, err
	}
	if deleteExisting {
		parts["deleteExistingFiles"] = "true"
	}

	err = setOptions(&out, parts)

	return out, err
}

// IsZip reports whether data is a zip file, which a backup is.
func IsZip(data []byte) bool {
	return bytes.HasPrefix(data, []byte("PK\x03\x04"))
}

// FormFile is a file as the body of a form a browser would post it in, under the name file, with the content type that says where its parts
// end: what a restore, an app's install and a zone's import upload.
func FormFile(name string, data []byte) (body io.Reader, contentType string, err error) {
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	part, err := w.CreateFormFile("file", name)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(data); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}

	return &form, w.FormDataContentType(), nil
}

// BlockListsOptions are every block list a server is to fetch, each by its address: none takes them all off, which the server reads from false.
func BlockListsOptions(urls []string) SetDNSSettingsOptions {
	if len(urls) == 0 {
		urls = []string{"false"}
	}

	return SetDNSSettingsOptions{BlockListUrls: urls}
}
