package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/katbyte/technitium-mcp/tools"
	"github.com/spf13/cobra"
)

const (
	testServer = "http://nas:5380"
	// two named servers, as a list of them is written, and a pattern for tools
	dockEntry = "dock=http://10.0.0.2:5380"
	rpiEntry  = "rpi=http://10.0.0.3:5380"
	zoneGlob  = "zone_*"
)

// load reads a command line as the binary does and fills the rest of the settings from the environment given and the settings file in home.
// Reading the settings is go-kt's and tested there; what is tested here is that every setting of this tool is read that way.
func load(t *testing.T, home string, env map[string]string, args ...string) (*FlagData, error) {
	t.Helper()

	root := &cobra.Command{Use: toolName}
	f := configureFlags(root)
	f.from.Home = home
	f.from.Getenv = func(name string) (string, bool) {
		value, set := env[name]

		return value, set
	}
	if err := root.ParseFlags(args); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	err := f.load(root)

	return f, err
}

// loaded is load with nothing in the environment or the home folder, failing the test when the command line is refused.
func loaded(t *testing.T, args ...string) *FlagData {
	t.Helper()

	f, err := load(t, t.TempDir(), nil, args...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}

	return f
}

func write(t *testing.T, dir, name, body string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// A flag beats the environment, and the environment the settings file, for this tool's own settings and the ones every server shares.
func TestSettingsComeFromFlagsTheEnvironmentAndTheHomeFile(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	write(t, home, ".technitium-mcp", "SERVER="+dockEntry+","+rpiEntry+"\nTOKEN=dock=aaa,rpi=bbb\nENABLE_WRITE=true\nTOOLSETS=dhcp, audit\nLISTEN=:1\nAUTH_TOKEN=from-file\n")

	f, err := load(t, home, map[string]string{"TECHNITIUM_SERVER": "a=http://from-env:5380,b=http://also-env:5380", "TECHNITIUM_AUTH_TOKEN": "from-env", "TECHNITIUM_ENABLE_DELETE": "true", "TECHNITIUM_DENY_TOOLS": "zzyzx_*"}, "--allow-tools", "zzyzx")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Server, []string{"a=http://from-env:5380", "b=http://also-env:5380"}) || !slices.Equal(f.Token, []string{"dock=aaa", "rpi=bbb"}) {
		t.Errorf("this tool's settings: servers %v, want the environment's split at the commas, and %d tokens from the file", f.Server, len(f.Token))
	}

	// a server typed beats both, each one given, and the file's alone come to the servers it names
	if typed, err := load(t, home, map[string]string{"TECHNITIUM_SERVER": testServer}, flagServer, "x=http://from-flag:5380", flagServer, "y=http://flag-too:5380"); err != nil || !slices.Equal(typed.Server, []string{"x=http://from-flag:5380", "y=http://flag-too:5380"}) {
		t.Errorf("servers typed = %v, %v", typed.Server, err)
	}
	filed, err := load(t, home, nil)
	if err != nil {
		t.Fatal(err)
	}
	if set, err := filed.Servers(); err != nil || !slices.Equal(set.Names(), []string{"dock", "rpi"}) {
		t.Errorf("the file's servers = %v, %v", set, err)
	}
	if !f.Tools.EnableWrite || !f.Tools.EnableDelete || f.Tools.Ask || !slices.Equal(f.Tools.Toolsets, []string{"dhcp", "audit"}) || !slices.Equal(f.Tools.Allow, []string{"zzyzx"}) || !slices.Equal(f.Tools.Deny, []string{"zzyzx_*"}) {
		t.Errorf("which tools = %+v", f.Tools)
	}
	if f.Serve.Listen != ":1" || f.Serve.AuthToken != "from-env" || f.Serve.AllowNoAuth || f.Serve.Name != toolName || f.Serve.EnvPrefix != envPrefix {
		t.Errorf("how it serves = %+v", f.Serve)
	}

	// with nothing anywhere, nothing is set: the tool only reads, over stdio
	if f := loaded(t); len(f.Server) != 0 || len(f.Token) != 0 || f.Tools.EnableWrite || f.Tools.EnableDelete || f.Tools.Ask || f.Serve.Listen != "" || f.Serve.AllowNoAuth {
		t.Errorf("with nothing given = %+v", f)
	}
}

// --config names a settings file to read in place of the one in home, and a name in either that is no setting stops the start. --read-only was a
// setting once: a file that still holds it is told so, and not quietly left to do nothing.
func TestTheSettingsFile(t *testing.T) {
	t.Parallel()

	home, elsewhere := t.TempDir(), t.TempDir()
	write(t, home, ".technitium-mcp", "SERVER=http://from-home:5380\nTOKEN=from-home\n")
	named := write(t, elsewhere, "work", "SERVER=http://from-named:5380\n")

	for name, how := range map[string]struct {
		env  map[string]string
		args []string
	}{
		"the flag":     {nil, []string{"--config", named}},
		"the variable": {map[string]string{"TECHNITIUM_CONFIG": named}, nil},
	} {
		if f, err := load(t, home, how.env, how.args...); err != nil || !slices.Equal(f.Server, []string{"http://from-named:5380"}) || len(f.Token) != 0 {
			t.Errorf("a file named by %s: servers %v, tokens set %d, %v; want the named file alone", name, f.Server, len(f.Token), err)
		}
	}

	const token = "a-token-no-error-may-hold"
	for name, body := range map[string]string{"READ_ONLY": "SERVER=" + testServer + "\nREAD_ONLY=true\n", "ENABLE_WRITES": "ENABLE_WRITES=true\nTOKEN=" + token + "\n"} {
		wrong := t.TempDir()
		path := write(t, wrong, ".technitium-mcp", body)
		if _, err := load(t, wrong, nil); err == nil || !strings.Contains(err.Error(), name+" in "+path+" names no setting") || strings.Contains(err.Error(), token) {
			t.Errorf("a file holding %s: %v, want the start stopped naming it and the file", name, err)
		}
	}
}

// options is the tool options the flags given come to; it fails the test when they are refused.
func options(t *testing.T, args ...string) tools.Options {
	t.Helper()

	opts, err := loaded(t, args...).ToolOptions()
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}

	return opts
}

// The binary registers core unless told otherwise, with nothing that changes a server, and an allow list given with no toolsets chooses from every
// tool.
func TestToolOptions(t *testing.T) {
	t.Parallel()

	opts := options(t)
	if !slices.Equal(opts.Toolsets, DefaultToolsets) || opts.EnableWrite || opts.EnableDelete || len(opts.Allow) != 0 {
		t.Errorf("with nothing asked for = %+v", opts)
	}

	opts = options(t, "--allow-tools", zoneGlob)
	if len(opts.Toolsets) != 0 || !slices.Equal(opts.Allow, []string{zoneGlob}) {
		t.Errorf("an allow list alone = %+v, want it to choose from every tool", opts)
	}

	opts = options(t, "--toolsets", "zone,all", "--allow-tools", zoneGlob, "--deny-tools", "*_records", "--enable-write", flagDelete)
	if !slices.Equal(opts.Toolsets, []string{"zone", "all"}) || !slices.Equal(opts.Allow, []string{zoneGlob}) || !slices.Equal(opts.Deny, []string{"*_records"}) || !opts.EnableWrite || !opts.EnableDelete {
		t.Errorf("everything asked for = %+v", opts)
	}
}

// A session only reads unless writes are enabled, and deletes and asking are changes: each is refused with writes off, naming this tool's variable.
func TestTheWriteSwitch(t *testing.T) {
	t.Parallel()

	if opts := options(t, "--enable-write"); !opts.EnableWrite || opts.EnableDelete {
		t.Errorf("--enable-write = %+v, want writes and no deletes", opts)
	}

	for _, alone := range []string{flagDelete, "--ask"} {
		if _, err := loaded(t, alone).ToolOptions(); err == nil || !strings.Contains(err.Error(), alone+" needs --enable-write (TECHNITIUM_ENABLE_WRITE=true)") {
			t.Errorf("%s with writes off = %v", alone, err)
		}
	}
}
