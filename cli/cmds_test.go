package cli

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/katbyte/technitium-mcp/sdk/technitiumtest"
	"github.com/katbyte/technitium-mcp/tools"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	coreTool   = "zone_list"
	cmdServe   = "serve"
	flagDelete = "--enable-delete"
	cmdTools   = "tools"
	cmdInfo    = "info"
	flagServer = "--server"
	flagToken  = "--token"
)

// isolate keeps a developer's own settings out of a run: with real servers configured in ~/.technitium-mcp or the environment, info would connect to
// them.
func isolate(t *testing.T, home string) {
	t.Helper()

	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())

	// a variable set to nothing is one not set
	f := configureFlags(&cobra.Command{Use: toolName})
	f.flags.VisitAll(func(flag *pflag.Flag) { t.Setenv(f.from.EnvName(flag.Name), "") })
}

// run executes the command tree the binary builds, beside an empty home folder, and returns what it printed.
func run(t *testing.T, args ...string) (string, error) {
	t.Helper()

	return runAt(t, t.TempDir(), args...)
}

// runAt is run beside a home folder of the test's own, for one with a settings file in it.
func runAt(t *testing.T, home string, args ...string) (string, error) {
	t.Helper()

	isolate(t, home)

	root := Make()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()

	return out.String(), err
}

//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestMakeBuildsTheCommands(t *testing.T) {
	out, err := run(t, "--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, want := range []string{cmdServe, cmdInfo, "version", cmdTools} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing from --help:\n%s", want, out)
		}
	}

	out, err = run(t)
	if err != nil || !strings.Contains(out, "technitium-mcp help") {
		t.Errorf("bare invocation = %q, %v", out, err)
	}
}

//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestVersionCommand(t *testing.T) {
	out, err := run(t, "version")
	if err != nil || !strings.HasPrefix(out, "technitium-mcp ") {
		t.Errorf("version = %q, %v", out, err)
	}
}

// A command that talks to the servers refuses to start without one and a token for each, before any connection is attempted, and says which is
// missing.
//
//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestCommandsNeedServers(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"info with nothing":              {[]string{cmdInfo}, "no server is configured"},
		"serve with nothing":             {[]string{cmdServe}, "no server is configured"},
		"serve with no token":            {[]string{cmdServe, flagServer, testServer}, "server default has no API token"},
		"serve with one server unnamed":  {[]string{cmdServe, flagServer, "dock=http://10.0.0.2:5380", flagServer, "http://10.0.0.3:5380", flagToken, "t"}, "has no name"},
		"serve with a token for nobody":  {[]string{cmdServe, flagServer, "dock=http://10.0.0.2:5380", flagToken, "rpi=t"}, `named for server "rpi"`},
		"serve over http with no bearer": {[]string{cmdServe, flagServer, testServer, flagToken, "t", "--listen", "127.0.0.1:0"}, "TECHNITIUM_AUTH_TOKEN"},
		"serve with an unknown toolset":  {[]string{cmdServe, flagServer, testServer, flagToken, "t", "--toolsets", "nope"}, `unknown toolset "nope"`},
		"serve deleting without writing": {[]string{cmdServe, flagServer, testServer, flagToken, "t", flagDelete}, "--enable-delete needs --enable-write"},
	} {
		if _, err := run(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s = %v, want an error saying %q", name, err, tc.want)
		}
	}
}

// info asks each configured server who it is, and fails when one cannot be asked - having printed the ones that could.
//
//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestInfoCommand(t *testing.T) {
	dock, rpi := technitiumtest.New(t), technitiumtest.New(t)
	dock.AnswerWhole("user/session/get", `{"username":"admin","info":{"version":"15.6","dnsServerDomain":"dock.example"},"status":"ok"}`)
	rpi.AnswerWhole("user/session/get", `{"username":"reader","info":{"version":"15.5","dnsServerDomain":"rpi.example"},"status":"ok"}`)
	servers := "dock=" + dock.URL + ",rpi=" + rpi.URL

	out, err := run(t, cmdInfo, flagServer, servers, flagToken, technitiumtest.Token)
	if err != nil {
		t.Fatalf("info: %v\n%s", err, out)
	}
	for _, want := range []string{"dock at " + dock.URL + ": Technitium 15.6, dock.example, as admin", "rpi at " + rpi.URL + ": Technitium 15.5, rpi.example, as reader"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing from info:\n%s", want, out)
		}
	}
	if strings.Contains(out, technitiumtest.Token) {
		t.Errorf("info printed the token:\n%s", out)
	}

	rpi.Fail("user/session/get", "invalid-token", "Invalid token or session expired.")
	out, err = run(t, cmdInfo, flagServer, servers, flagToken, technitiumtest.Token)
	if err == nil || !strings.Contains(err.Error(), "1 of the 2 configured servers could not be asked") {
		t.Errorf("info with one server refusing = %v", err)
	}
	if !strings.Contains(out, "dock.example") || !strings.Contains(out, "rpi at "+rpi.URL+": user/session/get: Invalid token") {
		t.Errorf("info with one server refusing printed:\n%s", out)
	}
}

// `technitium-mcp tools` needs no server, so it has to work with nothing configured.
//
//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestToolsCommand(t *testing.T) {
	out, err := run(t, cmdTools)
	if err != nil {
		t.Fatalf("tools: %v", err)
	}

	// the default is core, so its tools are listed, every one a read, and counted
	core := tools.Toolsets["core"]
	for _, want := range append([]string{fmt.Sprintf("core (%d)", len(core)), fmt.Sprintf("%d tools: %d read, 0 write, 0 delete", len(core), len(core))}, core...) {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing from `tools`:\n%s", want, out)
		}
	}
	// and it says how to get more
	for _, want := range []string{"toolsets: all, ", "families: ", "--toolsets all", "only tools that read are listed; --enable-write registers the ones that change a server", flagDelete, "TECHNITIUM_TOOLSETS"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing from the footer:\n%s", want, out)
		}
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "families: ") && (!strings.Contains(line, "server") || !strings.Contains(line, "zone")) {
			t.Errorf("the families listed = %q", line)
		}
	}
	// one line a tool: its name, its kind and its first sentence
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, coreTool) && (!strings.Contains(line, " read ") || strings.Count(line, ". ") > 0) {
			t.Errorf("the line for %s is not its name, kind and one sentence: %q", coreTool, line)
		}
	}
}

//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestToolsCommandSelections(t *testing.T) {
	out, err := run(t, cmdTools, "--toolsets", "zone", "-q")
	if err != nil {
		t.Fatalf("tools --toolsets zone: %v", err)
	}
	// -q prints names only: the family asked for, and core beside it
	listed := strings.Fields(out)
	for _, name := range listed {
		if !strings.HasPrefix(name, "zone_") && !slices.Contains(tools.Toolsets["core"], name) {
			t.Errorf("tools --toolsets zone -q lists %s, which is neither a zone tool nor core's", name)
		}
	}
	if !slices.Contains(listed, coreTool) || !slices.Contains(listed, "server_info") || strings.Contains(out, " read ") {
		t.Errorf("tools --toolsets zone -q = %q", out)
	}

	// an allow list with no toolsets chooses from every tool
	out, err = run(t, cmdTools, "--allow-tools", "zone_*", "--deny-tools", "*_records,zone_get,zone_export", "-q")
	if err != nil || strings.TrimSpace(out) != coreTool {
		t.Errorf("tools --allow-tools zone_* --deny-tools *_records,zone_get,zone_export -q = %q, %v", out, err)
	}

	// beside a toolset it adds what it names to the set, and core comes with the set
	out, err = run(t, cmdTools, "--toolsets", "dhcp", "--allow-tools", "zone_get", "-q")
	if listed = strings.Fields(out); err != nil || !slices.Contains(listed, "zone_get") || !slices.Contains(listed, "dhcp_scopes") || !slices.Contains(listed, coreTool) || slices.Contains(listed, "zone_export") {
		t.Errorf("tools --toolsets dhcp --allow-tools zone_get -q = %q, %v", out, err)
	}

	// what the listing says is held back follows what was enabled
	out, err = run(t, cmdTools, "--toolsets", "all", "--enable-write")
	if err != nil || !strings.Contains(out, "delete tools are hidden; --enable-delete registers them") || strings.Contains(out, "only tools that read") {
		t.Errorf("with --enable-write: %v\n%s", err, out)
	}
	out, err = run(t, cmdTools, "--toolsets", "all", "--enable-write", flagDelete)
	if err != nil || strings.Contains(out, "hidden") || strings.Contains(out, "only tools that read") {
		t.Errorf("with everything enabled the listing still says something is held back: %v\n%s", err, out)
	}
	// --ask marks each tool that changes, loads none itself, and needs --enable-write
	out, err = run(t, cmdTools, "--toolsets", "all", "--enable-write", "--ask")
	if err != nil || !strings.Contains(out, "write, asks") || strings.Contains(out, "read, asks") || strings.Contains(out, "delete, asks") || !strings.Contains(out, "ask the person at the client before each call (--ask)") || !strings.Contains(out, "delete tools are hidden") {
		t.Errorf("with --enable-write --ask: %v\n%s", err, out)
	}
	if _, err = run(t, cmdTools, "--ask"); err == nil || !strings.Contains(err.Error(), "--ask needs --enable-write") {
		t.Errorf("tools --ask alone = %v", err)
	}
	if _, err = run(t, cmdTools, flagDelete); err == nil || !strings.Contains(err.Error(), "--enable-delete needs --enable-write") {
		t.Errorf("tools --enable-delete alone = %v", err)
	}

	if _, err = run(t, cmdTools, "--toolsets", "nope"); err == nil || !strings.Contains(err.Error(), "core") || !strings.Contains(err.Error(), "zone") {
		t.Errorf("an unknown toolset = %v, want an error naming the sets and families", err)
	}
}

// Every command that reads a setting reads the settings file in the home folder, and stops on one that is wrong, saying so alone. One that reads
// none still runs beside it, and a file in the folder the tool is started in is not read.
//
//nolint:paralleltest // the environment and the home folder are the process's, and run sets both
func TestCommandsReadTheSettingsFile(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".technitium-mcp", "TOOLSETS=dhcp\n")
	out, err := runAt(t, home, cmdTools, "-q")
	if listed := strings.Fields(out); err != nil || !slices.Contains(listed, "dhcp_scopes") {
		t.Errorf("tools beside a file naming the dhcp set listed %v, %v", listed, err)
	}

	isolate(t, t.TempDir())
	write(t, ".", ".technitium-mcp", "TOOLSETS=dhcp\n")
	root := Make()
	var here bytes.Buffer
	root.SetOut(&here)
	root.SetArgs([]string{cmdTools, "-q"})
	if err := root.Execute(); err != nil || slices.Contains(strings.Fields(here.String()), "dhcp_scopes") {
		t.Errorf("a settings file in the folder started in was read: %v\n%s", err, here.String())
	}

	wrong := t.TempDir()
	path := write(t, wrong, ".technitium-mcp", "SERVER="+testServer+"\nENABLE_WRITES=true\n")
	for _, args := range [][]string{{cmdTools}, {cmdInfo}, {cmdServe}} {
		out, err := runAt(t, wrong, args...)
		if err == nil || !strings.Contains(err.Error(), "ENABLE_WRITES in "+path+" names no setting") {
			t.Errorf("%v beside a file with a name that is no setting = %v, want the start stopped", args, err)
		}
		if strings.Contains(out, flagDelete) {
			t.Errorf("%v beside a wrong settings file listed every flag:\n%s", args, out)
		}
	}
	if out, err := runAt(t, wrong, "version"); err != nil || !strings.HasPrefix(out, toolName+" ") {
		t.Errorf("version beside a wrong settings file = %q, %v", out, err)
	}
}
