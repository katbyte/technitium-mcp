package tools

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	mcpregistry "github.com/katbyte/go-kt/mcp/registry"
	"github.com/katbyte/technitium-mcp/sdk/technitiumtest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// askingSession is a session of every tool the options load, to a client that answers each question it is asked with reply. asked is what it has been
// asked so far.
func (p *pair) askingSession(t *testing.T, opts Options, reply string) (cs *mcp.ClientSession, asked func() []string) {
	t.Helper()

	srv := newServer()
	opts.Toolsets = []string{mcpregistry.All}
	if _, err := RegisterAll(srv, p.set, opts); err != nil {
		t.Fatal(err)
	}

	st, ct := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var questions []string
	answer := func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		mu.Lock()
		defer mu.Unlock()
		questions = append(questions, req.Params.Message)

		return &mcp.ElicitResult{Action: reply}, nil
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, &mcp.ClientOptions{ElicitationHandler: answer}).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	return cs, func() []string {
		mu.Lock()
		defer mu.Unlock()

		return slices.Clone(questions)
	}
}

// called calls a tool and says whether it was refused.
func called(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (refused bool) {
	t.Helper()

	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}

	return res.IsError
}

// With Ask, each call of a tool that changes runs only once the person at the client says yes to it. A tool that only reads is not asked about, and
// neither is a dry run, which changes nothing.
func TestAsk(t *testing.T) {
	t.Parallel()

	record := map[string]any{"server": "dock", "name": "emby.example.com", "type": "A", "value": "10.0.0.4"}
	for _, reply := range []string{"accept", "decline", "cancel"} {
		t.Run(reply, func(t *testing.T) {
			t.Parallel()

			p := writePair(t)
			p.dock.Then("zones/records/add", func(technitiumtest.Request) { at(p.dock, "emby.example.com", embyA) })
			cs, asked := p.askingSession(t, Options{EnableWrite: true, EnableDelete: true, Ask: true}, reply)

			if called(t, cs, "zone_list", map[string]any{"server": "dock"}) || called(t, cs, "record_set", map[string]any{"server": "dock", "name": "emby.example.com", "type": "A", "value": "10.0.0.4", "dry_run": true}) {
				t.Error("a read or a dry run was refused")
			}
			if got := asked(); len(got) != 0 {
				t.Errorf("a call that changes nothing was asked about: %q", got)
			}

			refused := called(t, cs, "record_set", record)
			got := asked()
			if len(got) != 1 || !strings.Contains(got[0], "run record_set?") || !strings.Contains(got[0], "name: emby.example.com") || !strings.Contains(got[0], "value: 10.0.0.4") {
				t.Errorf("the question = %q, want one naming the tool and what it was called with", got)
			}

			sent := len(writes(p.dock))
			if reply == "accept" {
				if refused || sent != 1 {
					t.Errorf("said yes: refused %v, %d sent, want the record added", refused, sent)
				}

				return
			}
			if !refused || sent != 0 {
				t.Errorf("said %s: refused %v, %d sent, want it refused and nothing sent", reply, refused, sent)
			}
		})
	}
}

// A client that cannot ask its user is refused a tool that asks, and Ask without EnableWrite is refused, as nothing would be there to ask about.
func TestAskNeedsAClientThatAsksAndWrites(t *testing.T) {
	t.Parallel()

	p := writePair(t)
	suite := p.session(t, Options{EnableWrite: true, Ask: true})
	if msg := suite.CallErr(t, "record_set", map[string]any{"server": "dock", "name": "emby.example.com", "type": "A", "value": "10.0.0.4"}); !strings.Contains(msg, "cannot ask its user") {
		t.Errorf("a client that cannot ask was told %q", msg)
	}
	if sent := writes(p.dock); len(sent) != 0 {
		t.Errorf("%v was sent for a client that cannot ask", sent)
	}

	if msg := refused(t, Options{Ask: true}); !strings.Contains(msg, "--ask needs --enable-write") {
		t.Errorf("ask without writes = %q", msg)
	}
}
