// Command pandorest writes the Technitium API as an OpenAPI document under api-defs, which pandorest generates the client from. Technitium
// publishes no document a program can read, so spec writes one from the vendored APIDOCS.md and the server's own C# source.
//
// It is run from the repository root:
//
//	go run ./sdk/pandorest spec   # api-defs/technitium-apidocs-<version>.md -> api-defs/technitium-openapi-<version>.json
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/katbyte/pandorest/openapi"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "spec" {
		_, _ = fmt.Fprintln(os.Stderr, "usage: go run ./sdk/pandorest spec")
		os.Exit(2)
	}

	out, err := writeSpec("api-defs", fromSource)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "spec:", err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "wrote", out)
}

// fromSource is what each call answers, read from Technitium's C# source.
func fromSource(string) (*openapi.Schema, error) {
	return nil, errors.New("what it answers is read from Technitium's C# source, and pandorest cannot read C# yet")
}
