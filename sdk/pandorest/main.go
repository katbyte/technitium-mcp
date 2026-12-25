// Command pandorest writes the Technitium API as an OpenAPI document under api-defs, which pandorest generates the client from. Technitium publishes
// no document a program can read, so spec writes one from the vendored APIDOCS.md and the server's own C# source, vendored beside it.
//
// It is run from the repository root:
//
//	go run ./sdk/pandorest spec                        # api-defs/technitium-openapi-<version>.json
//	go run ./sdk/pandorest source <DnsServer> <TechnitiumLibrary>   # api-defs/technitium-source-<version>, from checkouts at the release tag
//	go run ./sdk/pandorest import                      # the document -> api-defs/technitium-<version>/
//	go run ./sdk/pandorest generate                    # the definitions -> sdk/technitium
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/katbyte/pandorest"
	"github.com/katbyte/technitium-mcp/sdk/apidoc"
)

const usage = "usage: go run ./sdk/pandorest spec | source <DnsServer checkout> <TechnitiumLibrary checkout>"

func main() {
	var out string
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "spec":
		out, err = spec("api-defs")
	case len(os.Args) == 4 && os.Args[1] == "source":
		out, err = vendorSource("api-defs", os.Args[2], os.Args[3])
	case len(os.Args) > 1 && os.Args[1] != "spec" && os.Args[1] != "source":
		// import, generate and the rest are pandorest's own
		pandorest.Main(generation())

		return
	default:
		_, _ = fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, os.Args[1]+":", err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "wrote", out)
}

// vendored is the C# source vendored in dir for the API document's version.
func vendored(dir string) (fs.FS, error) {
	doc, err := apidoc.Vendored()
	if err != nil {
		return nil, err
	}

	return os.DirFS(filepath.Join(dir, sourceDir(doc.Version))), nil
}

// sourceDir is the folder under api-defs the C# source of a version is vendored in.
func sourceDir(version string) string {
	return "technitium-source-" + version
}

// spec writes the document into dir, from the API document and source vendored there.
func spec(dir string) (string, error) {
	source, err := vendored(dir)
	if err != nil {
		return "", err
	}
	answers, _, err := fromSource(source)
	if err != nil {
		return "", err
	}

	return writeSpec(dir, answers)
}
