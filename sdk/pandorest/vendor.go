package main

// vendor.go copies into api-defs the part of Technitium's C# source the document is read from: the files of every type and method reading the
// API's answers takes, and the licence they are under.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/katbyte/technitium-mcp/sdk/apidoc"
)

// vendorSource copies the source the document needs from checkouts of the server and its library, at the API document's release, into dir, and
// checks the document read from the copy is the one read from the whole.
func vendorSource(dir, server, library string) (string, error) {
	doc, err := apidoc.Vendored()
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, sourceDir(doc.Version))
	if err := os.RemoveAll(out); err != nil {
		return "", err
	}

	// every .cs file of the server's core, of what it hands its apps, of the models its statistics are kept in, and of the library's projects
	copied := map[string]bool{}
	trees := map[string]string{}
	for _, name := range []string{"DnsServerCore", "DnsServerCore.ApplicationCommon", "DnsServerCore.HttpApi"} {
		trees[name] = filepath.Join(server, name)
	}
	projects, err := filepath.Glob(filepath.Join(library, "TechnitiumLibrary*"))
	if err != nil {
		return "", err
	}
	for _, p := range projects {
		trees[filepath.Base(p)] = p
	}
	for under, from := range trees {
		if err := copyCS(from, out, under, copied); err != nil {
			return "", err
		}
	}

	// a file the reader cannot read is left out: were it needed, the document could not be read without it, and would say what is missing
	src, err := readSource(os.DirFS(out))
	if err != nil {
		return "", err
	}
	for name := range src.Unreadable() {
		delete(copied, name)
		if err := os.Remove(filepath.Join(out, filepath.FromSlash(name))); err != nil {
			return "", err
		}
	}

	whole, used, err := readAll(os.DirFS(out), doc)
	if err != nil {
		return "", err
	}
	for name := range copied {
		if !used[name] {
			if err := os.Remove(filepath.Join(out, filepath.FromSlash(name))); err != nil {
				return "", err
			}
		}
	}
	if err := pruneEmpty(out); err != nil {
		return "", err
	}
	for name, from := range map[string]string{"LICENSE": filepath.Join(server, "LICENSE"), "LICENSE.TechnitiumLibrary": filepath.Join(library, "LICENSE")} {
		if err := copyFile(from, filepath.Join(out, name)); err != nil {
			return "", err
		}
	}

	pruned, _, err := readAll(os.DirFS(out), doc)
	if err != nil {
		return "", fmt.Errorf("the copy cannot be read: %w", err)
	}
	if !bytes.Equal(whole, pruned) {
		return "", errors.New("the document read from the copy differs from the one read from the whole source")
	}

	return out, nil
}

// readAll is the document as JSON, written from the source in dir, and the files of the source it used.
func readAll(dir fs.FS, doc *apidoc.Doc) (raw []byte, used map[string]bool, err error) {
	answers, src, err := fromSource(dir)
	if err != nil {
		return nil, nil, err
	}
	spec, err := document(doc, answers)
	if err != nil {
		return nil, nil, err
	}
	raw, err = json.Marshal(spec)

	return raw, src.used, err
}

// copyCS copies every .cs file under from into root/under, noting each by its path under root.
func copyCS(from, root, under string, copied map[string]bool) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".cs" {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		to := filepath.Join(root, under, rel)
		if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
			return err
		}
		copied[path.Join(under, filepath.ToSlash(rel))] = true

		return copyFile(p, to)
	})
}

// copyFile copies one file of a checkout under api-defs, readable by its owner alone.
func copyFile(from, to string) error {
	raw, err := os.ReadFile(from) //nolint:gosec // G304: a file of the checkout the person running the command names
	if err != nil {
		return err
	}

	return os.WriteFile(to, raw, 0o600) //nolint:gosec // G703: the file's own path in the checkout, under api-defs
}

// pruneEmpty removes every folder under root left empty, deepest first.
func pruneEmpty(root string) error {
	var dirs []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}

		return err
	}); err != nil {
		return err
	}
	slices.Reverse(dirs)
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			if err := os.Remove(d); err != nil {
				return err
			}
		}
	}

	return nil
}
