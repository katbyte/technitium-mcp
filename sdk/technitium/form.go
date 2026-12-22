package technitium

import (
	"maps"
	"slices"
)

// This file is written by hand, beside the generated ones: options filled in from text by the names the server knows their fields by, for the
// calls whose parameters a caller names, as a record's data and a server's settings are named.

// byName is options that set one option from text by the name it is sent as, as every generated options type does.
type byName[T any] interface {
	Names() []string
	With(name, text string) (T, error)
}

// setOptions fills the options into points at from parameters by the names the server knows them by, passing over an empty one they do not take.
func setOptions[T byName[T]](into *T, p map[string]string) error {
	names := (*into).Names()
	for _, name := range slices.Sorted(maps.Keys(p)) {
		if p[name] == "" && !slices.Contains(names, name) {
			continue
		}

		set, err := (*into).With(name, p[name])
		if err != nil {
			return err
		}
		*into = set
	}

	return nil
}
