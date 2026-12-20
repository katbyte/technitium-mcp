package technitium

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"

	"github.com/katbyte/go-kt/httpc"
)

// readAnswer reads an answer as it arrives: how the call went, and what is under "response" into out, which is set only once the whole answer is read
// and the call went ok. start is how the answer begins, to show when it is not the API's JSON. A nil out wants no answer.
func readAnswer(path string, body io.Reader, start []byte, out any) error {
	notJSON := func(err error) error {
		return fmt.Errorf("%s: the answer is not the API's JSON (%w): %s", path, err, httpc.Preview(start))
	}

	dec := json.NewDecoder(body)
	if err := expect(dec, '{'); err != nil {
		return notJSON(err)
	}

	// a fresh answer each time, so one read again after it stopped part way starts clean, and out is left alone on a failure
	var fresh reflect.Value
	if out != nil {
		fresh = reflect.New(reflect.TypeOf(out).Elem())
	}

	var (
		env      envelope
		answered bool
	)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return notJSON(err)
		}

		switch key {
		case "status":
			err = dec.Decode(&env.Status)
		case "server":
			err = dec.Decode(&env.Server)
		case "errorMessage":
			err = dec.Decode(&env.ErrorMessage)
		case "innerErrorMessage":
			err = dec.Decode(&env.InnerErrorMessage)
		case "response":
			if out != nil {
				answered, err = streamInto(dec, fresh)
				if err != nil {
					return fmt.Errorf("%s: reading the answer: %w", path, err)
				}

				continue
			}
			err = skip(dec)
		default:
			err = skip(dec)
		}
		if err != nil {
			return notJSON(err)
		}
	}
	if err := expect(dec, '}'); err != nil {
		return notJSON(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return notJSON(errors.New("more follows the answer"))
	}

	if err := env.failed(path); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	// decoding nothing would hand back a blank answer that reads as real
	if !answered {
		return fmt.Errorf("%s: the server said ok and sent nothing where an answer belongs", path)
	}
	reflect.ValueOf(out).Elem().Set(fresh.Elem())

	return nil
}

// streamInto reads a value into into, a pointer, and says whether it was there and not null. A list, and a record's lists, are read a row at a time,
// so their text is never held whole; anything else is read as encoding/json reads it.
func streamInto(dec *json.Decoder, into reflect.Value) (bool, error) {
	v := into.Elem()
	if isList(v.Type()) {
		return streamList(dec, v)
	}
	if lists := listsOf(v.Type()); len(lists) > 0 {
		return streamRecord(dec, v, lists)
	}

	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return false, err
	}
	if string(raw) == "null" {
		return false, nil
	}

	return true, json.Unmarshal(raw, into.Interface())
}

// streamRecord reads an object into a record: the lists listsOf names a row at a time, and the rest gathered and read as encoding/json reads it.
func streamRecord(dec *json.Decoder, v reflect.Value, lists map[string]int) (bool, error) {
	open, err := dec.Token()
	if err != nil || open == nil {
		return false, err
	}
	if open != json.Delim('{') {
		return false, fmt.Errorf("a record was wanted, and the answer has %v", open)
	}

	rest := []byte{'{'}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, isKey := token.(string)
		if !isKey {
			return false, fmt.Errorf("a field's name was wanted, and the answer has %v", token)
		}

		if field, isList := lists[key]; isList {
			if _, err := streamList(dec, v.Field(field)); err != nil {
				return false, fmt.Errorf("%s: %w", key, err)
			}

			continue
		}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return false, err
		}
		if len(rest) > 1 {
			rest = append(rest, ',')
		}
		name, err := json.Marshal(key)
		if err != nil {
			return false, err
		}
		rest = append(append(append(rest, name...), ':'), raw...)
	}
	if err := expect(dec, '}'); err != nil {
		return false, err
	}

	return true, json.Unmarshal(append(rest, '}'), v.Addr().Interface())
}

// streamList reads an array into a slice a row at a time, and says whether it was there and not null.
func streamList(dec *json.Decoder, v reflect.Value) (bool, error) {
	open, err := dec.Token()
	if err != nil {
		return false, err
	}
	if open == nil {
		v.SetZero()

		return false, nil
	}
	if open != json.Delim('[') {
		return false, fmt.Errorf("a list was wanted, and the answer has %v", open)
	}

	rows := reflect.MakeSlice(v.Type(), 0, 0)
	for dec.More() {
		row := reflect.New(v.Type().Elem())
		if err := dec.Decode(row.Interface()); err != nil {
			return false, err
		}
		rows = reflect.Append(rows, row.Elem())
	}
	if err := expect(dec, ']'); err != nil {
		return false, err
	}
	v.Set(rows)

	return true, nil
}

// expect reads the next token, which must be delim.
func expect(dec *json.Decoder, delim json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != delim {
		return fmt.Errorf("%v was wanted, and the answer has %v", delim, token)
	}

	return nil
}

// skip passes over the next value, whatever it is, without keeping it.
func skip(dec *json.Decoder) error {
	depth := 0
	for {
		token, err := dec.Token()
		if err != nil {
			return err
		}

		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		default:
		}
		if depth == 0 {
			return nil
		}
	}
}

var (
	unmarshaler     = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
	// listFields is listsOf for each type it has been asked of
	listFields sync.Map
)

// readsItself reports whether a type has its own way to be read, which streaming would pass over.
func readsItself(t reflect.Type) bool {
	p := reflect.PointerTo(t)

	return t.Implements(unmarshaler) || p.Implements(unmarshaler) || t.Implements(textUnmarshaler) || p.Implements(textUnmarshaler)
}

// isList reports whether a type is a slice read a row at a time: not bytes, which JSON holds as text, and not one that reads itself.
func isList(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 && !readsItself(t)
}

// listsOf is the fields of a record that are read a row at a time, by the name the answer gives them: its own lists named in their json tag. A field
// encoding/json might match some other way, such as one promoted from an embedded record or by its Go name, is read as it reads it.
func listsOf(t reflect.Type) map[string]int {
	if t.Kind() != reflect.Struct || readsItself(t) {
		return nil
	}
	if known, ok := listFields.Load(t); ok {
		if lists, isLists := known.(map[string]int); isLists {
			return lists
		}
	}

	lists := map[string]int{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.IsExported() && !f.Anonymous && name != "" && name != "-" && isList(f.Type) {
			lists[name] = i
		}
	}
	listFields.Store(t, lists)

	return lists
}
