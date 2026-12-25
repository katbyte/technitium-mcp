package main

// params.go reads what each call takes from Technitium's C# source: every parameter its handler reads, and as what: text, a number, true or false,
// one of an enum's names, or a list.

import (
	"cmp"
	"slices"
	"strings"

	"github.com/katbyte/pandorest/csharp"
)

// taken is a parameter as the source reads it.
type taken struct {
	kind kind
	// enum is the names of the enum it is read as, any of which it takes
	enum []string
	// list is a parameter read as several values joined by commas
	list bool
	// alt is the name it went by before, which the server reads too
	alt string
	// required is a parameter the server refuses a call without, somewhere in the handler
	required bool
	// empty is a parameter the server reads an empty value of, as against none: an empty one clears what it sets, mostly
	empty bool
}

// integers, numbers and booleans are the types whose Parse reads a parameter as a number, a number that need not be whole, or true or false.
var (
	integers = []string{"int", "uint", "long", "ulong", "short", "ushort", "byte", "sbyte", "Int32", "UInt32", "Int64", "UInt64", "UInt16", "Int16", "Byte"}
	numbers  = []string{"double", "float", "decimal", "Double", "Single", "Decimal"}
	booleans = []string{"bool", "Boolean"}
)

// kindOfType is the kind of value a C# type of a parameter is, text for any it does not know.
func kindOfType(t string) kind {
	t = strings.TrimSuffix(t, "?")
	switch {
	case slices.Contains(integers, t):
		return kindInteger
	case slices.Contains(numbers, t):
		return kindNumber
	case slices.Contains(booleans, t):
		return kindBool
	default:
		return kindString
	}
}

// parsed is the kind of value a parse function reads a parameter as: int.Parse a number, bool.Parse true or false, any other text.
func parsed(e *csharp.Expr) kind {
	if e != nil && e.Kind == csharp.ExprMember && e.Text == "Parse" && e.X != nil && e.X.Kind == csharp.ExprName {
		return kindOfType(e.X.Text)
	}

	return kindString
}

// isParse reports whether an argument is a parse function rather than a default value.
func (src *source) isParse(e *csharp.Expr) bool {
	switch {
	case e == nil:
		return false
	case e.Kind == csharp.ExprMember, e.Kind == csharp.ExprLambda:
		return true
	case e.Kind == csharp.ExprName:
		return len(src.Methods(e.Text)) > 0
	default:
		return false
	}
}

// reading is how a helper of the server's reads a parameter: where its parse function is, and its alternate name, when it takes them; whether it
// reads an enum or a list.
type reading struct {
	parseAt, altAt int
	enum, list     bool
	// gets is a helper that refuses a call without the parameter, unless it is given a default
	gets bool
	// keepsEmpty is a helper that hands an empty value on, where the others take it for none
	keepsEmpty bool
}

// readers are the server's helpers that read a parameter, by name; the parameter's name is their first argument.
var readers = map[string]reading{
	"QueryOrForm":           {parseAt: -1, altAt: -1, keepsEmpty: true},
	"TryQueryOrForm":        {parseAt: 1, altAt: -1, keepsEmpty: true},
	"GetQueryOrForm":        {parseAt: 1, altAt: -1, gets: true},
	"TryGetQueryOrForm":     {parseAt: 1, altAt: -1},
	"GetQueryOrFormAlt":     {parseAt: 2, altAt: 1, gets: true},
	"GetQueryOrFormEnum":    {parseAt: -1, altAt: -1, enum: true, gets: true},
	"TryGetQueryOrFormEnum": {parseAt: -1, altAt: -1, enum: true},
	"TryQueryOrFormArray":   {parseAt: 1, altAt: -1, list: true, keepsEmpty: true},
}

// takes is every parameter a call reads, by name, followed from its handler into every method it hands the request to.
func (src *source) takes(h handler) map[string]taken {
	out := map[string]taken{}
	visited := map[*csharp.Method]bool{}
	for _, m := range src.handlers(h) {
		src.reads(m, out, visited)
	}

	return out
}

// handlers are the methods a route's handler may be.
func (src *source) handlers(h handler) []method {
	var found []method
	for _, m := range src.Methods(h.name) {
		if len(m.Method.Params) > 0 && csharp.TypeName(m.Method.Params[0].Type) == "HttpContext" && (h.args == nil && len(m.Method.Params) == 1 || h.args != nil && m.Method.Takes(len(h.args))) {
			found = append(found, m)
		}
	}

	return found
}

// requestTypes are the types a method is handed the request as.
var requestTypes = []string{"HttpContext", "HttpRequest"}

// reads adds the parameters a method reads to out, and those of the methods it hands the request to.
func (src *source) reads(m method, out map[string]taken, visited map[*csharp.Method]bool) {
	if visited[m.Method] {
		return
	}
	visited[m.Method] = true
	src.mark(m.In)

	// the names the request goes by, and the type each name of the method is declared as, for an enum read into one
	declared := map[string]string{}
	for _, p := range m.Method.Params {
		declared[p.Name] = p.Type
	}
	hints := map[*csharp.Expr]string{}
	csharp.Walk(m.Method.Body, func(s *csharp.Stmt) bool {
		for _, v := range s.Vars {
			declared[v.Name] = s.Type
			if v.Value != nil {
				hints[v.Value] = s.Type
			}
		}

		return true
	})
	isRequest := func(e *csharp.Expr) bool {
		switch {
		case e == nil:
			return false
		case e.Kind == csharp.ExprName:
			return slices.Contains(requestTypes, csharp.TypeName(declared[e.Text]))
		case e.Kind == csharp.ExprMember:
			return e.Text == "Request"
		default:
			return false
		}
	}

	if guardsFile(m.Method.Body) {
		out[uploadedFile] = taken{kind: kindString, required: true}
	}

	empties := emptiesOf(m.Method.Body)
	calls := csharp.Calls(m.Method.Body)
	if m.Method.Arrow != nil {
		calls = append(calls, csharp.Calls([]*csharp.Stmt{{Kind: csharp.StmtExpr, Expr: m.Method.Arrow}})...)
	}
	for _, c := range calls {
		name, on := csharp.Callee(c)
		if r, ok := readers[name]; ok && isRequest(on) && len(c.Args) > 0 && c.Args[0].Value.Kind == csharp.ExprString {
			src.read(c, r, hints[c], empties.matters(c, r), out)

			continue
		}

		// the request handed to another method is followed into it
		for i, a := range c.Args {
			if !isRequest(a.Value) {
				continue
			}
			for _, next := range src.Methods(name) {
				if i < len(next.Method.Params) && slices.Contains(requestTypes, csharp.TypeName(next.Method.Params[i].Type)) && next.Method.Takes(len(c.Args)) {
					src.reads(next, out, visited)
				}
			}
		}
	}

	// a name read only when the current one is not given is the name the parameter went by before
	for older, current := range fallbacks(m.Method.Body) {
		t, read := out[current]
		if _, alsoRead := out[older]; !read || !alsoRead {
			continue
		}
		t.alt = cmp.Or(t.alt, older)
		out[current] = t
		delete(out, older)
	}
}

// empties is how a method treats an empty value of what it reads: the variable each read lands in, the variables it tests for an empty value, those
// it takes an empty value of for none, and its own functions that give an empty value a meaning.
type empties struct {
	into                map[*csharp.Expr]string
	tested, none, parse map[string]bool
}

// emptiesOf is how the method with the body stmts treats an empty value of what it reads.
func emptiesOf(stmts []*csharp.Stmt) empties {
	e := empties{into: map[*csharp.Expr]string{}, tested: map[string]bool{}, none: map[string]bool{}, parse: map[string]bool{}}
	// noneOf is the name a test that takes an empty value for none is of: string.IsNullOrEmpty(x)
	noneOf := func(x *csharp.Expr) string {
		if x.Kind != csharp.ExprCall || len(x.Args) == 0 || x.Args[0].Value.Kind != csharp.ExprName {
			return ""
		}
		if name := csharp.NameOf(x.X); strings.HasSuffix(name, ".IsNullOrEmpty") || strings.HasSuffix(name, ".IsNullOrWhiteSpace") {
			return x.Args[0].Value.Text
		}

		return ""
	}
	// emptyOf is the name a test for an empty value is of: x.Length == 0, x == "" or x == string.Empty
	emptyOf := func(a, b *csharp.Expr) string {
		switch {
		case a.Kind == csharp.ExprMember && a.Text == "Length" && a.X != nil && a.X.Kind == csharp.ExprName && b.Kind == csharp.ExprNumber && b.Text == "0":
			return a.X.Text
		case a.Kind == csharp.ExprName && (b.Kind == csharp.ExprString && b.Text == "" && !b.Interpolated || slices.Contains([]string{"string.Empty", "String.Empty"}, csharp.NameOf(b))):
			return a.Text
		default:
			return ""
		}
	}

	csharp.Walk(stmts, func(s *csharp.Stmt) bool {
		for _, v := range s.Vars {
			if v.Value != nil && v.Value.Kind == csharp.ExprCall {
				e.into[v.Value] = v.Name
			}
		}
		// a function of the method's own that tests its text for an empty value gives one a meaning, as a parse that makes it null
		if f := s.Func; f != nil && len(f.Params) > 0 {
			for _, c := range csharp.Calls(f.Body) {
				e.parse[f.Name] = e.parse[f.Name] || noneOf(c) == f.Params[0].Name
			}
		}
		for _, top := range s.Exprs() {
			for _, x := range csharp.Expressions(top) {
				if x.Kind == csharp.ExprCall {
					e.none[noneOf(x)] = true
				}
				if x.Kind != csharp.ExprBinary || x.X == nil || x.Y == nil {
					continue
				}
				switch x.Op {
				case "=":
					if x.X.Kind == csharp.ExprName && x.Y.Kind == csharp.ExprCall {
						e.into[x.Y] = x.X.Text
					}
				case "==", "!=":
					e.tested[emptyOf(x.X, x.Y)] = true
					e.tested[emptyOf(x.Y, x.X)] = true
				}
			}
		}

		return true
	})
	delete(e.none, "")
	delete(e.tested, "")

	return e
}

// matters reports whether an empty value of what the read c reads means something of its own to the method: one it tests for, one it reads into a
// variable as it is and never tests, or one it hands to a function of its own that gives it a meaning. One the method takes for none, as the helpers
// that are not r do, does not.
func (e empties) matters(c *csharp.Expr, r reading) bool {
	if !r.keepsEmpty {
		return false
	}
	v, out := e.into[c], false
	var parse *csharp.Expr
	for i, a := range c.Args {
		switch {
		case a.Modifier == "out" && (a.Value.Kind == csharp.ExprDeclaration || a.Value.Kind == csharp.ExprName):
			v, out = a.Value.Text, true
		case i == r.parseAt && a.Modifier == "":
			parse = a.Value
		}
	}

	switch {
	case v == "" || e.none[v]:
		return false
	case e.tested[v]:
		return true
	case parse != nil:
		return parse.Kind == csharp.ExprName && e.parse[parse.Text]
	default:
		return out
	}
}

// fallbacks are the older names a method reads a parameter by when it is not given by its current one, each to the current: an if that reads one name
// into a variable, whose else reads another name into the same variable.
func fallbacks(stmts []*csharp.Stmt) map[string]string {
	// readInto is the name a condition reads, and the variable it reads it into
	readInto := func(e *csharp.Expr) (string, string) {
		if e == nil || e.Kind != csharp.ExprCall || len(e.Args) == 0 || e.Args[0].Value.Kind != csharp.ExprString {
			return "", ""
		}
		if _, reads := readers[csharp.LastName(csharp.NameOf(e.X))]; !reads {
			return "", ""
		}
		for _, a := range e.Args {
			if a.Modifier == "out" && (a.Value.Kind == csharp.ExprDeclaration || a.Value.Kind == csharp.ExprName) {
				return e.Args[0].Value.Text, a.Value.Text
			}
		}

		return "", ""
	}

	out := map[string]string{}
	csharp.Walk(stmts, func(s *csharp.Stmt) bool {
		if s.Kind != csharp.StmtIf || len(s.Else) != 1 || s.Else[0].Kind != csharp.StmtIf {
			return true
		}
		current, into := readInto(s.Expr)
		older, also := readInto(s.Else[0].Expr)
		if current != "" && older != "" && current != older && into == also {
			out[older] = current
		}

		return true
	})

	return out
}

// uploadedFile is the name an upload's file goes by among the parameters a call takes.
const uploadedFile = "file"

// guardsFile reports whether a method refuses a call that sends no file before anything else it does: an if on the request's files that throws, not
// inside another if.
func guardsFile(stmts []*csharp.Stmt) bool {
	for _, s := range stmts {
		switch s.Kind {
		case csharp.StmtIf:
			files := false
			for _, x := range csharp.Expressions(s.Expr) {
				files = files || x.Kind == csharp.ExprMember && x.Text == "Files"
			}
			if files && len(s.Body) > 0 && s.Body[0].Kind == csharp.StmtThrow {
				return true
			}
		case csharp.StmtTry, csharp.StmtUsing, csharp.StmtBlock:
			if guardsFile(s.Body) {
				return true
			}
		default:
		}
	}

	return false
}

// read adds one parameter a helper reads, its enum's type hinted by what it is declared into.
func (src *source) read(c *csharp.Expr, r reading, hint string, empty bool, out map[string]taken) {
	arg := func(i int) *csharp.Expr {
		if i >= 0 && i < len(c.Args) {
			return c.Args[i].Value
		}

		return nil
	}
	t := taken{kind: kindString, list: r.list, empty: empty}
	// a list split on anything but a comma, a table of key|secret|algorithm rows say, is one text the caller writes whole
	if last := arg(len(c.Args) - 1); r.list && last != nil && last.Kind == csharp.ExprChar && last.Text != "," {
		t.list = false
		out[c.Args[0].Value.Text] = t

		return
	}
	if a := arg(r.altAt); a != nil && a.Kind == csharp.ExprString {
		t.alt = a.Text
	}
	// a Get refuses the call without the parameter unless given a default: an argument after the name, the alternate name and the parse
	given := 1
	if r.altAt >= 0 {
		given++
	}
	if p := arg(r.parseAt); src.isParse(p) {
		t.kind = parsed(p)
		given++
	}
	t.required = r.gets && len(c.Args) == given

	// an out argument says the type read into, and an enum's type is the one given, the one its default is of, or the one it is declared as
	enumType := hint
	for _, a := range c.Args {
		if a.Modifier == "out" && a.Value.Kind == csharp.ExprDeclaration {
			enumType = a.Value.Type
			if t.kind == kindString && !r.list {
				t.kind = kindOfType(a.Value.Type)
			}
		}
		if a.Value.Kind == csharp.ExprMember && a.Value.X != nil && a.Value.X.Kind == csharp.ExprName {
			if e := src.Type(a.Value.X.Text); e != nil && e.Kind == "enum" {
				enumType = e.Name
			}
		}
	}
	if len(c.TypeArgs) > 0 {
		enumType = c.TypeArgs[0]
	}
	if e := src.Type(enumType); r.enum && e != nil && e.Kind == "enum" {
		src.mark(e)
		t.kind = kindString
		for _, m := range e.Members {
			t.enum = append(t.enum, m.Name)
		}
	}

	name := c.Args[0].Value.Text
	if had, ok := out[name]; ok {
		// read twice, as different things: text, which takes either
		if had.kind != t.kind || had.list != t.list || !slices.Equal(had.enum, t.enum) {
			t = taken{kind: kindString, alt: cmp.Or(had.alt, t.alt), required: t.required, empty: t.empty}
		}
		t.required = t.required || had.required
		t.empty = t.empty || had.empty
	}
	out[name] = t
}
