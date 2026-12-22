package csharp

import (
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Source is the types of a whole C# source tree read together, for the questions one file cannot answer: which type a name is, what a
// class derives from, the type of a member it has from a class above it, the parts of a class split over files.
type Source struct {
	types   map[string][]*Type
	outer   map[*Type]*Type
	methods map[string][]Declared
	all     []Declared
	file    map[*Type]string
	// unreadable are the files that could not be read, and why
	unreadable map[string]error
	// parts are every part of a class split over files, by the first, which stands for the whole; whole is the first of each part
	parts map[*Type][]*Type
	whole map[*Type]*Type
}

// Declared is one method of the source and the type it is declared in: the part it is written in, for a class split over files.
type Declared struct {
	In     *Type
	Method *Method
}

// Load reads every .cs file under a directory, in the order of their paths. A file that cannot be read as C# is noted, with why, in
// Unreadable, and the rest are read.
func Load(dir fs.FS) (*Source, error) {
	src := &Source{types: map[string][]*Type{}, outer: map[*Type]*Type{}, methods: map[string][]Declared{}, file: map[*Type]string{}, unreadable: map[string]error{}, parts: map[*Type][]*Type{}, whole: map[*Type]*Type{}}
	err := fs.WalkDir(dir, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(name) != ".cs" {
			return err
		}
		raw, err := fs.ReadFile(dir, name)
		if err != nil {
			return err
		}
		file, err := Parse(string(raw))
		if err != nil {
			src.unreadable[name] = err

			return nil //nolint:nilerr // a file it cannot read is noted, and the rest are read
		}
		src.add(name, file)

		return nil
	})
	src.joinParts()

	return src, err
}

// add takes in the types of one file.
func (src *Source) add(name string, file *File) {
	for _, t := range file.AllTypes() {
		src.file[t] = name
		src.types[t.Name] = append(src.types[t.Name], t)
		for _, inner := range t.Types {
			src.outer[inner] = t
		}
		for _, m := range t.Methods {
			found := Declared{In: t, Method: m}
			src.methods[m.Name] = append(src.methods[m.Name], found)
			src.all = append(src.all, found)
		}
	}
}

// joinParts makes the parts of a class split over files one type, its first part standing for the whole: a class may keep its fields
// in one file and the code that uses them in others.
func (src *Source) joinParts() {
	for name, found := range src.types {
		kept := []*Type{}
		first := map[string]*Type{}
		for _, t := range found {
			if !slices.Contains(t.Modifiers, "partial") {
				kept = append(kept, t)

				continue
			}

			// parts are of one class when they share a namespace and the types they are inside
			var nested strings.Builder
			nested.WriteString(t.Namespace)
			for o := src.outer[t]; o != nil; o = src.outer[o] {
				nested.WriteString("." + o.Name)
			}
			key := nested.String()
			if f, ok := first[key]; ok {
				src.whole[t] = f
				src.parts[f] = append(src.parts[f], t)

				continue
			}
			first[key] = t
			src.parts[t] = []*Type{t}
			kept = append(kept, t)
		}
		src.types[name] = kept
	}
}

// Unreadable are the files that could not be read as C#, and why.
func (src *Source) Unreadable() map[string]error { return src.unreadable }

// File is the path of the file a type is written in; a part of a class split over files has its own.
func (src *Source) File(t *Type) string { return src.file[t] }

// Outer is the type a type is declared inside, nil for one that is inside none.
func (src *Source) Outer(t *Type) *Type { return src.outer[t] }

// Types are the types of a name, a class split over files once.
func (src *Source) Types(name string) []*Type { return src.types[name] }

// Type is the one type a type name as written means (Net.Dns, Record?, List<int>), nil when the source has none of the name or more
// than one.
func (src *Source) Type(name string) *Type {
	if found := src.types[TypeName(name)]; len(found) == 1 {
		return found[0]
	}

	return nil
}

// Methods are the methods of a name, in every type.
func (src *Source) Methods(name string) []Declared { return src.methods[name] }

// AllMethods are every method of the source, in the order they were read.
func (src *Source) AllMethods() []Declared { return src.all }

// Parts are the parts of a type, itself alone when it is not split over files.
func (src *Source) Parts(t *Type) []*Type {
	t = src.Whole(t)
	if p := src.parts[t]; p != nil {
		return p
	}

	return []*Type{t}
}

// Whole is the type that stands for t: the first part of a class split over files, and t itself otherwise.
func (src *Source) Whole(t *Type) *Type {
	if w := src.whole[t]; w != nil {
		return w
	}

	return t
}

// Bases are a type and every class it derives from that the source has, nearest first.
func (src *Source) Bases(t *Type) []*Type {
	out := []*Type{}
	for t != nil && !slices.Contains(out, src.Whole(t)) {
		t = src.Whole(t)
		out = append(out, t)

		var next *Type
		for _, part := range src.Parts(t) {
			for _, b := range part.Bases {
				if bt := src.Type(b); bt != nil && bt.Kind == "class" {
					next = bt
				}
			}
		}
		t = next
	}

	return out
}

// Derives reports whether t is of, or derives from it.
func (src *Source) Derives(t, of *Type) bool {
	return slices.Contains(src.Bases(t), of)
}

// MemberType is the type of a field or property of t or of a class it derives from, and the part of the class that declares it; "" and
// nil when it has none of that name.
func (src *Source) MemberType(t *Type, name string) (typ string, in *Type) {
	for _, b := range src.Bases(t) {
		for _, part := range src.Parts(b) {
			for _, f := range part.Fields {
				if f.Name == name {
					return f.Type, part
				}
			}
			for _, p := range part.Properties {
				if p.Name == name {
					return p.Type, part
				}
			}
		}
	}

	return "", nil
}

// TypeName is the plain name of a type as written: Record of Record?, List of List<int>, Dns of Net.Dns.
func TypeName(t string) string {
	t = strings.TrimSuffix(t, "?")
	if i := strings.IndexAny(t, "<["); i >= 0 {
		t = t[:i]
	}

	return t[strings.LastIndex(t, ".")+1:]
}

// ElementOf is the type of what a collection holds: X of X[], List<X> or IReadOnlyCollection<X>, and the value of a dictionary; ""
// when the type is no collection.
func ElementOf(t string) string {
	t = strings.TrimSuffix(t, "?")
	if inner, isArray := strings.CutSuffix(t, "[]"); isArray {
		return inner
	}
	open, end := strings.Index(t, "<"), strings.LastIndex(t, ">")
	if open < 0 || end < open {
		return ""
	}

	args := TypeArgs(t[open+1 : end])

	return args[len(args)-1]
}

// TypeArgs are the types in a list of them, split at the commas outside any brackets: string and List<int, int> of "string, List<int,
// int>".
func TypeArgs(list string) []string {
	var out []string
	depth, from := 0, 0
	for i, r := range list {
		switch r {
		case '<', '(', '[':
			depth++
		case '>', ')', ']':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(list[from:i]))
				from = i + 1
			}
		}
	}

	return append(out, strings.TrimSpace(list[from:]))
}

// BuiltIn is the type of a member .NET gives a type the source does not declare: the count of a collection, the key and value of a pair,
// an item of a tuple, and the members of .NET's own types that code commonly reads (a DateTime's UtcNow, a Uri's Host); "" when it is
// none of those.
func BuiltIn(t, name string) string {
	t = strings.TrimSuffix(t, "?")
	if of, ok := dotnet[TypeName(t)][name]; ok {
		return of
	}

	switch {
	case name == "ToString":
		return "string"
	case name == "GetType":
		return "Type"
	case (name == "Count" || name == "Length") && (strings.HasSuffix(t, "[]") || t == "string" || ElementOf(t) != ""):
		return "int"
	case TypeName(t) == "KeyValuePair" && (name == "Key" || name == "Value") && strings.Contains(t, "<") && strings.HasSuffix(t, ">"):
		if args := TypeArgs(t[strings.Index(t, "<")+1 : len(t)-1]); len(args) == 2 {
			if name == "Key" {
				return args[0]
			}

			return args[1]
		}
	case strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")") && strings.HasPrefix(name, "Item"):
		items := TypeArgs(t[1 : len(t)-1])
		if n, err := strconv.Atoi(strings.TrimPrefix(name, "Item")); err == nil && n >= 1 && n <= len(items) {
			item := items[n-1]
			// an item given a name is its type and then the name
			if i := strings.LastIndex(item, " "); i > 0 && !strings.ContainsAny(item[i+1:], "<>[](),?") {
				item = strings.TrimSpace(item[:i])
			}

			return item
		}
	}

	return ""
}

// dotnet are the types of the members of .NET's own types, by type and member: a property, or what a method gives.
var dotnet = map[string]map[string]string{
	"DateTime":          {"UnixEpoch": "DateTime", "UtcNow": "DateTime", "Now": "DateTime", "MinValue": "DateTime", "MaxValue": "DateTime", "ToUniversalTime": "DateTime", "ToLocalTime": "DateTime", "AddSeconds": "DateTime", "AddMinutes": "DateTime", "AddHours": "DateTime", "AddDays": "DateTime", "AddMilliseconds": "DateTime", "AddTicks": "DateTime", "Add": "DateTime"},
	"string":            {"Join": "string", "Format": "string", "Concat": "string", "Replace": "string", "Substring": "string", "Trim": "string", "ToLower": "string", "ToUpper": "string", "ToLowerInvariant": "string", "ToUpperInvariant": "string", "AsSpan": "ReadOnlySpan<char>"},
	"Type":              {"Name": "string", "FullName": "string"},
	"BitConverter":      {"ToString": "string"},
	"Path":              {"GetFileName": "string", "GetFileNameWithoutExtension": "string", "GetExtension": "string"},
	"Convert":           {"ToHexString": "string", "ToHexStringLower": "string", "ToBase64String": "string"},
	"Encoding":          {"UTF8": "Encoding", "ASCII": "Encoding", "Unicode": "Encoding", "GetString": "string"},
	"Uri":               {"OriginalString": "string", "AbsoluteUri": "string", "Host": "string"},
	"NetworkCredential": {"UserName": "string", "Password": "string", "Domain": "string"},
	"MailAddress":       {"Address": "string", "User": "string", "Host": "string", "DisplayName": "string"},
}

// Abstract reports whether a method has no body of its own.
func (m *Method) Abstract() bool {
	return m.Body == nil && m.Arrow == nil
}

// Takes reports whether a method can be called with n arguments, counting those it has defaults for and a params list.
func (m *Method) Takes(n int) bool {
	need, rest := 0, false
	for _, p := range m.Params {
		switch {
		case p.Modifier == "params":
			rest = true
		case p.Default == nil:
			need++
		}
	}

	return n >= need && (n <= len(m.Params) || rest)
}

// Callee is the name of the method a call calls, and what it is called on: nil when it is called by name alone. The name is "" for a
// call of anything else, such as what another call gave.
func Callee(call *Expr) (name string, on *Expr) {
	switch {
	case call == nil || call.X == nil:
		return "", nil
	case call.X.Kind == ExprMember:
		return call.X.Text, call.X.X
	case call.X.Kind == ExprName:
		return call.X.Text, nil
	default:
		return "", nil
	}
}

// LastName is the last part of a dotted name: MapPost of _webService.MapPost.
func LastName(dotted string) string {
	return dotted[strings.LastIndex(dotted, ".")+1:]
}

// Mentions reports whether statements use a name anywhere, inside lambdas too.
func Mentions(stmts []*Stmt, name string) bool {
	found := false
	Walk(stmts, func(s *Stmt) bool {
		for _, e := range s.Exprs() {
			for _, x := range Expressions(e) {
				if x.Kind == ExprName && x.Text == name {
					found = true
				}
			}
		}

		return !found
	})

	return found
}

// Assigns reports whether statements assign a name a value written as given: done = true.
func Assigns(stmts []*Stmt, name, value string) bool {
	found := false
	Walk(stmts, func(s *Stmt) bool {
		if e := s.Expr; s.Kind == StmtExpr && e != nil && e.Kind == ExprBinary && e.Op == "=" && NameOf(e.X) == name && e.Y != nil && e.Y.Text == value {
			found = true
		}

		return !found
	})

	return found
}

// Returns reports whether statements return anywhere.
func Returns(stmts []*Stmt) bool {
	found := false
	Walk(stmts, func(s *Stmt) bool {
		found = found || s.Kind == StmtReturn

		return !found
	})

	return found
}

// Constant is the value of an expression known without running it, as its text: true, false, null, a number, a string in its quotes, an
// enum's member by its dotted name, or the value known gives a name. It is "" for anything else.
func Constant(e *Expr, known map[string]string) string {
	if e == nil {
		return ""
	}

	switch e.Kind {
	case ExprLiteral, ExprNumber:
		return e.Text
	case ExprString:
		return `"` + e.Text + `"`
	case ExprMember:
		if e.X != nil && e.X.Kind == ExprName && e.X.Text != "" && e.X.Text[0] >= 'A' && e.X.Text[0] <= 'Z' {
			return NameOf(e)
		}
	case ExprName:
		return known[e.Text]
	default:
	}

	return ""
}
