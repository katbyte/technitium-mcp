package main

// source.go reads Technitium's C# source: which method answers each call, and what it writes as its answer, followed call by call through the
// methods it hands its JSON writer to.

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/katbyte/pandorest/csharp"
)

// writerType is the type the server writes its answers with.
const writerType = "Utf8JsonWriter"

// startObject and startArray are the writer's calls that open an object and a list.
const (
	startObject = "WriteStartObject"
	startArray  = "WriteStartArray"
)

// source is the server's C# source, with the files reading it relied on, which are what is vendored, and the fields the server writes around every
// answer, read with the switch that decides where it goes (wrapping).
type source struct {
	*csharp.Source
	used    map[string]bool
	wrapper []string
}

// method is one method of the source and the type it is declared in.
type method = csharp.Declared

// readSource reads every .cs file under a directory, noting those it cannot read.
func readSource(dir fs.FS) (*source, error) {
	read, err := csharp.Load(dir)
	if err != nil {
		return nil, err
	}

	return &source{Source: read, used: map[string]bool{}}, nil
}

// mark notes the files of types reading an answer relied on, which are vendored: a part of a class split over files is its own file.
func (src *source) mark(types ...*csharp.Type) {
	for _, t := range types {
		src.used[src.File(t)] = true
	}
}

// derives reports whether t is of, or derives from it, noting the files of the types between.
func (src *source) derives(t, of *csharp.Type) bool {
	bases := src.Bases(t)
	i := slices.Index(bases, of)
	if i >= 0 {
		src.mark(bases[:i+1]...)
	}

	return i >= 0
}

// memberType is the type of a field or property of t or the classes it derives from, "" when it has none of that name, noting the files of the
// types down to the part that declares it.
func (src *source) memberType(t *csharp.Type, name string) string {
	typ, in := src.MemberType(t, name)
	if in == nil {
		return typ
	}
	bases := src.Bases(t)
	if i := slices.Index(bases, src.Whole(in)); i >= 0 {
		src.mark(bases[:i+1]...)
	}
	src.mark(in)

	return typ
}

// handler is the call a route makes: the method it names, and what it passes it, when it is a delegate calling one.
type handler struct {
	name string
	args []csharp.Arg
}

// routes are the calls the API answers, by path under /api/, and the handler of each: what ConfigureWebServiceRoutes maps.
func (src *source) routes() (map[string]handler, error) {
	found := src.Methods("ConfigureWebServiceRoutes")
	if len(found) != 1 {
		return nil, fmt.Errorf("the source has %d methods named ConfigureWebServiceRoutes, where one maps the API's calls", len(found))
	}

	src.used[src.File(found[0].In)] = true
	out := map[string]handler{}
	var problems []error
	for _, call := range csharp.Calls(found[0].Method.Body) {
		if !slices.Contains([]string{"MapGetAndPost", "MapPost", "MapGet"}, csharp.LastName(csharp.NameOf(call))) || len(call.Args) != 2 {
			continue
		}
		at, to := call.Args[0].Value, call.Args[1].Value
		p, isAPI := strings.CutPrefix(at.Text, "/api/")
		if at.Kind != csharp.ExprString || !isAPI {
			continue
		}

		switch {
		case to.Kind == csharp.ExprMember:
			out[p] = handler{name: to.Text}
		case to.Kind == csharp.ExprLambda && len(csharp.Calls(to.Body)) == 1:
			inner := csharp.Calls(to.Body)[0]
			name, _ := csharp.Callee(inner)
			out[p] = handler{name: name, args: inner.Args}
		default:
			problems = append(problems, fmt.Errorf("line %d: the handler of /api/%s is neither a method nor a delegate calling one", call.Line, p))
		}
	}

	return out, errors.Join(problems...)
}

// how a call's answer is sent, when not as JSON under "response"
const (
	answerBare = "bare" // JSON beside server and status, with no response around it
	answerFile = "file" // a file, not JSON at all
)

// wrapping is how each call whose answer is not under "response" sends it, by path under /api/: read from the switch on the request's path that
// decides it, where a case setting needsJsonResponseObject false answers bare, and one returning without setting it answers a file.
func (src *source) wrapping() (map[string]string, error) {
	var sw *csharp.Stmt
	var in *csharp.Method
	for _, m := range src.AllMethods() {
		csharp.Walk(m.Method.Body, func(s *csharp.Stmt) bool {
			if s.Kind == csharp.StmtSwitch && csharp.NameOf(s.Expr) == "request.Path" && slices.ContainsFunc(s.Cases, func(c csharp.Case) bool { return csharp.Mentions(c.Body, "needsJsonResponseObject") }) {
				sw, in = s, m.Method
				src.used[src.File(m.In)] = true
			}

			return true
		})
	}
	if sw == nil {
		return nil, errors.New("the source has no switch on the request's path that sets needsJsonResponseObject")
	}

	// the same method writes the fields around the answer: server and status
	src.wrapper = nil
	for _, c := range csharp.Calls(in.Body) {
		if name, _ := csharp.Callee(c); name == "WriteString" && len(c.Args) > 0 && c.Args[0].Value.Kind == csharp.ExprString && !slices.Contains(src.wrapper, c.Args[0].Value.Text) {
			src.wrapper = append(src.wrapper, c.Args[0].Value.Text)
		}
	}
	if len(src.wrapper) == 0 {
		return nil, errors.New("the method that decides where an answer goes writes no field around it")
	}

	out := map[string]string{}
	for _, c := range sw.Cases {
		how := ""
		switch {
		case csharp.Mentions(c.Body, "needsJsonResponseObject"):
			if csharp.Assigns(c.Body, "needsJsonResponseObject", "false") {
				how = answerBare
			}
		case csharp.Returns(c.Body):
			how = answerFile
		}
		if how == "" {
			continue
		}
		for _, l := range c.Labels {
			if l.Value == nil || l.Value.Kind != csharp.ExprString {
				continue
			}
			if p, isAPI := strings.CutPrefix(l.Value.Text, "/api/"); isAPI {
				out[p] = how
			}
		}
	}

	return out, nil
}

// pathKinds is the method that says which node of a cluster each call must run on, by its path, and passedOn reads what it says.
const pathKinds = "GetClusterNodeTypeForPath"

// passedOn is how a call is sent to another node of a cluster: the parameter that names the node, and whether the server passes a call on to
// the node it names, by path under /api/. pathKinds gives each path a kind of node; the server's switch on that kind handles some kinds itself,
// and in its default case reads the parameter and passes the call on. A path pathKinds gives a kind the switch handles is not passed on.
func (src *source) passedOn() (node string, passed func(call string) bool, err error) {
	found := src.Methods(pathKinds)
	if len(found) != 1 {
		return "", nil, fmt.Errorf("the source has %d methods named %s, where one says which node each call runs on", len(found), pathKinds)
	}
	src.used[src.File(found[0].In)] = true

	// each path pathKinds names, and the kind it gives it; the kind it gives every other path
	kindOf, otherwise := map[string]string{}, ""
	csharp.Walk(found[0].Method.Body, func(s *csharp.Stmt) bool {
		if s.Kind != csharp.StmtSwitch {
			return true
		}
		for _, c := range s.Cases {
			var gives string
			for _, r := range c.Body {
				if r.Kind == csharp.StmtReturn {
					gives = csharp.NameOf(r.Expr)
				}
			}
			for _, l := range c.Labels {
				if l.Default {
					otherwise = gives
				} else if l.Value != nil && l.Value.Kind == csharp.ExprString {
					if p, isAPI := strings.CutPrefix(l.Value.Text, "/api/"); isAPI {
						kindOf[p] = gives
					}
				}
			}
		}

		return false
	})
	if len(kindOf) == 0 || otherwise == "" {
		return "", nil, fmt.Errorf("%s has no switch on the path that gives each a kind of node", pathKinds)
	}

	// the switch on the kind a path is given: the kinds it handles itself, and the parameter its default case reads
	handled := map[string]bool{}
	for _, m := range src.AllMethods() {
		if !slices.ContainsFunc(csharp.Calls(m.Method.Body), func(c *csharp.Expr) bool { name, _ := csharp.Callee(c); return name == pathKinds }) {
			continue
		}
		src.used[src.File(m.In)] = true
		csharp.Walk(m.Method.Body, func(s *csharp.Stmt) bool {
			if s.Kind != csharp.StmtSwitch {
				return true
			}
			for _, c := range s.Cases {
				for _, l := range c.Labels {
					switch {
					case l.Default:
						for _, call := range csharp.Calls(c.Body) {
							if _, reads := readers[csharp.LastName(csharp.NameOf(call.X))]; reads && len(call.Args) > 0 && call.Args[0].Value.Kind == csharp.ExprString {
								node = call.Args[0].Value.Text
							}
						}
					case l.Value != nil:
						handled[csharp.NameOf(l.Value)] = true
					}
				}
			}

			return true
		})
	}
	if node == "" {
		return "", nil, fmt.Errorf("no switch on the kind %s gives a path reads, in its default case, the node to pass a call on to", pathKinds)
	}

	return node, func(call string) bool {
		kind, named := kindOf[call]
		if !named {
			kind = otherwise
		}

		return !handled[kind]
	}, nil
}

// kind is what a value of an answer is.
type kind string

const (
	kindObject  kind = "object"
	kindList    kind = "array"
	kindString  kind = "string"
	kindInteger kind = "integer"
	kindNumber  kind = "number"
	kindBool    kind = "boolean"
	kindNull    kind = "null"
	kindAny     kind = "any"
	// kindTime is text the server writes from a date and time, which the document gives as one
	kindTime kind = "time"
)

// shape is the shape of a value written, built up as the writes are followed.
type shape struct {
	kinds []kind
	// props are an object's fields by name, in the order first written; keyed is a field written under a name known only when it runs
	props map[string]*field
	order []string
	keyed *shape
	items *shape
	// from is what the method that wrote the whole of an object names it, labelled the record of that name; conflicted when two would
	from string
}

// conflicted marks a shape two methods would name.
const conflicted = "-"

// label names an object for the method writing it, unless another has.
func (s *shape) label(name string) {
	switch s.from {
	case "":
		s.from = name
	case name:
	default:
		s.from = conflicted
	}
}

// field is one field of an object, and whether every answer has it.
type field struct {
	shape  *shape
	always bool
}

func (s *shape) is(k kind) *shape {
	if !slices.Contains(s.kinds, k) {
		s.kinds = append(s.kinds, k)
	}
	if k == kindObject && s.props == nil {
		s.props = map[string]*field{}
	}

	return s
}

// prop is the field of an object of that name, made the first time it is written.
func (s *shape) prop(name string, always bool) *shape {
	s.is(kindObject)
	f := s.props[name]
	if f == nil {
		f = &field{shape: &shape{}, always: always}
		s.props[name] = f
		s.order = append(s.order, name)
	} else if !always {
		f.always = false
	}

	return f.shape
}

// open is a container being written: its shape, the field name waiting for a value, when one is, and whether the walk was sure where it opened.
type open struct {
	s         *shape
	pending   string
	keyed     bool
	outerSure bool
}

// union adds a shape a value may have to another it may have instead: a field one has and the other does not is not in every answer.
func union(acc, v *shape) {
	for _, k := range v.kinds {
		acc.is(k)
	}
	if acc.from != v.from {
		acc.from = conflicted
	}
	for _, n := range acc.order {
		if _, both := v.props[n]; !both {
			acc.props[n].always = false
		}
	}
	for _, n := range v.order {
		vf := v.props[n]
		af, both := acc.props[n]
		if !both {
			acc.prop(n, false)
			acc.props[n].shape = vf.shape

			continue
		}
		af.always = af.always && vf.always
		union(af.shape, vf.shape)
	}
	acc.items = either(acc.items, v.items)
	acc.keyed = either(acc.keyed, v.keyed)
}

// either is the union of two shapes either of which may be missing.
func either(a, b *shape) *shape {
	switch {
	case a == nil:
		return b
	case b != nil:
		union(a, b)
	}

	return a
}

// empty reports whether nothing has been written into a shape.
func (s *shape) empty() bool {
	return len(s.kinds) == 0 && len(s.order) == 0 && s.items == nil && s.keyed == nil
}

// mergeInto writes what src holds into dst, its fields in every answer only where the walk is sure.
func mergeInto(dst, src *shape, sure bool) {
	for _, k := range src.kinds {
		dst.is(k)
	}
	for _, n := range src.order {
		sf := src.props[n]
		d := dst.prop(n, sf.always && sure)
		if d.empty() {
			*d = *sf.shape
		} else {
			union(d, sf.shape)
		}
	}
	dst.items = either(dst.items, src.items)
	dst.keyed = either(dst.keyed, src.keyed)
}

// follow is one walk through what a handler writes.
type follow struct {
	src  *source
	self *csharp.Type
	// writers are the names the answer's JSON writer goes by in the method being followed, and vars the types of the names it declares
	writers map[string]bool
	vars    map[string]string
	// known are the method's parameters given a constant by the call that reached it: authoritativeZoneRecords is true
	known map[string]string
	stack []*open
	// sure is the walk being on every way through the method: a field written then is in every answer
	sure bool
	// depth is how many calls deep the walk is, to stop at one that calls itself
	depth    int
	problems *[]error
	where    string
	// base is how deep the answer was when the method being followed was entered, and name what an object it opens there is named
	base int
	name string
	// whole are the objects a method was handed empty and wrote fields into, with how many: one written into again after is not its record
	whole map[*shape]int
}

// recordName is what an object a method writes the whole of is named: ZoneInfo for WriteZoneInfoAsJson, the type for its SerializeTo.
func recordName(m method) string {
	name := strings.TrimPrefix(m.Method.Name, "Write")
	for _, suffix := range []string{"AsJson", "ToJson", "Json"} {
		name = strings.TrimSuffix(name, suffix)
	}
	if name == "" || name == "SerializeTo" || name == "To" || name == m.Method.Name && !strings.HasPrefix(m.Method.Name, "Write") {
		return m.In.Name
	}

	return name
}

func (f *follow) fail(line int, format string, args ...any) {
	*f.problems = append(*f.problems, fmt.Errorf("%s line %d: %s", f.where, line, fmt.Sprintf(format, args...)))
}

// top is the container being written.
func (f *follow) top() *open {
	return f.stack[len(f.stack)-1]
}

// enter follows a method, called with those arguments.
func (f *follow) enter(in method, args []csharp.Arg, known map[string]string) {
	f.src.used[f.src.File(in.In)] = true
	f.self = in.In
	f.where = in.In.Name + "." + in.Method.Name
	f.vars = map[string]string{}
	f.known = map[string]string{}
	for i, p := range in.Method.Params {
		f.vars[p.Name] = p.Type
		switch {
		case i < len(args):
			if v := csharp.Constant(args[i].Value, known); v != "" {
				f.known[p.Name] = v
			}
		case p.Default != nil:
			if v := csharp.Constant(p.Default, nil); v != "" {
				f.known[p.Name] = v
			}
		}
	}
	f.stmts(in.Method.Body)
	f.expr(in.Method.Arrow)
}

// typeOfExpr is the type of an expression where the source says, "" where it does not.
func (f *follow) typeOfExpr(e *csharp.Expr) string {
	if e == nil {
		return ""
	}
	switch e.Kind {
	case csharp.ExprName:
		if e.Text == "this" {
			return f.self.Name
		}
		if t, ok := f.vars[e.Text]; ok {
			return t
		}
		for t := f.self; t != nil; t = f.src.Outer(t) {
			if mt := f.src.memberType(t, e.Text); mt != "" {
				return mt
			}
		}
		if t := f.src.Type(e.Text); t != nil {
			f.src.mark(t)

			return e.Text
		}
	case csharp.ExprString:
		return "string"
	case csharp.ExprBinary:
		x, y := f.typeOfExpr(e.X), f.typeOfExpr(e.Y)
		switch {
		case e.Op == "+" && (x == "string" || y == "string"):
			return "string"
		case e.Op == "??" && x != "":
			return strings.TrimSuffix(x, "?")
		case e.Op == "??":
			return y
		}
	case csharp.ExprConditional:
		return cmp.Or(f.typeOfExpr(e.Y), f.typeOfExpr(e.Z))
	case csharp.ExprMember:
		x := f.typeOfExpr(e.X)
		// the value behind a nullable is of the type it holds
		if e.Text == "Value" && strings.HasSuffix(x, "?") {
			return strings.TrimSuffix(x, "?")
		}
		if t := f.src.Type(x); t != nil {
			f.src.mark(t)

			return f.src.memberType(t, e.Text)
		}

		return csharp.BuiltIn(ownerOf(e.X, x), e.Text)
	case csharp.ExprIndex:
		return csharp.ElementOf(f.typeOfExpr(e.X))
	case csharp.ExprNew, csharp.ExprCast, csharp.ExprAs:
		return e.Type
	case csharp.ExprCall:
		name, on := csharp.Callee(e)
		in := f.self
		if on != nil {
			in = f.src.Type(f.typeOfExpr(on))
		}
		bases := f.src.Bases(in)
		for i, b := range bases {
			for _, part := range f.src.Parts(b) {
				if m := part.Method(name); m != nil {
					f.src.mark(append(slices.Clone(bases[:i+1]), part)...)

					return m.Returns
				}
			}
		}
		// a method .NET gives
		if on != nil {
			return csharp.BuiltIn(ownerOf(on, f.typeOfExpr(on)), name)
		}
	default:
	}

	return ""
}

// ownerOf is the type a member is asked of: of typ, the type of what it is asked of, or a name the source gives no type for, which may be a type of
// .NET's own, as DateTime of DateTime.UtcNow.
func ownerOf(e *csharp.Expr, typ string) string {
	if typ == "" && e != nil && e.Kind == csharp.ExprName {
		return e.Text
	}

	return typ
}

// text is the text an expression is known to be: a string written out, or a parameter a caller gave one, as WriteStringArray is its field's name.
func (f *follow) text(e *csharp.Expr) (string, bool) {
	switch {
	case e == nil:
		return "", false
	case e.Kind == csharp.ExprString && !e.Interpolated:
		return e.Text, true
	case e.Kind == csharp.ExprName:
		v := f.known[e.Text]
		if len(v) >= 2 && v[0] == '"' {
			return v[1 : len(v)-1], true
		}
	}

	return "", false
}

// value is where the next value goes: the field named by WritePropertyName, a field of name, or the next item of a list.
func (f *follow) value(line int, name *csharp.Expr) *shape {
	o := f.top()
	switch {
	case name != nil:
		if text, known := f.text(name); known {
			return o.s.prop(text, f.sure)
		}

		// a field whose name is only known when it runs: the object is a map
		o.s.is(kindObject)
		if o.s.keyed == nil {
			o.s.keyed = &shape{}
		}

		return o.s.keyed
	case o.pending != "":
		p := o.pending
		o.pending = ""

		return o.s.prop(p, f.sure)
	case o.keyed:
		o.keyed = false
		if o.s.keyed == nil {
			o.s.keyed = &shape{}
		}

		return o.s.keyed
	case slices.Contains(o.s.kinds, kindList):
		if o.s.items == nil {
			o.s.items = &shape{}
		}

		return o.s.items
	default:
		f.fail(line, "a value is written with no field named for it")

		return &shape{}
	}
}

// decimals are the C# types of a number that need not be whole.
var decimals = []string{"double", "float", "decimal", "Double", "Single", "Decimal"}

// timeSpanTotals are the members of a TimeSpan that are not whole.
var timeSpanTotals = []string{"TotalDays", "TotalHours", "TotalMinutes", "TotalSeconds", "TotalMilliseconds", "TotalMicroseconds", "TotalNanoseconds"}

// numberKind is whether a number written is whole, by the type of what is written, or a cast or a literal with a decimal point in it; one whose
// type is not known is a problem.
func (f *follow) numberKind(e *csharp.Expr) kind {
	if slices.Contains(decimals, strings.TrimSuffix(f.typeOfExpr(e), "?")) {
		return kindNumber
	}
	for _, x := range csharp.Expressions(e) {
		lower := strings.ToLower(x.Text)
		switch {
		case x.Kind == csharp.ExprCast && slices.Contains(decimals, x.Type):
			return kindNumber
		case x.Kind == csharp.ExprNumber && !strings.HasPrefix(lower, "0x") && strings.ContainsAny(lower, ".edfm"):
			return kindNumber
		case x.Kind == csharp.ExprMember && slices.Contains(timeSpanTotals, x.Text):
			return kindNumber
		case x.Kind == csharp.ExprCall && csharp.NameOf(x) == "Math.Round" && len(x.Args) > 1:
			return kindNumber
		}
	}

	// a number of a type the source does not give could be either
	if e.Kind != csharp.ExprNumber && f.typeOfExpr(e) == "" {
		f.fail(e.Line, "the number %s is of a type the source does not give, so whether it is whole cannot be told", csharp.NameOf(e))
	}

	return kindInteger
}

// times are the C# types of a date and time, which the writer writes as text.
var times = []string{"DateTime", "DateTimeOffset"}

// textKind is whether text written is a date and time, by the type of what is written.
func (f *follow) textKind(e *csharp.Expr) kind {
	t := strings.TrimSuffix(f.typeOfExpr(e), "?")
	if slices.Contains(times, t) {
		return kindTime
	}
	if t == "" && e != nil {
		f.fail(e.Line, "the text %s is of a type the source does not give, so whether it is a date cannot be told", csharp.NameOf(e))
	}

	return kindString
}

// call follows one call on the writer, or into a method the writer is handed to.
func (f *follow) call(c *csharp.Expr) {
	name, on := csharp.Callee(c)
	if on != nil && on.Kind == csharp.ExprName && f.writers[on.Text] {
		f.write(c, name, on)

		return
	}

	// a call the writer is handed to is followed into the method
	for i, a := range c.Args {
		if a.Value != nil && a.Value.Kind == csharp.ExprName && f.writers[a.Value.Text] {
			f.into(c.Line, name, f.candidates(name, on, len(c.Args), i), c.Args, i)

			return
		}
	}
}

// quiet are the calls on a Utf8JsonWriter that write nothing.
var quiet = []string{"Flush", "FlushAsync", "Dispose", "DisposeAsync", "Reset"}

// write follows a call on the writer itself.
func (f *follow) write(c *csharp.Expr, verb string, writer *csharp.Expr) {
	arg := func(i int) *csharp.Expr {
		if i < len(c.Args) {
			return c.Args[i].Value
		}

		return nil
	}
	named := len(c.Args) > 0 && !strings.HasSuffix(verb, "Value") && verb != startObject && verb != startArray
	var name *csharp.Expr
	valueAt := 0
	if named {
		name, valueAt = arg(0), 1
	}

	switch verb {
	case startObject, startArray:
		s := f.value(c.Line, arg(0))
		if verb == startObject {
			s.is(kindObject)
		} else {
			s.is(kindList)
		}
		// an object a method opens at its own level is its record, unless it names the field itself: that is a field of what it was handed
		if verb == startObject && f.name != "" && len(f.stack) == f.base && arg(0) == nil {
			s.label(f.name)
		}
		// a field of what is opened is in every one of it when written on every way from here to where it closes
		f.stack = append(f.stack, &open{s: s, outerSure: f.sure})
		f.sure = true
	case "WriteEndObject", "WriteEndArray":
		if len(f.stack) <= 1 {
			f.fail(c.Line, "%s closes more than was opened", verb)

			return
		}
		f.sure = f.top().outerSure
		f.stack = f.stack[:len(f.stack)-1]
	case "WritePropertyName":
		if text, known := f.text(arg(0)); known {
			f.top().pending = text
		} else {
			f.top().keyed = true
		}
	case "WriteString", "WriteStringValue":
		f.value(c.Line, name).is(f.textKind(arg(valueAt)))
	case "WriteBase64String", "WriteBase64StringValue", "WriteCommentValue":
		f.value(c.Line, name).is(kindString)
	case "WriteNumber", "WriteNumberValue":
		f.value(c.Line, name).is(f.numberKind(arg(valueAt)))
	case "WriteBoolean", "WriteBooleanValue":
		f.value(c.Line, name).is(kindBool)
	case "WriteNull", "WriteNullValue":
		f.value(c.Line, name).is(kindNull)
	case "WriteRawValue", "WriteRaw":
		f.value(c.Line, nil).is(kindAny)
	default:
		if slices.Contains(quiet, verb) {
			return
		}

		// an extension method of the writer, the writer its first argument
		var found []method
		for _, m := range f.src.Methods(verb) {
			if len(m.Method.Params) > 0 && m.Method.Params[0].Modifier == "this" && csharp.TypeName(m.Method.Params[0].Type) == writerType && m.Method.Takes(len(c.Args)+1) {
				found = append(found, m)
			}
		}
		f.into(c.Line, verb, found, append([]csharp.Arg{{Value: writer}}, c.Args...), 0)
	}
}

// candidates are the methods a call of name on an expression could be, which take the writer as argument at: the nearest of the type it is
// called on and its bases, and the overrides of the types derived from it, any of which may be the one run.
func (f *follow) candidates(name string, on *csharp.Expr, n, at int) []method {
	var all []method
	for _, m := range f.src.Methods(name) {
		if at < len(m.Method.Params) && csharp.TypeName(m.Method.Params[at].Type) == writerType && m.Method.Takes(n) {
			all = append(all, m)
		}
	}

	var in []*csharp.Type
	switch {
	case on == nil:
		for t := f.self; t != nil; t = f.src.Outer(t) {
			in = append(in, t)
		}
	case on.Kind == csharp.ExprName && on.Text == "base":
		if bases := f.src.Bases(f.self); len(bases) > 1 {
			in = append(in, bases[1])
		}
	default:
		if t := f.src.Type(f.typeOfExpr(on)); t != nil {
			in = append(in, t)
		}
	}

	for _, t := range in {
		t = f.src.Whole(t)
		var out []method
		bases := f.src.Bases(t)
		for j, b := range bases {
			if i := slices.IndexFunc(all, func(m method) bool { return f.src.Whole(m.In) == b }); i >= 0 {
				f.src.mark(append(slices.Clone(bases[:j+1]), all[i].In)...)
				if !all[i].Method.Abstract() {
					out = append(out, all[i])
				}

				break
			}
		}
		for _, m := range all {
			if f.src.Whole(m.In) != t && f.src.derives(m.In, t) && !m.Method.Abstract() {
				out = append(out, m)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if len(all) == 1 {
		return all
	}

	return nil
}

// into follows a call into the methods it may run, the writer handed to them as argument at: any one of them, when it may be more than one.
func (f *follow) into(line int, name string, found []method, args []csharp.Arg, at int) {
	switch {
	case len(found) == 0:
		f.fail(line, "the writer is handed to %s, which the source has no one method for", name)

		return
	case f.depth > 16:
		f.fail(line, "the writer is handed on more than 16 calls deep, at %s", name)

		return
	}

	top := f.top()
	if len(found) == 1 {
		handed := top.pending == "" && !top.keyed && len(top.s.order) == 0 && top.s.from == "" && slices.Contains(top.s.kinds, kindObject)
		inner := &follow{src: f.src, writers: map[string]bool{found[0].Method.Params[at].Name: true}, stack: f.stack, sure: f.sure, depth: f.depth + 1, problems: f.problems, base: len(f.stack), name: recordName(found[0]), whole: f.whole}
		inner.enter(found[0], args, f.known)
		if len(inner.stack) != len(f.stack) {
			f.fail(line, "%s.%s leaves the answer %d deeper than it found it", found[0].In.Name, name, len(inner.stack)-len(f.stack))
		}
		// an object handed to a method empty that it writes the fields of is named for it, as one it opened itself would be: the cluster
		// state every cluster call answers with
		if handed && len(top.s.order) > 0 && top.s.from == "" {
			top.s.label(recordName(found[0]))
			f.whole[top.s] = len(top.s.order)
		}

		return
	}

	// each of the methods it may run writes into a container of its own, and what they write is joined: a field only some write is not in
	// every answer
	var merged *shape
	took := false
	for _, m := range found {
		tmp := &open{s: &shape{}, pending: top.pending, keyed: top.keyed}
		for _, k := range top.s.kinds {
			tmp.s.is(k)
		}
		inner := &follow{src: f.src, writers: map[string]bool{m.Method.Params[at].Name: true}, stack: []*open{tmp}, sure: true, depth: f.depth + 1, problems: f.problems, base: 1, name: recordName(m), whole: f.whole}
		inner.enter(m, args, f.known)
		if len(inner.stack) != 1 {
			f.fail(line, "%s.%s leaves the answer %d deeper than it found it", m.In.Name, name, len(inner.stack)-1)
		}
		took = took || tmp.pending != top.pending || tmp.keyed != top.keyed
		merged = either(merged, tmp.s)
	}
	mergeInto(top.s, merged, f.sure)
	if took {
		top.pending, top.keyed = "", false
	}
}

// goesTrue and goesFalse are the ways decided says a condition goes.
const (
	goesTrue  = "true"
	goesFalse = "false"
)

// decided is which way a condition goes when the parameters it reads are known: goesTrue, goesFalse, or "" when it is not known.
func (f *follow) decided(e *csharp.Expr) string {
	if e == nil {
		return ""
	}
	switch {
	case e.Kind == csharp.ExprUnary && e.Op == "!":
		switch f.decided(e.X) {
		case goesTrue:
			return goesFalse
		case goesFalse:
			return goesTrue
		}
	case e.Kind == csharp.ExprBinary && (e.Op == "==" || e.Op == "!="):
		x, y := csharp.Constant(e.X, f.known), csharp.Constant(e.Y, f.known)
		if x == "" || y == "" {
			return ""
		}
		if (x == y) == (e.Op == "==") {
			return goesTrue
		}

		return goesFalse
	case e.Kind == csharp.ExprBinary && (e.Op == "&&" || e.Op == "||"):
		x, y := f.decided(e.X), f.decided(e.Y)
		if e.Op == "&&" && (x == goesFalse || y == goesFalse) || e.Op == "||" && (x == goesTrue || y == goesTrue) {
			return map[string]string{"&&": goesFalse, "||": goesTrue}[e.Op]
		}
		if x != "" && x == y {
			return x
		}
	default:
		if v := csharp.Constant(e, f.known); v == goesTrue || v == goesFalse {
			return v
		}
	}

	return ""
}

// alternatives follows ways through a method of which one or none runs, each from where the writer stood before them, and says whether any may
// return.
func (f *follow) alternatives(ways ...[]*csharp.Stmt) bool {
	top := f.top()
	pending, keyed := top.pending, top.keyed
	took, returned, was := false, false, f.sure
	f.sure = false
	for _, way := range ways {
		top.pending, top.keyed = pending, keyed
		returned = f.stmts(way) || returned
		took = took || top.pending != pending || top.keyed != keyed
	}
	f.sure = was
	if took {
		top.pending, top.keyed = "", false
	}

	return returned
}

// stmts follows statements in order, and says whether they may have returned, after which nothing is sure.
func (f *follow) stmts(stmts []*csharp.Stmt) bool {
	returned := false
	for _, s := range stmts {
		if f.stmt(s) {
			returned = true
			f.sure = false
		}
	}

	return returned
}

// declare notes the type of a name declared, and whether it is the answer's writer.
func (f *follow) declare(typ, name string, value *csharp.Expr) {
	if typ == "var" || typ == "" {
		typ = f.typeOfExpr(value)
	}
	f.vars[name] = typ
	if value != nil && (strings.HasSuffix(csharp.NameOf(value), "GetCurrentJsonWriter") || value.Kind == csharp.ExprName && f.writers[value.Text]) {
		f.writers[name] = true
	}
}

// stmt follows one statement, and says whether it may return.
func (f *follow) stmt(s *csharp.Stmt) bool {
	switch s.Kind {
	case csharp.StmtExpr, csharp.StmtThrow:
		// a throw is a refusal, not an answer: what follows is written whenever an answer is
		f.expr(s.Expr)
	case csharp.StmtDeclare:
		for _, v := range s.Vars {
			f.expr(v.Value)
			f.declare(s.Type, v.Name, v.Value)
		}
	case csharp.StmtReturn:
		f.expr(s.Expr)

		return true
	case csharp.StmtIf:
		f.expr(s.Expr)
		switch f.decided(s.Expr) {
		case goesTrue:
			return f.stmts(s.Body)
		case goesFalse:
			return f.stmts(s.Else)
		}

		return f.alternatives(s.Body, s.Else)
	case csharp.StmtSwitch:
		f.expr(s.Expr)
		value := csharp.Constant(s.Expr, f.known)
		var ways [][]*csharp.Stmt
		for _, c := range s.Cases {
			if value == "" || slices.ContainsFunc(c.Labels, func(l csharp.Label) bool { return l.Default || csharp.Constant(l.Value, nil) == value }) {
				ways = append(ways, c.Body)
			}
		}

		return f.alternatives(ways...)
	case csharp.StmtForeach:
		f.expr(s.Expr)
		if len(s.Vars) > 0 {
			typ := s.Type
			if typ == "var" {
				typ = csharp.ElementOf(f.typeOfExpr(s.Expr))
			}
			f.vars[s.Vars[0].Name] = typ
		}

		return f.alternatives(s.Body)
	case csharp.StmtFor, csharp.StmtWhile, csharp.StmtDo:
		f.stmts(s.Init)
		f.expr(s.Expr)

		return f.alternatives(s.Body)
	case csharp.StmtTry:
		returned := f.stmts(s.Body)
		for _, c := range s.Catches {
			returned = f.alternatives(c.Body) || returned
		}

		return f.stmts(s.Finally) || returned
	case csharp.StmtUsing, csharp.StmtLock, csharp.StmtBlock:
		for _, v := range s.Vars {
			f.expr(v.Value)
			f.declare(s.Type, v.Name, v.Value)
		}
		f.expr(s.Expr)

		return f.stmts(s.Body)
	default:
	}

	return false
}

// expr follows the calls in an expression, and those in any lambda in it as statements that may or may not run.
func (f *follow) expr(e *csharp.Expr) {
	if e == nil {
		return
	}
	switch e.Kind {
	case csharp.ExprLambda:
		was := f.sure
		f.sure = false
		f.stmts(e.Body)
		f.expr(e.X)
		f.sure = was

		return
	case csharp.ExprConditional:
		f.expr(e.X)
		was := f.sure
		f.sure = false
		f.expr(e.Y)
		f.expr(e.Z)
		f.sure = was

		return
	case csharp.ExprCall:
		f.expr(e.X)
		for _, a := range e.Args {
			f.expr(a.Value)
		}
		f.call(e)

		return
	case csharp.ExprDeclaration:
		f.vars[e.Text] = e.Type

		return
	case csharp.ExprIs:
		f.expr(e.X)
		// x is SomeType name declares name
		if len(e.Pattern) == 2 && e.Pattern[0].Kind == csharp.TokenName && e.Pattern[1].Kind == csharp.TokenName {
			f.vars[e.Pattern[1].Text] = e.Pattern[0].Text
		}

		return
	default:
	}
	for _, x := range []*csharp.Expr{e.X, e.Y, e.Z} {
		f.expr(x)
	}
	for _, a := range e.Args {
		f.expr(a.Value)
	}
	for _, x := range e.Items {
		f.expr(x)
	}
}

// answer is what a handler writes into the object it is given, followed from its method with the arguments its route passes.
func (src *source) answer(p string, h handler) (*shape, []error) {
	found := src.handlers(h)
	if len(found) != 1 {
		return nil, []error{fmt.Errorf("/api/%s is answered by %s, which the source has %d methods for", p, h.name, len(found))}
	}

	var problems []error
	root := (&shape{}).is(kindObject)
	f := &follow{src: src, writers: map[string]bool{}, stack: []*open{{s: root}}, sure: true, problems: &problems, whole: map[*shape]int{}}
	f.enter(found[0], h.args, nil)
	if len(f.stack) != 1 {
		problems = append(problems, fmt.Errorf("/api/%s: %s leaves %d of what it opens unclosed", p, h.name, len(f.stack)-1))
	}
	// an object written into after the method that named it was done is more than that method's record
	for s, fields := range f.whole {
		if len(s.order) != fields {
			s.from = conflicted
		}
	}

	return root, problems
}
