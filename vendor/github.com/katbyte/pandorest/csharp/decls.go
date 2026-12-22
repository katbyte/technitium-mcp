package csharp

import (
	"slices"
	"strings"
)

// File is a file of C#: the types it declares, nested ones inside theirs.
type File struct {
	Types []*Type
}

// Type is a class, struct, interface, record or enum, with its members.
type Type struct {
	Kind      string // class, struct, interface, record or enum
	Name      string
	Namespace string
	Line      int
	Modifiers []string
	Bases     []string

	Fields     []*Field
	Properties []*Property
	Methods    []*Method
	Types      []*Type
	Members    []*Member // an enum's
}

// Field is a field or a constant, with the value it is given, nil when none is.
type Field struct {
	Name      string
	Type      string
	Value     *Expr
	Modifiers []string
	Line      int
}

// Property is a property: its accessors, or the expression it is written as, and its first value.
type Property struct {
	Name      string
	Type      string
	Modifiers []string
	Line      int
	Accessors []*Method // get, set and init, each with its body when it has one
	Arrow     *Expr
	Value     *Expr
}

// Member is one value of an enum, and what it is set to, nil when it follows the one before.
type Member struct {
	Name  string
	Value *Expr
	Line  int
}

// Method is a method, a constructor, an operator, a local function or an accessor: its parameters and its body, or the expression it is
// written as.
type Method struct {
	Name        string
	Returns     string // "" for a constructor
	Modifiers   []string
	Line        int
	TypeParams  []string
	Params      []Param
	Body        []*Stmt
	Arrow       *Expr
	Constructor bool
}

// Param is one parameter: its name, its type ("" for a lambda's that leaves it out), out, ref, in, params or this when it is given so, and
// its default, nil when it has none.
type Param struct {
	Name     string
	Type     string
	Modifier string
	Default  *Expr
}

// Method is the type's first method of that name, nil when it has none.
func (t *Type) Method(name string) *Method {
	for _, m := range t.Methods {
		if m.Name == name {
			return m
		}
	}

	return nil
}

// AllTypes is every type in a file, each before those nested in it.
func (f *File) AllTypes() []*Type {
	var out []*Type
	var add func(types []*Type)
	add = func(types []*Type) {
		for _, t := range types {
			out = append(out, t)
			add(t.Types)
		}
	}
	add(f.Types)

	return out
}

// typeModifiers are the words a declaration of a type or member may start with.
var typeModifiers = map[string]bool{"public": true, "private": true, "protected": true, "internal": true, "static": true, "abstract": true, "sealed": true, "partial": true, "readonly": true, "unsafe": true, "new": true, "virtual": true, "override": true, "extern": true, "async": true, "const": true, "volatile": true, "file": true, "required": true, "ref": true, "implicit": true, "explicit": true}

// Parse reads a file of C# into the types it declares.
func Parse(src string) (*File, error) {
	toks, err := Tokenize(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	f := &File{}
	if err := p.declarations(f, "", ""); err != nil {
		return nil, err
	}

	return f, nil
}

// declarations reads what a file or a namespace holds, to its end, into f: usings, namespaces and types.
func (p *parser) declarations(f *File, namespace, end string) error {
	for !p.done() && !p.is(end) {
		switch {
		case p.is("using", "global", "extern"):
			// using System; using X = Y; global using Z; extern alias A
			for !p.done() && !p.take(";") {
				p.at++
			}
		case p.take("namespace"):
			name := p.dotted()
			if namespace != "" {
				name = namespace + "." + name
			}
			if p.take(";") {
				// a namespace for the rest of the file
				return p.declarations(f, name, end)
			}
			if err := p.expect("{"); err != nil {
				return err
			}
			if err := p.declarations(f, name, "}"); err != nil {
				return err
			}
			if err := p.expect("}"); err != nil {
				return err
			}
		case p.is("["):
			// an attribute of the assembly or of what follows
			if err := p.attributes(); err != nil {
				return err
			}
		case p.take(";"):
		default:
			t, err := p.typeDeclaration(namespace)
			if err != nil {
				return err
			}
			if t != nil {
				f.Types = append(f.Types, t)
			}
		}
	}

	return nil
}

// dotted reads a dotted name: System.Text.
func (p *parser) dotted() string {
	var parts []string
	for p.tok(0).Kind == TokenName {
		parts = append(parts, p.tok(0).Text)
		p.at++
		if !p.take(".") {
			break
		}
	}

	return strings.Join(parts, ".")
}

// attributes steps over attributes: [Obsolete], [return: NotNull].
func (p *parser) attributes() error {
	for p.is("[") {
		end := p.closing(p.at)
		if end < 0 {
			return p.wrong(`"]"`)
		}
		p.at = end + 1
	}

	return nil
}

// modifiers reads the modifiers a declaration starts with.
func (p *parser) modifiers() []string {
	var out []string
	for p.tok(0).Kind == TokenName && typeModifiers[p.tok(0).Text] && !p.isAt(1, "=", ";", ",", ".") {
		// ref struct is a kind of struct; ref readonly a kind of return
		out = append(out, p.tok(0).Text)
		p.at++
	}

	return out
}

// typeDeclaration reads a type's declaration, or a delegate's, which declares nothing a reader needs and is nil.
func (p *parser) typeDeclaration(namespace string) (*Type, error) {
	if err := p.attributes(); err != nil {
		return nil, err
	}
	line := p.tok(0).Line
	mods := p.modifiers()

	if p.take("delegate") {
		for !p.done() && !p.take(";") {
			p.at++
		}

		return nil, nil
	}
	if !p.is("class", "struct", "interface", "enum", "record") {
		return nil, p.wrong("a type's declaration")
	}
	t := &Type{Kind: p.tok(0).Text, Namespace: namespace, Line: line, Modifiers: mods}
	p.at++
	if t.Kind == "record" && p.is("class", "struct") {
		p.at++
	}
	if !p.name(0) {
		return nil, p.wrong("a type's name")
	}
	t.Name = p.tok(0).Text
	p.at++
	if p.is("<") {
		if _, err := p.typeParams(); err != nil {
			return nil, err
		}
	}
	// a primary constructor's parameters: record Point(int X, int Y)
	if p.take("(") {
		params, err := p.params(")", false)
		if err != nil {
			return nil, err
		}
		t.Methods = append(t.Methods, &Method{Name: t.Name, Params: params, Constructor: true, Line: line})
	}
	if p.take(":") {
		for {
			start := p.at
			end, ok := p.typeEnd(p.at)
			if !ok {
				return nil, p.wrong("a base type")
			}
			p.at = end
			t.Bases = append(t.Bases, typeText(p.toks[start:end]))
			// a base given its primary constructor's arguments: record B(int X) : A(X)
			if p.is("(") {
				if p.at = p.closing(p.at) + 1; p.at == 0 {
					return nil, p.wrong(`")"`)
				}
			}
			if !p.take(",") {
				break
			}
		}
	}
	p.constraints()

	if p.take(";") {
		return t, nil
	}
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	if t.Kind == "enum" {
		if err := p.enumMembers(t); err != nil {
			return nil, err
		}
	} else if err := p.members(t); err != nil {
		return nil, err
	}
	p.take(";")

	return t, nil
}

// typeParams reads a generic declaration's parameters: <T, in U, out V>.
func (p *parser) typeParams() ([]string, error) {
	end := p.at
	depth := 0
	for ; end < len(p.toks); end++ {
		switch p.toks[end].Text {
		case "<":
			depth++
		case ">":
			depth--
		}
		if depth == 0 {
			break
		}
	}
	if end >= len(p.toks) {
		return nil, p.wrong(`">"`)
	}
	var names []string
	for _, t := range p.toks[p.at+1 : end] {
		if t.Kind == TokenName && t.Text != "in" && t.Text != "out" {
			names = append(names, t.Text)
		}
	}
	p.at = end + 1

	return names, nil
}

// constraints steps over where T : class, new().
func (p *parser) constraints() {
	for p.is("where") && p.name(1) && p.isAt(2, ":") {
		p.at += 3
		for !p.done() && !p.is("{", ";", "=>") && (!p.is("where") || !p.isAt(2, ":")) {
			if p.is("(") {
				p.at = p.closing(p.at)
			}
			p.at++
		}
	}
}

// enumMembers reads an enum's values to its closing brace.
func (p *parser) enumMembers(t *Type) error {
	for !p.take("}") {
		if err := p.attributes(); err != nil {
			return err
		}
		if !p.name(0) {
			return p.wrong("an enum member")
		}
		m := &Member{Name: p.tok(0).Text, Line: p.tok(0).Line}
		p.at++
		if p.take("=") {
			value, err := p.expression()
			if err != nil {
				return err
			}
			m.Value = value
		}
		t.Members = append(t.Members, m)
		if !p.take(",") && !p.is("}") {
			return p.wrong(`"," or "}"`)
		}
	}

	return nil
}

// members reads a type's members to its closing brace.
func (p *parser) members(t *Type) error {
	for !p.take("}") {
		if p.done() {
			return p.wrong(`"}"`)
		}
		if p.take(";") {
			continue
		}
		if err := p.attributes(); err != nil {
			return err
		}
		start := p.at
		line := p.tok(0).Line
		mods := p.modifiers()

		switch {
		case p.is("class", "struct", "interface", "enum", "record", "delegate"):
			p.at = start
			nested, err := p.typeDeclaration(t.Namespace)
			if err != nil {
				return err
			}
			if nested != nil {
				t.Types = append(t.Types, nested)
			}
		case p.take("event"):
			// an event declares nothing a reader needs: step over it, accessors and all
			for !p.done() && !p.is(";", "{") {
				p.at++
			}
			if p.is("{") {
				p.at = p.closing(p.at)
			}
			p.at++
		case p.is("~") || p.name(0) && p.tok(0).Text == t.Name && p.isAt(1, "("):
			// a constructor, or a finalizer
			p.take("~")
			m := &Method{Name: p.tok(0).Text, Modifiers: mods, Line: line, Constructor: true}
			p.at++
			if err := p.methodRest(m); err != nil {
				return err
			}
			t.Methods = append(t.Methods, m)
		default:
			if err := p.member(t, mods, line); err != nil {
				return err
			}
		}
	}

	return nil
}

// member reads a member that starts with its type: a method, a property, an indexer, an operator or fields.
func (p *parser) member(t *Type, mods []string, line int) error {
	typ := ""
	if !p.is("operator") {
		var err error
		if typ, err = p.readType(); err != nil {
			return err
		}
	}

	// an operator, operator +, named for its symbol; or a conversion, implicit operator int, named for the type it converts to
	if p.take("operator") {
		p.take("checked")
		name := "operator "
		if typ == "" {
			conv, err := p.readType()
			if err != nil {
				return err
			}
			name, typ = name+conv, conv
		} else {
			var symbol strings.Builder
			for !p.done() && !p.is("(") {
				symbol.WriteString(p.tok(0).Text)
				p.at++
			}
			name += symbol.String()
		}
		m := &Method{Name: name, Returns: typ, Modifiers: mods, Line: line}
		if err := p.methodRest(m); err != nil {
			return err
		}
		t.Methods = append(t.Methods, m)

		return nil
	}

	// an explicit implementation is named with its interface: IFoo.Bar
	name := ""
	for {
		if p.is("this") {
			name += "this"
			p.at++

			break
		}
		if !p.name(0) {
			return p.wrong("a member's name")
		}
		name += p.tok(0).Text
		p.at++
		if p.is("<") && !p.isAt(1, ">") {
			if end, ok := p.typeArgsEnd(p.at); ok && end < len(p.toks) && p.toks[end].Text == "." {
				name += typeText(p.toks[p.at:end])
				p.at = end
			}
		}
		if !p.is(".") {
			break
		}
		name += "."
		p.at++
	}

	switch {
	case p.is("(", "<"):
		m := &Method{Name: name, Returns: typ, Modifiers: mods, Line: line}
		if p.is("<") {
			params, err := p.typeParams()
			if err != nil {
				return err
			}
			m.TypeParams = params
		}
		if err := p.methodRest(m); err != nil {
			return err
		}
		t.Methods = append(t.Methods, m)
	case p.is("[") && strings.HasSuffix(name, "this"):
		// an indexer: this[int i] { get ... }
		p.at++
		params, err := p.params("]", false)
		if err != nil {
			return err
		}
		prop := &Property{Name: name, Type: typ, Modifiers: mods, Line: line}
		if err := p.propertyRest(prop); err != nil {
			return err
		}
		prop.Accessors = append(prop.Accessors, &Method{Name: "params", Params: params, Line: line})
		t.Properties = append(t.Properties, prop)
	case p.is("{", "=>"):
		prop := &Property{Name: name, Type: typ, Modifiers: mods, Line: line}
		if err := p.propertyRest(prop); err != nil {
			return err
		}
		t.Properties = append(t.Properties, prop)
	default:
		// one field or more: int a = 1, b;
		for {
			f := &Field{Name: name, Type: typ, Modifiers: mods, Line: line}
			if p.take("=") {
				if p.is("{") {
					items, err := p.initializer()
					if err != nil {
						return err
					}
					f.Value = &Expr{Kind: ExprCollection, Items: items, Line: line}
				} else {
					value, err := p.expression()
					if err != nil {
						return err
					}
					f.Value = value
				}
			}
			t.Fields = append(t.Fields, f)
			if !p.take(",") {
				break
			}
			if !p.name(0) {
				return p.wrong("a field's name")
			}
			name = p.tok(0).Text
			p.at++
		}

		return p.expect(";")
	}

	return nil
}

// propertyRest reads a property after its name: { accessors } with a first value, or => expression.
func (p *parser) propertyRest(prop *Property) error {
	if p.take("=>") {
		arrow, err := p.expression()
		if err != nil {
			return err
		}
		prop.Arrow = arrow

		return p.expect(";")
	}
	if err := p.expect("{"); err != nil {
		return err
	}
	for !p.take("}") {
		if err := p.attributes(); err != nil {
			return err
		}
		line := p.tok(0).Line
		mods := p.modifiers()
		if !p.is("get", "set", "init", "add", "remove") {
			return p.wrong("get, set or init")
		}
		m := &Method{Name: p.tok(0).Text, Modifiers: mods, Line: line}
		p.at++
		switch {
		case p.take(";"):
		case p.take("=>"):
			arrow, err := p.expression()
			if err != nil {
				return err
			}
			m.Arrow = arrow
			if err := p.expect(";"); err != nil {
				return err
			}
		default:
			body, err := p.block()
			if err != nil {
				return err
			}
			m.Body = body
		}
		prop.Accessors = append(prop.Accessors, m)
	}
	if p.take("=") {
		value, err := p.expression()
		if err != nil {
			return err
		}
		prop.Value = value

		return p.expect(";")
	}

	return nil
}

// method reads a local function from its return type: type, name, parameters and body.
func (p *parser) method(m *Method) error {
	typ, err := p.readType()
	if err != nil {
		return err
	}
	m.Returns = typ
	m.Name = p.tok(0).Text
	p.at++
	if p.is("<") {
		if m.TypeParams, err = p.typeParams(); err != nil {
			return err
		}
	}

	return p.methodRest(m)
}

// methodRest reads a method from its parameters: (params), a constructor's : base(...), constraints, and a body, an => expression or ;.
func (p *parser) methodRest(m *Method) error {
	if err := p.expect("("); err != nil {
		return err
	}
	params, err := p.params(")", false)
	if err != nil {
		return err
	}
	m.Params = params
	if m.Constructor && p.take(":") {
		// : base(...) or : this(...)
		p.at++
		if p.is("(") {
			if _, err := func() ([]Arg, error) { p.at++; return p.args(")") }(); err != nil {
				return err
			}
		}
	}
	p.constraints()

	switch {
	case p.take(";"):
	case p.take("=>"):
		arrow, err := p.expression()
		if err != nil {
			return err
		}
		m.Arrow = arrow

		return p.expect(";")
	default:
		body, err := p.block()
		if err != nil {
			return err
		}
		m.Body = body
	}

	return nil
}

// paramModifiers are the words a parameter may start with.
var paramModifiers = []string{"out", "ref", "in", "params", "this", "scoped", "readonly"}

// params reads parameters to the closing bracket. A lambda's may leave out their types.
func (p *parser) params(end string, typeless bool) ([]Param, error) { //nolint:revive // flag-parameter: a lambda's are read the same way but may leave out their types
	var out []Param
	for !p.take(end) {
		if err := p.attributes(); err != nil {
			return nil, err
		}
		var prm Param
		for p.tok(0).Kind == TokenName && slices.Contains(paramModifiers, p.tok(0).Text) {
			if prm.Modifier != "" {
				prm.Modifier += " "
			}
			prm.Modifier += p.tok(0).Text
			p.at++
		}
		if typeless && p.name(0) && p.isAt(1, ",", end) {
			prm.Name = p.tok(0).Text
			p.at++
		} else {
			typ, err := p.readType()
			if err != nil {
				return nil, err
			}
			prm.Type = typ
			if !p.name(0) {
				return nil, p.wrong("a parameter's name")
			}
			prm.Name = p.tok(0).Text
			p.at++
		}
		if p.take("=") {
			value, err := p.expression()
			if err != nil {
				return nil, err
			}
			prm.Default = value
		}
		out = append(out, prm)
		if !p.take(",") && !p.is(end) {
			return nil, p.wrong(`"," or "` + end + `"`)
		}
	}

	return out, nil
}
