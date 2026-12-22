package csharp

import "slices"

// StmtKind is what a Stmt is.
type StmtKind int

// The kinds of statement.
const (
	StmtExpr     StmtKind = iota // an expression as a statement: a call, an assignment; Expr is it
	StmtDeclare                  // Type Vars, as string filterName = ...; Modifiers holds const, using or ref
	StmtReturn                   // return Expr, Expr nil for none
	StmtThrow                    // throw Expr, Expr nil for a rethrow
	StmtIf                       // if (Expr) Body else Else
	StmtSwitch                   // switch (Expr) { Cases }
	StmtForeach                  // foreach (Type Vars[0] in Expr) Body
	StmtFor                      // for (Init; Expr; Step) Body
	StmtWhile                    // while (Expr) Body
	StmtDo                       // do Body while (Expr)
	StmtTry                      // try Body, Catches, finally Finally
	StmtUsing                    // using (Expr or Vars) Body
	StmtLock                     // lock (Expr) Body, and fixed (Vars) Body
	StmtBlock                    // { Body }, and checked, unchecked and unsafe blocks
	StmtFunction                 // a function declared inside a method: Func
	StmtBreak                    // break, and yield break
	StmtContinue                 // continue
	StmtGoto                     // goto Label, or goto case Expr
	StmtYield                    // yield return Expr
	StmtLabel                    // Label:
	StmtEmpty                    // ;
)

// Stmt is one statement, with those it holds.
type Stmt struct {
	Kind StmtKind
	Line int

	Expr      *Expr
	Type      string
	Vars      []Var
	Modifiers []string
	Label     string

	Body    []*Stmt
	Else    []*Stmt
	Cases   []Case
	Catches []Catch
	Finally []*Stmt
	Init    []*Stmt
	Step    []*Expr
	Func    *Method
}

// Var is one name a declaration makes, and the value it is given, nil when none is.
type Var struct {
	Name  string
	Value *Expr
}

// Case is one section of a switch: its labels and the statements under them.
type Case struct {
	Labels []Label
	Body   []*Stmt
}

// Label is one case label: its pattern as written, and as an expression where it reads as one (a constant: case "A", case Kind.A), with
// its when; Default for default.
type Label struct {
	Pattern []Token
	Value   *Expr
	When    *Expr
	Default bool
}

// Catch is one catch clause: the type and name it catches, when it does, and what it does.
type Catch struct {
	Type string
	Name string
	When *Expr
	Body []*Stmt
}

// Children are the statements a statement holds, in the order they are written.
func (s *Stmt) Children() []*Stmt {
	out := slices.Concat(s.Init, s.Body)
	for _, c := range s.Cases {
		out = append(out, c.Body...)
	}
	for _, c := range s.Catches {
		out = append(out, c.Body...)
	}
	out = append(out, s.Else...)
	out = append(out, s.Finally...)
	if s.Func != nil {
		out = append(out, s.Func.Body...)
	}

	return out
}

// block reads { statements }.
func (p *parser) block() ([]*Stmt, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var out []*Stmt
	for !p.take("}") {
		if p.done() {
			return nil, p.wrong(`"}"`)
		}
		s, err := p.statement()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}

	return out, nil
}

// body reads the statement a statement holds, as a list: a block's statements, or the one statement.
func (p *parser) body() ([]*Stmt, error) {
	if p.is("{") {
		return p.block()
	}
	s, err := p.statement()
	if err != nil {
		return nil, err
	}

	return []*Stmt{s}, nil
}

// condition reads (Expr).
func (p *parser) condition() (*Expr, error) {
	if err := p.expect("("); err != nil {
		return nil, err
	}
	e, err := p.expression()
	if err != nil {
		return nil, err
	}

	return e, p.expect(")")
}

// statement reads one statement.
func (p *parser) statement() (*Stmt, error) { //nolint:gocyclo,cyclop // one case per kind of statement reads plainer than a table of them
	line := p.tok(0).Line
	s := &Stmt{Line: line}

	switch {
	case p.is("{"):
		body, err := p.block()
		s.Kind, s.Body = StmtBlock, body

		return s, err
	case p.take(";"):
		s.Kind = StmtEmpty

		return s, nil
	case p.is("checked", "unchecked", "unsafe") && p.isAt(1, "{"):
		p.at++
		body, err := p.block()
		s.Kind, s.Body = StmtBlock, body

		return s, err
	case p.take("if"):
		return p.ifStmt(s)
	case p.take("switch"):
		return p.switchStmt(s)
	case p.is("foreach") || p.is("await") && p.isAt(1, "foreach"):
		if p.take("await") {
			s.Modifiers = []string{"await"}
		}
		p.at++

		return p.foreachStmt(s)
	case p.take("for"):
		return p.forStmt(s)
	case p.take("while"):
		cond, err := p.condition()
		if err != nil {
			return nil, err
		}
		body, err := p.body()
		s.Kind, s.Expr, s.Body = StmtWhile, cond, body

		return s, err
	case p.take("do"):
		body, err := p.body()
		if err != nil {
			return nil, err
		}
		if err := p.expect("while"); err != nil {
			return nil, err
		}
		cond, err := p.condition()
		if err != nil {
			return nil, err
		}
		s.Kind, s.Expr, s.Body = StmtDo, cond, body

		return s, p.expect(";")
	case p.take("try"):
		return p.tryStmt(s)
	case p.take("lock"):
		cond, err := p.condition()
		if err != nil {
			return nil, err
		}
		body, err := p.body()
		s.Kind, s.Expr, s.Body = StmtLock, cond, body

		return s, err
	case p.take("fixed"):
		s.Kind = StmtLock
		if err := p.expect("("); err != nil {
			return nil, err
		}
		if err := p.declaration(s); err != nil {
			return nil, err
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
		body, err := p.body()
		s.Body = body

		return s, err
	case (p.is("using") || p.is("await") && p.isAt(1, "using")) && !p.isAt(1, "static"):
		return p.usingStmt(s)
	case p.take("return"):
		s.Kind = StmtReturn

		return p.optionalExpr(s)
	case p.is("throw"):
		p.at++
		s.Kind = StmtThrow

		return p.optionalExpr(s)
	case p.take("break"):
		s.Kind = StmtBreak

		return s, p.expect(";")
	case p.take("continue"):
		s.Kind = StmtContinue

		return s, p.expect(";")
	case p.take("goto"):
		s.Kind = StmtGoto
		if p.take("default") {
			s.Label = "default"

			return s, p.expect(";")
		}
		if p.take("case") {
			s.Label = "case"

			return p.optionalExpr(s)
		}
		s.Label = p.tok(0).Text
		p.at++

		return s, p.expect(";")
	case p.is("yield") && p.isAt(1, "return", "break"):
		p.at++
		if p.take("break") {
			s.Kind, s.Modifiers = StmtBreak, []string{"yield"}

			return s, p.expect(";")
		}
		p.at++
		s.Kind = StmtYield

		return p.optionalExpr(s)
	case p.name(0) && p.isAt(1, ":") && !p.is("default", "case"):
		s.Kind, s.Label = StmtLabel, p.tok(0).Text
		p.at += 2

		return s, nil
	}

	if fn, ok, err := p.localFunction(); ok || err != nil {
		s.Kind, s.Func = StmtFunction, fn

		return s, err
	}
	if p.declares() {
		s.Kind = StmtDeclare
		if err := p.declaration(s); err != nil {
			return nil, err
		}

		return s, p.expect(";")
	}

	e, err := p.expression()
	if err != nil {
		return nil, err
	}
	s.Kind, s.Expr = StmtExpr, e

	return s, p.expect(";")
}

// optionalExpr reads what a return, throw or yield gives, if anything, and the ;.
func (p *parser) optionalExpr(s *Stmt) (*Stmt, error) {
	if p.take(";") {
		return s, nil
	}
	e, err := p.expression()
	if err != nil {
		return nil, err
	}
	s.Expr = e

	return s, p.expect(";")
}

// declarationModifiers are the words a local declaration may start with.
var declarationModifiers = map[string]bool{"const": true, "ref": true, "readonly": true, "scoped": true, "static": true, "unsafe": true, "volatile": true}

// declares reports whether a declaration starts here: a type, a name, and then =, ; or , (or in, in a foreach).
func (p *parser) declares() bool {
	i := p.at
	for i < len(p.toks) && p.toks[i].Kind == TokenName && declarationModifiers[p.toks[i].Text] {
		i++
	}
	end, ok := p.typeEnd(i)
	if !ok || end+1 >= len(p.toks) {
		return false
	}
	name, next := p.toks[end], p.toks[end+1]

	return name.Kind == TokenName && !reserved[name.Text] && next.Kind == TokenOperator && (next.Text == "=" || next.Text == ";" || next.Text == "," || next.Text == ")") || name.Kind == TokenName && next.Text == "in" && next.Kind == TokenName
}

// declaration reads a declaration's modifiers, type and names with their values, to what follows them.
func (p *parser) declaration(s *Stmt) error {
	for p.tok(0).Kind == TokenName && declarationModifiers[p.tok(0).Text] {
		s.Modifiers = append(s.Modifiers, p.tok(0).Text)
		p.at++
	}
	typ, err := p.readType()
	if err != nil {
		return err
	}
	s.Type = typ

	for {
		if !p.name(0) {
			return p.wrong("a name")
		}
		v := Var{Name: p.tok(0).Text}
		p.at++
		if p.take("=") {
			// an array written in place: int[] a = { 1, 2 }
			if p.is("{") {
				line := p.tok(0).Line
				var items []*Expr
				if items, err = p.initializer(); err != nil {
					return err
				}
				v.Value = &Expr{Kind: ExprCollection, Items: items, Line: line}
			} else if v.Value, err = p.expression(); err != nil {
				return err
			}
		}
		s.Vars = append(s.Vars, v)
		if !p.take(",") {
			return nil
		}
	}
}

// localFunction reads a function declared in a method, if one starts here: modifiers, a return type, a name, parameters, and a body.
func (p *parser) localFunction() (*Method, bool, error) {
	i := p.at
	for i < len(p.toks) && p.toks[i].Kind == TokenName && (p.toks[i].Text == "static" || p.toks[i].Text == "async" || p.toks[i].Text == "unsafe" || p.toks[i].Text == "extern") {
		i++
	}
	end, ok := p.typeEnd(i)
	if !ok || end+1 >= len(p.toks) || p.toks[end].Kind != TokenName || reserved[p.toks[end].Text] {
		return nil, false, nil
	}
	next := p.toks[end+1]
	if next.Kind != TokenOperator || next.Text != "(" && next.Text != "<" {
		return nil, false, nil
	}
	// a call such as Foo(x) reads as a type and a name too, when written Type Name(...); what follows the brackets tells them apart
	paren := end + 1
	if next.Text == "<" {
		if paren, ok = p.typeArgsEnd(end + 1); !ok {
			return nil, false, nil
		}
	}
	closed := p.closing(paren)
	if closed < 0 || closed+1 >= len(p.toks) {
		return nil, false, nil
	}
	after := p.toks[closed+1]
	body := after.Kind == TokenOperator && (after.Text == "{" || after.Text == "=>") || after.Kind == TokenName && after.Text == "where"
	if !body {
		return nil, false, nil
	}

	m := &Method{Line: p.tok(0).Line}
	for p.at < i {
		m.Modifiers = append(m.Modifiers, p.tok(0).Text)
		p.at++
	}
	err := p.method(m)

	return m, true, err
}

// ifStmt reads the rest of an if, its else and the ifs chained to it.
func (p *parser) ifStmt(s *Stmt) (*Stmt, error) {
	cond, err := p.condition()
	if err != nil {
		return nil, err
	}
	body, err := p.body()
	if err != nil {
		return nil, err
	}
	s.Kind, s.Expr, s.Body = StmtIf, cond, body
	if p.take("else") {
		if s.Else, err = p.body(); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// switchStmt reads the rest of a switch statement: its value and its sections.
func (p *parser) switchStmt(s *Stmt) (*Stmt, error) {
	value, err := p.condition()
	if err != nil {
		return nil, err
	}
	s.Kind, s.Expr = StmtSwitch, value
	if err := p.expect("{"); err != nil {
		return nil, err
	}

	for !p.take("}") {
		var c Case
		for p.is("case") || p.is("default") && !p.isAt(1, "(") {
			if p.take("default") {
				c.Labels = append(c.Labels, Label{Default: true})
				if err := p.expect(":"); err != nil {
					return nil, err
				}

				continue
			}
			p.at++
			label, err := p.caseLabel()
			if err != nil {
				return nil, err
			}
			c.Labels = append(c.Labels, label)
		}
		if len(c.Labels) == 0 {
			return nil, p.wrong("case or default")
		}
		for !p.is("case", "}") && (!p.is("default") || !p.isAt(1, ":")) {
			if p.done() {
				return nil, p.wrong(`"}"`)
			}
			st, err := p.statement()
			if err != nil {
				return nil, err
			}
			c.Body = append(c.Body, st)
		}
		s.Cases = append(s.Cases, c)
	}

	return s, nil
}

// caseLabel reads a case label after case: its pattern, as an expression where it reads as one, and its when, to the colon.
func (p *parser) caseLabel() (Label, error) {
	start := p.at
	for !p.done() && !p.is(":", "when") {
		if p.is("(", "[", "{") {
			end := p.closing(p.at)
			if end < 0 {
				return Label{}, p.wrong("a closing bracket")
			}
			p.at = end
		}
		p.at++
	}
	label := Label{Pattern: p.toks[start:p.at]}
	sub := &parser{toks: label.Pattern}
	if value, err := sub.expression(); err == nil && sub.done() {
		label.Value = value
	}
	if p.take("when") {
		when, err := p.expression()
		if err != nil {
			return Label{}, err
		}
		label.When = when
	}

	return label, p.expect(":")
}

// foreachStmt reads the rest of a foreach: (Type name in collection) and its body.
func (p *parser) foreachStmt(s *Stmt) (*Stmt, error) {
	s.Kind = StmtForeach
	if err := p.expect("("); err != nil {
		return nil, err
	}
	typ, err := p.readType()
	if err != nil {
		return nil, err
	}
	s.Type = typ

	// a foreach may take a tuple apart: foreach (var (key, value) in map)
	if p.is("(") {
		end := p.closing(p.at)
		if end < 0 {
			return nil, p.wrong(`")"`)
		}
		for _, t := range p.toks[p.at+1 : end] {
			if t.Kind == TokenName {
				s.Vars = append(s.Vars, Var{Name: t.Text})
			}
		}
		p.at = end + 1
	} else {
		if !p.name(0) {
			return nil, p.wrong("a name")
		}
		s.Vars = []Var{{Name: p.tok(0).Text}}
		p.at++
	}
	if err := p.expect("in"); err != nil {
		return nil, err
	}
	if s.Expr, err = p.expression(); err != nil {
		return nil, err
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	s.Body, err = p.body()

	return s, err
}

// forStmt reads the rest of a for: (init; condition; steps) and its body.
func (p *parser) forStmt(s *Stmt) (*Stmt, error) {
	s.Kind = StmtFor
	if err := p.expect("("); err != nil {
		return nil, err
	}
	if !p.is(";") {
		init := &Stmt{Line: p.tok(0).Line}
		if p.declares() {
			init.Kind = StmtDeclare
			if err := p.declaration(init); err != nil {
				return nil, err
			}
			s.Init = []*Stmt{init}
		} else {
			for {
				e, err := p.expression()
				if err != nil {
					return nil, err
				}
				s.Init = append(s.Init, &Stmt{Kind: StmtExpr, Expr: e, Line: e.Line})
				if !p.take(",") {
					break
				}
			}
		}
	}
	if err := p.expect(";"); err != nil {
		return nil, err
	}
	if !p.is(";") {
		cond, err := p.expression()
		if err != nil {
			return nil, err
		}
		s.Expr = cond
	}
	if err := p.expect(";"); err != nil {
		return nil, err
	}
	for !p.is(")") {
		e, err := p.expression()
		if err != nil {
			return nil, err
		}
		s.Step = append(s.Step, e)
		if !p.take(",") {
			break
		}
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	body, err := p.body()
	s.Body = body

	return s, err
}

// tryStmt reads the rest of a try: its body, its catches and its finally.
func (p *parser) tryStmt(s *Stmt) (*Stmt, error) {
	s.Kind = StmtTry
	body, err := p.block()
	if err != nil {
		return nil, err
	}
	s.Body = body

	for p.take("catch") {
		var c Catch
		if p.take("(") {
			if c.Type, err = p.readType(); err != nil {
				return nil, err
			}
			if p.name(0) {
				c.Name = p.tok(0).Text
				p.at++
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
		}
		if p.take("when") {
			if c.When, err = p.condition(); err != nil {
				return nil, err
			}
		}
		if c.Body, err = p.block(); err != nil {
			return nil, err
		}
		s.Catches = append(s.Catches, c)
	}
	if p.take("finally") {
		if s.Finally, err = p.block(); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// usingStmt reads a using: using (resource) body, or using var x = ...; which lasts to the end of its block.
func (p *parser) usingStmt(s *Stmt) (*Stmt, error) {
	if p.take("await") {
		s.Modifiers = append(s.Modifiers, "await")
	}
	p.at++
	s.Modifiers = append(s.Modifiers, "using")

	if !p.take("(") {
		s.Kind = StmtDeclare
		if err := p.declaration(s); err != nil {
			return nil, err
		}

		return s, p.expect(";")
	}

	s.Kind = StmtUsing
	if p.declares() {
		if err := p.declaration(s); err != nil {
			return nil, err
		}
	} else {
		e, err := p.expression()
		if err != nil {
			return nil, err
		}
		s.Expr = e
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	body, err := p.body()
	s.Body = body

	return s, err
}
