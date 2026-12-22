package csharp

import (
	"fmt"
	"slices"
	"strings"
)

// ExprKind is what an Expr is.
type ExprKind int

// The kinds of expression.
const (
	ExprName        ExprKind = iota // a name, or a keyword used as one (this, base, int)
	ExprString                      // a string literal, Text its value; Interpolated when written with $
	ExprNumber                      // a number as written
	ExprChar                        // a character literal, Text its value
	ExprLiteral                     // true, false, null or default, as Text
	ExprMember                      // X.Text, or X?.Text when Op is "?.", or X::Text
	ExprCall                        // X(Args), TypeArgs the generic arguments of a method called by name
	ExprIndex                       // X[Args], or X?[Args] when Op is "?["
	ExprNew                         // new Type(Args) { Items }, Type "" when it is new() or new[]
	ExprLambda                      // (Params) => X, or => { Body }; an anonymous delegate too
	ExprUnary                       // Op X: -, !, ~, ++, --, ^, &, *, await, throw, ref; X++ and X-- with Postfix set
	ExprBinary                      // X Op Y, an assignment among them
	ExprConditional                 // X ? Y : Z
	ExprIs                          // X is Pattern
	ExprAs                          // X as Type
	ExprCast                        // (Type)X
	ExprSwitch                      // X switch { Arms }
	ExprTuple                       // (Items)
	ExprCollection                  // [Items], or the { Items } of an array or collection written in place
	ExprDeclaration                 // Type Text, declared where it is used: out int pageNumber, out var x
	ExprWith                        // X with { Items }
)

// Expr is one expression.
type Expr struct {
	Kind ExprKind
	Text string
	Op   string
	Line int

	X, Y, Z  *Expr
	Args     []Arg
	TypeArgs []string
	Type     string
	Items    []*Expr

	// Params and Body are a lambda's; a lambda written with an expression has it as X
	Params []Param
	Body   []*Stmt

	// Pattern is what is matched after is, as written; Arms are a switch expression's
	Pattern []Token
	Arms    []Arm

	Interpolated bool
	Postfix      bool
}

// Arg is one argument of a call: its name when given by name, out, ref or in when it is passed so, and its value.
type Arg struct {
	Name     string
	Modifier string
	Value    *Expr
}

// Arm is one arm of a switch expression: its pattern as written, its when, and its value.
type Arm struct {
	Pattern []Token
	When    *Expr
	Value   *Expr
}

// reserved are the keywords C# keeps for itself, which cannot be names.
var reserved = map[string]bool{"abstract": true, "as": true, "base": true, "bool": true, "break": true, "byte": true, "case": true, "catch": true, "char": true, "checked": true, "class": true, "const": true, "continue": true, "decimal": true, "default": true, "delegate": true, "do": true, "double": true, "else": true, "enum": true, "event": true, "explicit": true, "extern": true, "false": true, "finally": true, "fixed": true, "float": true, "for": true, "foreach": true, "goto": true, "if": true, "implicit": true, "in": true, "int": true, "interface": true, "internal": true, "is": true, "lock": true, "long": true, "namespace": true, "new": true, "null": true, "object": true, "operator": true, "out": true, "override": true, "params": true, "private": true, "protected": true, "public": true, "readonly": true, "ref": true, "return": true, "sbyte": true, "sealed": true, "short": true, "sizeof": true, "stackalloc": true, "static": true, "string": true, "struct": true, "switch": true, "this": true, "throw": true, "true": true, "try": true, "typeof": true, "uint": true, "ulong": true, "unchecked": true, "unsafe": true, "ushort": true, "using": true, "virtual": true, "void": true, "volatile": true, "while": true}

// builtIn are the keywords that name a type.
var builtIn = map[string]bool{"bool": true, "byte": true, "char": true, "decimal": true, "double": true, "float": true, "int": true, "long": true, "object": true, "sbyte": true, "short": true, "string": true, "uint": true, "ulong": true, "ushort": true, "void": true}

// parser reads tokens into declarations, statements and expressions.
type parser struct {
	toks []Token
	at   int
}

// tok is the token n places on, or one with no text past the end.
func (p *parser) tok(n int) Token {
	if p.at+n < len(p.toks) {
		return p.toks[p.at+n]
	}
	line := 0
	if len(p.toks) > 0 {
		line = p.toks[len(p.toks)-1].Line
	}

	return Token{Kind: TokenOperator, Line: line}
}

// is reports whether the current token is one of the texts, a word or an operator, and not a string that happens to say it.
func (p *parser) is(texts ...string) bool {
	t := p.tok(0)

	return (t.Kind == TokenName || t.Kind == TokenOperator) && t.Text != "" && slices.Contains(texts, t.Text)
}

// isAt is like is, for the token n places on.
func (p *parser) isAt(n int, texts ...string) bool {
	t := p.tok(n)

	return (t.Kind == TokenName || t.Kind == TokenOperator) && t.Text != "" && slices.Contains(texts, t.Text)
}

func (p *parser) take(text string) bool {
	if p.is(text) {
		p.at++

		return true
	}

	return false
}

func (p *parser) expect(text string) error {
	if !p.take(text) {
		return p.wrong(fmt.Sprintf("%q", text))
	}

	return nil
}

func (p *parser) done() bool { return p.at >= len(p.toks) }

// wrong is the error for something else than what was wanted at the current token.
func (p *parser) wrong(want string) error {
	t := p.tok(0)
	if t.Text == "" && t.Kind == TokenOperator {
		return fmt.Errorf("line %d: %s wanted, at the end", t.Line, want)
	}

	return fmt.Errorf("line %d: %s wanted, not %q", t.Line, want, t.Text)
}

// name reports whether the token n places on is a name a program may use: not a reserved keyword.
func (p *parser) name(n int) bool {
	t := p.tok(n)

	return t.Kind == TokenName && !reserved[t.Text]
}

// closing is the place of the bracket that closes the one at i, or -1.
func (p *parser) closing(i int) int {
	depth := 0
	for ; i < len(p.toks); i++ {
		t := p.toks[i]
		if t.Kind != TokenOperator {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}

	return -1
}

// typeEnd is where a type starting at i ends, if one does: a name with its dots and generic arguments, a built-in type, or a tuple of types,
// each with ?, [] and * after.
func (p *parser) typeEnd(i int) (int, bool) {
	at := func(j int) Token {
		if j < len(p.toks) {
			return p.toks[j]
		}

		return Token{Kind: TokenOperator}
	}
	op := func(j int, text string) bool { t := at(j); return t.Kind == TokenOperator && t.Text == text }

	switch t := at(i); {
	case op(i, "("):
		// a tuple of types, each named or not: (int, string), (int count, string name)
		i++
		for elements := 0; ; elements++ {
			end, ok := p.typeEnd(i)
			if !ok {
				return 0, false
			}
			i = end
			if at(i).Kind == TokenName && !reserved[at(i).Text] {
				i++
			}
			if op(i, ")") {
				if elements == 0 {
					return 0, false
				}
				i++

				break
			}
			if !op(i, ",") {
				return 0, false
			}
			i++
		}
	case t.Kind == TokenName && (builtIn[t.Text] || !reserved[t.Text]):
		i++
		for {
			if op(i, "<") {
				end, ok := p.typeArgsEnd(i)
				if !ok {
					return 0, false
				}
				i = end
			}
			if (op(i, ".") || op(i, "::")) && at(i+1).Kind == TokenName && !reserved[at(i+1).Text] {
				i += 2

				continue
			}

			break
		}
	default:
		return 0, false
	}

	// what a type may end with: nullable, arrays of any rank, pointers
	for {
		switch {
		case op(i, "?"), op(i, "*"):
			i++
		case op(i, "[") && (op(i+1, "]") || op(i+1, ",")):
			j := i + 1
			for op(j, ",") {
				j++
			}
			if !op(j, "]") {
				return i, true
			}
			i = j + 1
		default:
			return i, true
		}
	}
}

// typeArgsEnd is where the generic arguments starting at the < at i end, past the >, if they read as types.
func (p *parser) typeArgsEnd(i int) (int, bool) {
	i++
	for {
		// an unbound generic, typeof(Dictionary<,>), has no types between its commas
		if i < len(p.toks) && p.toks[i].Kind == TokenOperator && (p.toks[i].Text == "," || p.toks[i].Text == ">") {
			if p.toks[i].Text == ">" {
				return i + 1, true
			}
			i++

			continue
		}
		end, ok := p.typeEnd(i)
		if !ok {
			return 0, false
		}
		i = end
		if i >= len(p.toks) || p.toks[i].Kind != TokenOperator {
			return 0, false
		}
		switch p.toks[i].Text {
		case ">":
			return i + 1, true
		case ",":
			i++
		default:
			return 0, false
		}
	}
}

// followsTypeArgs are the tokens after which a < ... > is read as generic arguments rather than two comparisons, as C# itself decides.
var followsTypeArgs = map[string]bool{"(": true, ")": true, "]": true, "}": true, ":": true, ";": true, ",": true, ".": true, "?": true, "==": true, "!=": true, "|": true, "^": true, "&&": true, "||": true, "&": true, "[": true, "{": true, "=>": true, "?.": true, "??": true, ">": true, "=": true}

// genericArgs reads generic arguments at a <, if the tokens read as them and what follows says they are; it leaves p where it was if not.
func (p *parser) genericArgs() ([]string, bool) {
	end, ok := p.typeArgsEnd(p.at)
	if !ok {
		return nil, false
	}
	if end < len(p.toks) {
		next := p.toks[end]
		if next.Kind != TokenOperator || !followsTypeArgs[next.Text] {
			return nil, false
		}
	}

	var args []string
	start := p.at + 1
	depth := 0
	for i := start; i < end-1; i++ {
		t := p.toks[i]
		switch {
		case t.Kind == TokenOperator && (t.Text == "<" || t.Text == "(" || t.Text == "["):
			depth++
		case t.Kind == TokenOperator && (t.Text == ">" || t.Text == ")" || t.Text == "]"):
			depth--
		case t.Kind == TokenOperator && t.Text == "," && depth == 0:
			args = append(args, typeText(p.toks[start:i]))
			start = i + 1
		}
	}
	args = append(args, typeText(p.toks[start:end-1]))
	p.at = end

	return args, true
}

// typeText is a type as one string: its tokens run together, with a space only between two words.
func typeText(toks []Token) string {
	var b strings.Builder
	for i, t := range toks {
		if i > 0 && (t.Kind == TokenName && toks[i-1].Kind == TokenName || toks[i-1].Text == "," && (t.Kind == TokenName || t.Text == "(")) {
			b.WriteByte(' ')
		}
		b.WriteString(t.Text)
	}

	return b.String()
}

// readType reads a type at the current token.
func (p *parser) readType() (string, error) {
	end, ok := p.typeEnd(p.at)
	if !ok {
		return "", p.wrong("a type")
	}
	text := typeText(p.toks[p.at:end])
	p.at = end

	return text, nil
}

// ParseExpr reads one expression written as text.
func ParseExpr(text string) (*Expr, error) {
	toks, err := Tokenize(text)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	e, err := p.expression()
	if err != nil {
		return nil, err
	}
	if !p.done() {
		return nil, p.wrong("the end")
	}

	return e, nil
}

// expression reads an expression, assignments and lambdas among them.
func (p *parser) expression() (*Expr, error) {
	if lambda, ok, err := p.lambda(); ok || err != nil {
		return lambda, err
	}

	left, err := p.conditional()
	if err != nil {
		return nil, err
	}
	if p.is("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", "??=") || p.isAt(0, ">") && p.isAt(1, ">=") && p.adjacent(0) {
		op := p.tok(0).Text
		if op == ">" {
			op = ">>="
			p.at++
		}
		p.at++
		// a member of an initializer may be given a collection of its own: Converters = { a, b }
		var right *Expr
		var err error
		if p.is("{") {
			line := p.tok(0).Line
			var items []*Expr
			if items, err = p.initializer(); err == nil {
				right = &Expr{Kind: ExprCollection, Items: items, Line: line}
			}
		} else {
			right, err = p.expression()
		}
		if err != nil {
			return nil, err
		}

		return &Expr{Kind: ExprBinary, Op: op, X: left, Y: right, Line: left.Line}, nil
	}

	return left, nil
}

// adjacent reports whether the token n places on is written right against the next one, as the two > of a shift are.
func (p *parser) adjacent(n int) bool {
	return p.tok(n).Line == p.tok(n+1).Line
}

// lambda reads a lambda if one starts here: x => ..., (x, y) => ..., (int x) => ..., with async or static before it.
func (p *parser) lambda() (*Expr, bool, error) {
	start := p.at
	for p.is("async", "static") && (p.name(1) || p.isAt(1, "(", "async", "static", "delegate")) {
		p.at++
	}
	if p.is("delegate") {
		e, err := p.anonymous()

		return e, true, err
	}

	line := p.tok(0).Line
	var params []Param
	switch {
	case p.name(0) && p.isAt(1, "=>"):
		params = []Param{{Name: p.tok(0).Text}}
		p.at += 2
	case p.is("("):
		end := p.closing(p.at)
		if end < 0 || end+1 >= len(p.toks) || p.toks[end+1].Kind != TokenOperator || p.toks[end+1].Text != "=>" {
			p.at = start

			return nil, false, nil
		}
		p.at++
		var err error
		if params, err = p.params(")", true); err != nil {
			return nil, true, err
		}
		p.at++ // the =>
	default:
		p.at = start

		return nil, false, nil
	}

	e := &Expr{Kind: ExprLambda, Params: params, Line: line}
	if p.is("{") {
		body, err := p.block()
		if err != nil {
			return nil, true, err
		}
		e.Body = body

		return e, true, nil
	}
	body, err := p.expression()
	if err != nil {
		return nil, true, err
	}
	e.X = body

	return e, true, nil
}

// conditional reads X ? Y : Z, or what binds tighter.
func (p *parser) conditional() (*Expr, error) {
	cond, err := p.coalesce()
	if err != nil {
		return nil, err
	}
	if !p.is("?") {
		return cond, nil
	}
	p.at++
	then, err := p.expression()
	if err != nil {
		return nil, err
	}
	if err := p.expect(":"); err != nil {
		return nil, err
	}
	otherwise, err := p.expression()
	if err != nil {
		return nil, err
	}

	return &Expr{Kind: ExprConditional, X: cond, Y: then, Z: otherwise, Line: cond.Line}, nil
}

// coalesce reads X ?? Y, which groups to the right.
func (p *parser) coalesce() (*Expr, error) {
	left, err := p.binary(0)
	if err != nil {
		return nil, err
	}
	if !p.is("??") {
		return left, nil
	}
	p.at++
	right, err := p.coalesceRight()
	if err != nil {
		return nil, err
	}

	return &Expr{Kind: ExprBinary, Op: "??", X: left, Y: right, Line: left.Line}, nil
}

// coalesceRight is the right of a ??, which may be a throw.
func (p *parser) coalesceRight() (*Expr, error) {
	if p.is("throw") {
		line := p.tok(0).Line
		p.at++
		thrown, err := p.expression()
		if err != nil {
			return nil, err
		}

		return &Expr{Kind: ExprUnary, Op: "throw", X: thrown, Line: line}, nil
	}

	return p.coalesce()
}

// levels are C#'s binary operators from the loosest to the tightest, below ?? and above the unary ones.
var levels = [][]string{{"||"}, {"&&"}, {"|"}, {"^"}, {"&"}, {"==", "!="}, {"<", ">", "<=", ">=", "is", "as"}, {"<<", ">>"}, {".."}, {"+", "-"}, {"*", "/", "%"}}

// binary reads the operators of one level and those tighter.
func (p *parser) binary(level int) (*Expr, error) {
	if level == len(levels) {
		return p.switched()
	}
	left, err := p.binary(level + 1)
	if err != nil {
		return nil, err
	}

	for {
		op, width := p.binaryOp(levels[level])
		if op == "" {
			return left, nil
		}
		line := p.tok(0).Line
		p.at += width

		switch op {
		case "is":
			e := &Expr{Kind: ExprIs, X: left, Line: line}
			e.Pattern = p.pattern()
			left = e

			continue
		case "as":
			typ, err := p.readType()
			if err != nil {
				return nil, err
			}
			left = &Expr{Kind: ExprAs, X: left, Type: typ, Line: line}

			continue
		}

		// a range may leave out either end: ..5, 2.., ..
		if op == ".." && p.rangeEnds() {
			left = &Expr{Kind: ExprBinary, Op: op, X: left, Line: line}

			continue
		}
		right, err := p.binary(level + 1)
		if err != nil {
			return nil, err
		}
		left = &Expr{Kind: ExprBinary, Op: op, X: left, Y: right, Line: line}
	}
}

// rangeEnds reports whether nothing follows a .. that ends a range.
func (p *parser) rangeEnds() bool {
	return p.done() || p.is(")", "]", ",", ";", "}")
}

// binaryOp is the operator of the level at the current token, and how many tokens it takes: a shift right is two >, written together.
func (p *parser) binaryOp(ops []string) (op string, width int) {
	if slices.Contains(ops, ">>") && p.is(">") && p.isAt(1, ">") && p.adjacent(0) && !p.isAt(2, "=", ">=") {
		return ">>", 2
	}
	if slices.Contains(ops, ">") && p.is(">") && p.isAt(1, ">", ">=") && p.adjacent(0) {
		return "", 0
	}
	t := p.tok(0)
	if (t.Kind == TokenOperator || t.Text == "is" || t.Text == "as") && slices.Contains(ops, t.Text) {
		return t.Text, 1
	}

	return "", 0
}

// patternEnds are the tokens that end a pattern after is, where they are not inside brackets.
var patternEnds = map[string]bool{")": true, "]": true, "}": true, ",": true, ";": true, "&&": true, "||": true, "?": true, ":": true, "??": true, "=>": true, "==": true, "!=": true}

// pattern reads a pattern as its tokens: null, not null, AuthZoneType.Primary or AuthZoneType.Secondary, DnsResourceRecord record, { Length: > 0 }.
func (p *parser) pattern() []Token {
	start := p.at
	for !p.done() {
		t := p.tok(0)
		if t.Kind == TokenOperator {
			if patternEnds[t.Text] {
				break
			}
			if t.Text == "(" || t.Text == "[" || t.Text == "{" {
				end := p.closing(p.at)
				if end < 0 {
					p.at = len(p.toks)

					break
				}
				p.at = end + 1

				continue
			}
		}
		if t.Kind == TokenName && t.Text == "when" {
			break
		}
		p.at++
	}

	return p.toks[start:p.at]
}

// switched reads X switch { Arms } and X with { Items }, which bind tighter than any binary operator but looser than the unary ones.
func (p *parser) switched() (*Expr, error) {
	e, err := p.unary()
	if err != nil {
		return nil, err
	}

	for {
		switch {
		case p.is("switch") && p.isAt(1, "{"):
			line := p.tok(0).Line
			p.at += 2
			arms, err := p.arms()
			if err != nil {
				return nil, err
			}
			e = &Expr{Kind: ExprSwitch, X: e, Arms: arms, Line: line}
		case p.is("with") && p.isAt(1, "{"):
			line := p.tok(0).Line
			p.at++
			items, err := p.initializer()
			if err != nil {
				return nil, err
			}
			e = &Expr{Kind: ExprWith, X: e, Items: items, Line: line}
		default:
			return e, nil
		}
	}
}

// arms reads a switch expression's arms, to its closing brace.
func (p *parser) arms() ([]Arm, error) {
	var arms []Arm
	for !p.take("}") {
		if p.done() {
			return nil, p.wrong("a switch arm")
		}
		start := p.at
		for !p.done() && !p.is("=>", "when") {
			if p.is("(", "[", "{") {
				end := p.closing(p.at)
				if end < 0 {
					return nil, p.wrong("a closing bracket")
				}
				p.at = end
			}
			p.at++
		}
		arm := Arm{Pattern: p.toks[start:p.at]}
		if p.take("when") {
			// not expression, which would read b => "c" as a lambda
			when, err := p.conditional()
			if err != nil {
				return nil, err
			}
			arm.When = when
		}
		if err := p.expect("=>"); err != nil {
			return nil, err
		}
		value, err := p.expression()
		if err != nil {
			return nil, err
		}
		arm.Value = value
		arms = append(arms, arm)
		if !p.take(",") && !p.is("}") {
			return nil, p.wrong(`"," or "}"`)
		}
	}

	return arms, nil
}

// unary reads the prefix operators and casts, then a primary.
func (p *parser) unary() (*Expr, error) {
	t := p.tok(0)
	switch {
	case p.is("+", "-", "!", "~", "++", "--", "^", "&", "*"), p.is("await") && !p.isAt(1, ";", ")", ",", ".", "=", "("), p.is("ref") && !p.isAt(1, "struct", "readonly"):
		p.at++
		x, err := p.unary()
		if err != nil {
			return nil, err
		}

		return &Expr{Kind: ExprUnary, Op: t.Text, X: x, Line: t.Line}, nil
	case p.is("throw"):
		return p.coalesceRight()
	case p.is("("):
		if typ, ok := p.cast(); ok {
			x, err := p.unary()
			if err != nil {
				return nil, err
			}

			return &Expr{Kind: ExprCast, Type: typ, X: x, Line: t.Line}, nil
		}
	}

	return p.postfix()
}

// cast reads (Type) at a bracket when what follows says it is a cast and not an expression in brackets; it leaves p where it was if not.
func (p *parser) cast() (string, bool) {
	end, ok := p.typeEnd(p.at + 1)
	if !ok || end >= len(p.toks) || p.toks[end].Kind != TokenOperator || p.toks[end].Text != ")" || end+1 >= len(p.toks) {
		return "", false
	}

	// a built-in type in brackets is always a cast; another is one when what follows can only start an operand
	inner := p.toks[p.at+1 : end]
	next := p.toks[end+1]
	switch {
	case len(inner) == 1 && builtIn[inner[0].Text]:
	case len(inner) > 1 && inner[len(inner)-1].Text == "?" && next.Kind == TokenOperator:
		return "", false
	case next.Kind == TokenName && !slices.Contains([]string{"is", "as", "switch", "with", "when", "and", "or"}, next.Text):
	case next.Kind == TokenString || next.Kind == TokenNumber || next.Kind == TokenChar:
	case next.Kind == TokenOperator && (next.Text == "(" || next.Text == "!" || next.Text == "~"):
	default:
		return "", false
	}

	typ := typeText(inner)
	p.at = end + 1

	return typ, true
}

// postfix reads a primary and what follows it: members, calls, indexes, ++, -- and the ! that says a value is not null.
func (p *parser) postfix() (*Expr, error) {
	e, err := p.primary()
	if err != nil {
		return nil, err
	}

	for {
		t := p.tok(0)
		switch {
		case p.is(".", "?.", "::") && p.tok(1).Kind == TokenName:
			e = &Expr{Kind: ExprMember, X: e, Text: p.tok(1).Text, Op: t.Text, Line: t.Line}
			p.at += 2
			if p.is("<") {
				if args, ok := p.genericArgs(); ok {
					e.TypeArgs = args
				}
			}
		case p.is("?") && p.isAt(1, "["):
			p.at += 2
			args, err := p.args("]")
			if err != nil {
				return nil, err
			}
			e = &Expr{Kind: ExprIndex, X: e, Args: args, Op: "?[", Line: t.Line}
		case p.is("("):
			p.at++
			args, err := p.args(")")
			if err != nil {
				return nil, err
			}
			call := &Expr{Kind: ExprCall, X: e, Args: args, Line: e.Line}
			if e.Kind == ExprName || e.Kind == ExprMember {
				call.TypeArgs, e.TypeArgs = e.TypeArgs, nil
			}
			e = call
		case p.is("["):
			p.at++
			args, err := p.args("]")
			if err != nil {
				return nil, err
			}
			e = &Expr{Kind: ExprIndex, X: e, Args: args, Line: t.Line}
		case p.is("++", "--"):
			p.at++
			e = &Expr{Kind: ExprUnary, Op: t.Text, X: e, Postfix: true, Line: t.Line}
		case p.is("!") && !p.isAt(1, "(") || p.is("!") && p.isAt(1, "(") && e.Kind != ExprName:
			// a ! after a value says it is not null; another reading would be an operand missing its operator
			p.at++
		case p.is("->") && p.tok(1).Kind == TokenName:
			e = &Expr{Kind: ExprMember, X: e, Text: p.tok(1).Text, Op: "->", Line: t.Line}
			p.at += 2
		default:
			return e, nil
		}
	}
}

// primary reads a literal, a name, a bracketed expression, a tuple, new, an anonymous delegate, or a collection.
func (p *parser) primary() (*Expr, error) {
	t := p.tok(0)
	switch {
	case t.Kind == TokenString:
		p.at++
		e := &Expr{Kind: ExprString, Text: t.Text, Interpolated: t.Interpolated, Line: t.Line}
		// strings written side by side are not C#, but a u8 suffix is: "a"u8
		if p.is("u8") && p.adjacent(-1) {
			p.at++
		}

		return e, nil
	case t.Kind == TokenNumber:
		p.at++

		return &Expr{Kind: ExprNumber, Text: t.Text, Line: t.Line}, nil
	case t.Kind == TokenChar:
		p.at++

		return &Expr{Kind: ExprChar, Text: t.Text, Line: t.Line}, nil
	case p.is("true", "false", "null"):
		p.at++

		return &Expr{Kind: ExprLiteral, Text: t.Text, Line: t.Line}, nil
	case p.is("default") && !p.isAt(1, "("):
		p.at++

		return &Expr{Kind: ExprLiteral, Text: t.Text, Line: t.Line}, nil
	case p.is("new", "stackalloc"):
		return p.newExpr()
	case p.is("delegate"):
		return p.anonymous()
	case p.is("("):
		return p.bracketed()
	case p.is("["):
		p.at++
		items, err := p.list("]")
		if err != nil {
			return nil, err
		}

		return &Expr{Kind: ExprCollection, Items: items, Line: t.Line}, nil
	case t.Kind == TokenName && (builtIn[t.Text] || !reserved[t.Text] || t.Text == "this" || t.Text == "base" || t.Text == "typeof" || t.Text == "sizeof" || t.Text == "default" || t.Text == "checked" || t.Text == "unchecked"):
		p.at++
		e := &Expr{Kind: ExprName, Text: t.Text, Line: t.Line}
		if p.is("<") {
			if args, ok := p.genericArgs(); ok {
				e.TypeArgs = args
			}
		}
		// typeof(T) and sizeof(T) take a type, which need not read as an expression
		if (t.Text == "typeof" || t.Text == "sizeof" || t.Text == "default") && p.is("(") {
			if end, ok := p.typeEnd(p.at + 1); ok && end < len(p.toks) && p.toks[end].Text == ")" {
				typ := typeText(p.toks[p.at+1 : end])
				p.at = end + 1

				return &Expr{Kind: ExprCall, X: e, Args: []Arg{{Value: &Expr{Kind: ExprName, Text: typ, Line: t.Line}}}, Line: t.Line}, nil
			}
		}

		return e, nil
	}

	return nil, p.wrong("an expression")
}

// bracketed reads what starts with a bracket and is not a cast or a lambda: an expression in brackets, or a tuple.
func (p *parser) bracketed() (*Expr, error) {
	line := p.tok(0).Line
	p.at++
	items, err := p.tupleItems()
	if err != nil {
		return nil, err
	}
	if len(items) == 1 {
		return items[0], nil
	}

	return &Expr{Kind: ExprTuple, Items: items, Line: line}, nil
}

// tupleItems reads the items of a bracket to its close, each named or not (count: 1), or a declaration (var x).
func (p *parser) tupleItems() ([]*Expr, error) {
	var items []*Expr
	for !p.take(")") {
		if p.name(0) && p.isAt(1, ":") && !p.isAt(1, "::") {
			p.at += 2
		}
		item, err := p.argValue()
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if !p.take(",") && !p.is(")") {
			return nil, p.wrong(`"," or ")"`)
		}
	}

	return items, nil
}

// newExpr reads new: new Type(Args) { Items }, new Type[n], new[] { Items }, new() and new { Name = value }; and stackalloc byte[n].
func (p *parser) newExpr() (*Expr, error) {
	line := p.tok(0).Line
	p.at++
	e := &Expr{Kind: ExprNew, Line: line}

	switch {
	case p.is("["):
		return p.newArray(line)
	case p.is("("), p.is("{"):
	default:
		end, ok := p.typeEnd(p.at)
		if !ok {
			return nil, p.wrong("a type")
		}
		// the brackets of new int[n] hold a size, which the type stops before
		for end > p.at && p.toks[end-1].Text == "]" && p.toks[end-2].Text == "[" {
			end -= 2
		}
		e.Type = typeText(p.toks[p.at:end])
		p.at = end
		if p.is("[") {
			array, err := p.newArray(line)
			if err != nil {
				return nil, err
			}
			array.Type = e.Type + array.Type

			return array, nil
		}
	}

	if p.take("(") {
		args, err := p.args(")")
		if err != nil {
			return nil, err
		}
		e.Args = args
	}
	if p.is("{") {
		items, err := p.initializer()
		if err != nil {
			return nil, err
		}
		e.Items = items
	}

	return e, nil
}

// newArray reads the brackets of a new array and what it starts with: [n], [], [,] and { Items }; Type is the brackets written.
func (p *parser) newArray(line int) (*Expr, error) {
	e := &Expr{Kind: ExprNew, Line: line}
	for p.take("[") {
		args, err := p.args("]")
		if err != nil {
			return nil, err
		}
		e.Args = append(e.Args, args...)
		e.Type += "[" + strings.Repeat(",", max(len(args)-1, 0)) + "]"
	}
	if p.is("{") {
		items, err := p.initializer()
		if err != nil {
			return nil, err
		}
		e.Items = items
	}

	return e, nil
}

// initializer reads { Items } after new or with: values, Name = value, [key] = value, and { a, b } for a collection's Add.
func (p *parser) initializer() ([]*Expr, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}

	return p.list("}")
}

// list reads expressions separated by commas to a closing bracket, a comma before it allowed. A { } among them is an initializer of its
// own, as a dictionary's { key, value } is.
func (p *parser) list(end string) ([]*Expr, error) {
	var items []*Expr
	for !p.take(end) {
		var item *Expr
		var err error
		if p.is("{") {
			line := p.tok(0).Line
			var inner []*Expr
			if inner, err = p.initializer(); err == nil {
				item = &Expr{Kind: ExprCollection, Items: inner, Line: line}
			}
		} else {
			item, err = p.expressionOrSpread()
		}
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if !p.take(",") && !p.is(end) {
			return nil, p.wrong(fmt.Sprintf(`"," or %q`, end))
		}
	}

	return items, nil
}

// expressionOrSpread reads an expression, or the .. x that spreads one collection into another.
func (p *parser) expressionOrSpread() (*Expr, error) {
	if p.is("..") {
		line := p.tok(0).Line
		p.at++
		x, err := p.expression()
		if err != nil {
			return nil, err
		}

		return &Expr{Kind: ExprUnary, Op: "..", X: x, Line: line}, nil
	}

	return p.expression()
}

// anonymous reads delegate (Params) { Body }, or delegate { Body }.
func (p *parser) anonymous() (*Expr, error) {
	line := p.tok(0).Line
	p.at++
	e := &Expr{Kind: ExprLambda, Line: line}
	if p.take("(") {
		params, err := p.params(")", false)
		if err != nil {
			return nil, err
		}
		e.Params = params
	}
	body, err := p.block()
	if err != nil {
		return nil, err
	}
	e.Body = body

	return e, nil
}

// args reads a call's or an index's arguments to the closing bracket: by position or by name, with out, ref or in before them.
func (p *parser) args(end string) ([]Arg, error) {
	var args []Arg
	for !p.take(end) {
		var a Arg
		if p.name(0) && p.isAt(1, ":") {
			a.Name = p.tok(0).Text
			p.at += 2
		}
		if p.is("out", "ref", "in") {
			a.Modifier = p.tok(0).Text
			p.at++
		}
		// a declaration is made in an argument only when it is passed out: out int pageNumber
		var value *Expr
		var err error
		if a.Modifier == "out" {
			value, err = p.argValue()
		} else {
			value, err = p.expression()
		}
		if err != nil {
			return nil, err
		}
		a.Value = value
		args = append(args, a)
		if !p.take(",") && !p.is(end) {
			return nil, p.wrong(fmt.Sprintf(`"," or %q`, end))
		}
	}

	return args, nil
}

// argValue reads an argument's value: an expression, or a declaration made there (int pageNumber, var x, _).
func (p *parser) argValue() (*Expr, error) {
	if end, ok := p.typeEnd(p.at); ok && end+1 < len(p.toks) && end > p.at {
		next, after := p.toks[end], p.toks[end+1]
		if next.Kind == TokenName && !reserved[next.Text] && after.Kind == TokenOperator && (after.Text == "," || after.Text == ")") {
			e := &Expr{Kind: ExprDeclaration, Type: typeText(p.toks[p.at:end]), Text: next.Text, Line: next.Line}
			p.at = end + 1

			return e, nil
		}
	}

	return p.expression()
}
