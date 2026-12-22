package csharp

// NameOf is the dotted name an expression is written as: request.GetQueryOrForm for a member of a name, the name for a name, and a call's
// callee's for a call. It is "" for anything else.
func NameOf(e *Expr) string {
	switch {
	case e == nil:
		return ""
	case e.Kind == ExprName:
		return e.Text
	case e.Kind == ExprCall:
		return NameOf(e.X)
	case e.Kind == ExprMember && e.Op != "->":
		if left := NameOf(e.X); left != "" && e.X.Kind != ExprCall {
			return left + "." + e.Text
		}
	}

	return ""
}

// Exprs are the expressions a statement holds itself, not those of the statements inside it, in the order they are written.
func (s *Stmt) Exprs() []*Expr {
	var out []*Expr
	add := func(es ...*Expr) {
		for _, e := range es {
			if e != nil {
				out = append(out, e)
			}
		}
	}
	for _, v := range s.Vars {
		add(v.Value)
	}
	add(s.Expr)
	add(s.Step...)
	for _, c := range s.Cases {
		for _, l := range c.Labels {
			add(l.Value, l.When)
		}
	}
	for _, c := range s.Catches {
		add(c.When)
	}

	return out
}

// Walk calls visit for each statement and every statement inside them, in the order they are written, going into a statement only when
// visit returns true. It does not go into the bodies of lambdas, which are expressions: Expressions does.
func Walk(stmts []*Stmt, visit func(s *Stmt) bool) {
	for _, s := range stmts {
		if visit(s) {
			Walk(s.Children(), visit)
		}
	}
}

// Expressions is every expression in e, e first, each before those inside it, the statements of a lambda's body among them.
func Expressions(e *Expr) []*Expr {
	var out []*Expr
	var add func(e *Expr)
	add = func(e *Expr) {
		if e == nil {
			return
		}
		out = append(out, e)
		add(e.X)
		for _, a := range e.Args {
			add(a.Value)
		}
		add(e.Y)
		add(e.Z)
		for _, item := range e.Items {
			add(item)
		}
		for _, arm := range e.Arms {
			add(arm.When)
			add(arm.Value)
		}
		for _, p := range e.Params {
			add(p.Default)
		}
		Walk(e.Body, func(s *Stmt) bool {
			for _, inner := range s.Exprs() {
				add(inner)
			}

			return true
		})
	}
	add(e)

	return out
}

// Calls are the calls in statements and those inside them, in lambdas too, in the order they are written.
func Calls(stmts []*Stmt) []*Expr {
	var out []*Expr
	Walk(stmts, func(s *Stmt) bool {
		for _, e := range s.Exprs() {
			for _, inner := range Expressions(e) {
				if inner.Kind == ExprCall {
					out = append(out, inner)
				}
			}
		}

		return true
	})

	return out
}
