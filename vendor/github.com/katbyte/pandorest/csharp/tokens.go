// Package csharp reads C# source far enough to pull an API out of it, for a server whose only full account of its API is its C# source
// (Technitium). Nothing is run.
//
// It reads the types a file declares with their fields, enum members and methods, and each method's body as statements: declarations, calls,
// returns and throws, and the if, switch, loops and try they sit in, so a repository can follow what a handler reads and writes. Parse reads a
// file, Walk and Calls go through what was read, and Tokenize is for a search of the words themselves.
package csharp

import (
	"fmt"
	"strings"
)

// TokenKind is which kind of word a Token is.
type TokenKind int

// The kinds of token.
const (
	TokenName TokenKind = iota // a name or a keyword; a name written with @ keeps it, so @internal is a name and not the keyword
	TokenNumber
	TokenString // a string as its value, its escapes undone; an interpolated one as written inside its quotes
	TokenChar   // a character as its value
	TokenOperator
)

// Token is one word of C#.
type Token struct {
	Kind TokenKind
	Text string
	Line int

	// Interpolated is set on a string written with $, whose Text is as written, holes and all.
	Interpolated bool
}

// operators are C#'s operators and brackets, longest first, so that "??=" is read as one. A > is always read alone, so that the end of
// List<List<int>> is two of them; a shift right is read from two in a row.
var operators = []string{"??=", "<<=", "...", "=>", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", "??", "?.", "::", "->", "..", "(", ")", "[", "]", "{", "}", ";", ",", ".", ":", "?", "+", "-", "*", "/", "%", "&", "|", "^", "!", "~", "=", "<", ">"}

// tokenizer splits C# source into tokens.
type tokenizer struct {
	src  string
	at   int
	line int
	out  []Token

	// ifs are the #if blocks the tokenizer is inside, innermost last
	ifs []branches
}

// branches is one #if block being read: whether the code around it is kept, whether one of its branches has been, and whether the branch
// being read is.
type branches struct {
	outer, taken, kept bool
}

// kept reports whether the code being read is kept: it is in a kept branch of every #if around it.
func (t *tokenizer) kept() bool {
	return len(t.ifs) == 0 || t.ifs[len(t.ifs)-1].kept
}

// Tokenize splits C# source into its tokens, leaving out comments and preprocessor lines. Of an #if, the first branch is kept and the others
// left out, as a build with nothing defined would have it, unless the first branch is #if false.
func Tokenize(src string) ([]Token, error) {
	t := &tokenizer{src: strings.TrimPrefix(src, "\ufeff"), line: 1}
	for t.at < len(t.src) {
		if err := t.next(); err != nil {
			return nil, err
		}
	}
	if len(t.ifs) > 0 {
		return nil, fmt.Errorf("line %d: an #if is not closed", t.line)
	}

	return t.out, nil
}

// next reads what is at the current place: space, a comment, a directive or a token.
func (t *tokenizer) next() error {
	c := t.src[t.at]
	switch {
	case c == '\n':
		t.line++
		t.at++
	case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
		t.at++
	case strings.HasPrefix(t.src[t.at:], "//"):
		t.toLineEnd()
	case strings.HasPrefix(t.src[t.at:], "/*"):
		end := strings.Index(t.src[t.at+2:], "*/")
		if end < 0 {
			return fmt.Errorf("line %d: a comment is not closed", t.line)
		}
		t.line += strings.Count(t.src[t.at:t.at+2+end], "\n")
		t.at += end + 4
	case c == '#' && t.lineStart():
		return t.directive()
	case !t.kept():
		// inside a branch left out: words are passed over a line at a time, strings and all
		t.toLineEnd()
	case isDigit(c) || c == '.' && t.at+1 < len(t.src) && isDigit(t.src[t.at+1]):
		t.number()
	case c == '"' || c == '$' || c == '@' && t.at+1 < len(t.src) && (t.src[t.at+1] == '"' || t.src[t.at+1] == '$'):
		if c == '$' && !strings.ContainsAny(t.src[t.at:min(t.at+4, len(t.src))], `"`) {
			return fmt.Errorf("line %d: a $ not starting a string", t.line)
		}
		return t.str()
	case c == '\'':
		return t.char()
	case c == '@' || isNameStart(c):
		start := t.at
		if c == '@' {
			t.at++
		}
		end := nameEnd(t.src, t.at)
		if end == t.at {
			return fmt.Errorf("line %d: an @ not starting a name", t.line)
		}
		t.out = append(t.out, Token{Kind: TokenName, Text: t.src[start:end], Line: t.line})
		t.at = end
	default:
		for _, op := range operators {
			if strings.HasPrefix(t.src[t.at:], op) {
				t.out = append(t.out, Token{Kind: TokenOperator, Text: op, Line: t.line})
				t.at += len(op)

				return nil
			}
		}

		return fmt.Errorf("line %d: %q is not C#", t.line, string(c))
	}

	return nil
}

// lineStart reports whether only space comes before the current place on its line, where a directive may start.
func (t *tokenizer) lineStart() bool {
	for i := t.at - 1; i >= 0; i-- {
		switch t.src[i] {
		case '\n':
			return true
		case ' ', '\t', '\r':
		default:
			return false
		}
	}

	return true
}

// toLineEnd steps to the end of the line, leaving the newline to be counted.
func (t *tokenizer) toLineEnd() {
	end := strings.IndexByte(t.src[t.at:], '\n')
	if end < 0 {
		t.at = len(t.src)

		return
	}
	t.at += end
}

// directive reads a preprocessor line: #if and its branches decide what is kept, the rest (#region, #pragma, #nullable) mean nothing here.
func (t *tokenizer) directive() error {
	start := t.at
	t.toLineEnd()
	words := strings.Fields(strings.TrimPrefix(t.src[start:t.at], "#"))
	if len(words) == 0 {
		return nil
	}

	switch words[0] {
	case "if":
		// #if false is the one condition known to be false
		outer := t.kept()
		keep := outer && (len(words) != 2 || words[1] != "false")
		t.ifs = append(t.ifs, branches{outer: outer, taken: keep, kept: keep})
	case "elif", "else":
		if len(t.ifs) == 0 {
			return fmt.Errorf("line %d: #%s with no #if", t.line, words[0])
		}
		b := &t.ifs[len(t.ifs)-1]
		b.kept = b.outer && !b.taken
		b.taken = b.taken || b.kept
	case "endif":
		if len(t.ifs) == 0 {
			return fmt.Errorf("line %d: #endif with no #if", t.line)
		}
		t.ifs = t.ifs[:len(t.ifs)-1]
	}

	return nil
}

// number reads a number as written: 10, 0x1F, 1_000, 1.5e3, 10UL, 1.5m.
func (t *tokenizer) number() {
	start := t.at
	if strings.HasPrefix(t.src[t.at:], "0x") || strings.HasPrefix(t.src[t.at:], "0X") || strings.HasPrefix(t.src[t.at:], "0b") || strings.HasPrefix(t.src[t.at:], "0B") {
		t.at += 2
	}
	for t.at < len(t.src) {
		c := t.src[t.at]
		switch {
		case isDigit(c) || isLetter(c) || c == '_':
			// a letter is a hex digit, an exponent or a suffix
			if (c == 'e' || c == 'E') && t.at+1 < len(t.src) && (t.src[t.at+1] == '+' || t.src[t.at+1] == '-') {
				t.at++
			}
			t.at++
		case c == '.' && t.at+1 < len(t.src) && isDigit(t.src[t.at+1]):
			t.at++
		default:
			t.out = append(t.out, Token{Kind: TokenNumber, Text: t.src[start:t.at], Line: t.line})

			return
		}
	}
	t.out = append(t.out, Token{Kind: TokenNumber, Text: t.src[start:t.at], Line: t.line})
}

// str reads a string of any form: "..." with escapes, @"..." where "" is a quote, """...""" taken as written, and each of them with $,
// whose holes are kept as written.
func (t *tokenizer) str() error {
	line := t.line
	dollars, verbatim := 0, false
	for t.at < len(t.src) && (t.src[t.at] == '$' || t.src[t.at] == '@') {
		if t.src[t.at] == '$' {
			dollars++
		} else {
			verbatim = true
		}
		t.at++
	}
	quotes := 0
	for t.at+quotes < len(t.src) && t.src[t.at+quotes] == '"' {
		quotes++
	}

	switch {
	case quotes >= 3:
		// a raw string: it ends at as many quotes as it started with, and holds what is between as written
		end := strings.Index(t.src[t.at+quotes:], strings.Repeat(`"`, quotes))
		if end < 0 {
			return fmt.Errorf("line %d: a string is not closed", line)
		}
		text := t.src[t.at+quotes : t.at+quotes+end]
		t.line += strings.Count(text, "\n")
		t.at += quotes + end + quotes
		t.out = append(t.out, Token{Kind: TokenString, Text: rawText(text), Line: line, Interpolated: dollars > 0})

		return nil
	case quotes == 2:
		t.at += 2
		t.out = append(t.out, Token{Kind: TokenString, Line: line, Interpolated: dollars > 0})

		return nil
	}

	t.at++
	var b strings.Builder
	depth := 0
	for t.at < len(t.src) {
		c := t.src[t.at]
		switch {
		case dollars > 0 && c == '{' && depth == 0 && strings.HasPrefix(t.src[t.at:], "{{"):
			b.WriteString("{{")
			t.at += 2

			continue
		case dollars > 0 && c == '{':
			depth++
		case dollars > 0 && c == '}' && depth > 0:
			depth--
		case depth > 0 && c == '"':
			// a string inside a hole: read past it whole
			hole := tokenizer{src: t.src, at: t.at, line: t.line}
			if err := hole.str(); err != nil {
				return err
			}
			b.WriteString(t.src[t.at:hole.at])
			t.at, t.line = hole.at, hole.line

			continue
		case c == '"' && verbatim && strings.HasPrefix(t.src[t.at:], `""`):
			b.WriteByte('"')
			t.at += 2

			continue
		case c == '"':
			t.at++
			text := b.String()
			if dollars == 0 && !verbatim {
				text = unescape(text)
			}
			t.out = append(t.out, Token{Kind: TokenString, Text: text, Line: line, Interpolated: dollars > 0})

			return nil
		case c == '\\' && !verbatim && t.at+1 < len(t.src):
			b.WriteString(t.src[t.at : t.at+2])
			t.at += 2

			continue
		case c == '\n':
			if !verbatim && depth == 0 {
				return fmt.Errorf("line %d: a string is not closed", line)
			}
			t.line++
		}
		b.WriteByte(c)
		t.at++
	}

	return fmt.Errorf("line %d: a string is not closed", line)
}

// rawText is a raw string's text: one written over several lines loses its first and last lines and the indent of its closing quotes.
func rawText(text string) string {
	if !strings.Contains(text, "\n") {
		return text
	}
	lines := strings.Split(text, "\n")
	indent := lines[len(lines)-1]
	lines = lines[1 : len(lines)-1]
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(strings.TrimSuffix(l, "\r"), indent)
	}

	return strings.Join(lines, "\n")
}

// char reads a character: 'a', '\”, 'A'.
func (t *tokenizer) char() error {
	end := t.at + 1
	for end < len(t.src) && t.src[end] != '\'' && t.src[end] != '\n' {
		if t.src[end] == '\\' {
			end++
		}
		end++
	}
	if end >= len(t.src) || t.src[end] != '\'' {
		return fmt.Errorf("line %d: a character is not closed", t.line)
	}
	t.out = append(t.out, Token{Kind: TokenChar, Text: unescape(t.src[t.at+1 : end]), Line: t.line})
	t.at = end + 1

	return nil
}

// unescape undoes the escapes of a string: \n, \t, \\, \", \', \0 and the \u and \x forms.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])

			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'u', 'x', 'U':
			// four hex digits for \u, up to four for \x, eight for \U
			most := map[byte]int{'u': 4, 'x': 4, 'U': 8}[s[i]]
			j := i + 1
			for j < len(s) && j-i <= most && isHex(s[j]) {
				j++
			}
			var r rune
			for k := i + 1; k < j; k++ {
				r = r*16 + hexValue(s[k])
			}
			b.WriteRune(r)
			i = j - 1
		default:
			b.WriteByte(s[i])
		}
	}

	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func hexValue(c byte) rune {
	switch {
	case isDigit(c):
		return rune(c - '0')
	case c >= 'a':
		return rune(c-'a') + 10
	default:
		return rune(c-'A') + 10
	}
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// isNameStart reports whether a byte starts a name: a letter, an underscore, or the start of a letter outside ASCII.
func isNameStart(c byte) bool { return isLetter(c) || c == '_' || c >= 0x80 }

// nameEnd is where the name starting at i ends.
func nameEnd(src string, i int) int {
	for i < len(src) && (isNameStart(src[i]) || isDigit(src[i])) {
		i++
	}

	return i
}
