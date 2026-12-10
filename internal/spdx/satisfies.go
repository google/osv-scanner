// Package spdx provides functionality for parsing and evaluating SPDX license expressions.
package spdx

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/osv-scanner/v2/pkg/models"
)

type node interface {
	// satisfiedBy checks if the given licenses satisfy the license expression represented by this node
	satisfiedBy(licenses []string) bool
}

// nodeBranch represents a node in the tree that has two children, which should be
// evaluated with the operator to determine if the license expression is satisfied
type nodeBranch struct {
	left     node
	operator string
	right    node
}

func (n nodeBranch) satisfiedBy(licenses []string) bool {
	switch n.operator {
	case "AND":
		return n.left.satisfiedBy(licenses) && n.right.satisfiedBy(licenses)
	case "OR":
		return n.left.satisfiedBy(licenses) || n.right.satisfiedBy(licenses)
	}

	return false
}

var _ node = nodeBranch{}

// nodeLeaf represents a leaf node in the tree, which holds a single license id
type nodeLeaf struct {
	value string
}

func (n nodeLeaf) satisfiedBy(licenses []string) bool {
	v := strings.ToLower(n.value)

	for _, l := range licenses {
		if v == strings.ToLower(l) {
			return true
		}
	}

	return false
}

var _ node = nodeLeaf{}

// maxDepth bounds how deeply nested the parser will recurse into bracketed
// sub-expressions. License expressions are supplied by scanned package
// metadata, which is untrusted; without a limit a deeply nested expression
// (e.g. many "(") recurses until the goroutine stack overflows, which is a
// fatal error that recover cannot catch. Real SPDX expressions nest only a
// handful of levels, so this ceiling is far above any legitimate input.
const maxDepth = 1000

type tokens struct {
	tokens []string
	depth  int
}

// peek returns the next token in the list of tokens, or otherwise an empty string
func (ts *tokens) peek() string {
	if len(ts.tokens) == 0 {
		return ""
	}

	return ts.tokens[0]
}

// next returns the next token in the list of tokens, removing it from the list in the process
func (ts *tokens) next() string {
	token := ts.tokens[0]
	ts.tokens = ts.tokens[1:]

	return token
}

// allowed represents the tokens that are allowed to come after a particular token
var allowed = map[string][]string{
	"WITH": {"EXP"},
	"AND":  {"EXP", "("},
	"OR":   {"EXP", "("},
	"(":    {"EXP", "("},
	")":    {")", "AND", "OR", "END"},
	"EXP":  {"WITH", "AND", "OR", ")", "END"},
	"END":  {},
}

// nextAndIsNextNextValid returns both the next token, and checks if the token after that one is valid
func (ts *tokens) nextAndIsNextNextValid() (string, error) {
	if len(ts.tokens) == 0 {
		return "", errors.New("unexpected end of expression")
	}

	next := ts.next()

	return next, ts.isNextValid(next)
}

// isNextValid checks if the next token is valid to come after the given the current token
func (ts *tokens) isNextValid(cur string) error {
	allowedNext := allowed[cur]

	// license expressions are implied as being not one of the other tokens
	if allowedNext == nil {
		cur = "EXP"
		allowedNext = allowed[cur]
	}

	next := "END"

	if len(ts.tokens) > 0 {
		next = ts.peek()
	}

	// license expressions are implied as being not one of the other tokens
	if _, ok := allowed[next]; !ok {
		next = "EXP"
	}

	if slices.Contains(allowedNext, next) {
		return nil
	}

	return fmt.Errorf("unexpected %s after %s", next, cur)
}

// tokenise breaks down the given spdx license expression into tokens
func tokenise(license models.License) tokens {
	var ts tokens
	current := ""

	for _, c := range string(license) {
		switch c {
		case '(', ')', ' ':
			// check if we've been accumulating a token, before processing the current character
			if current != "" {
				ts.tokens = append(ts.tokens, current)
			}
			current = ""

			// spaces are only used to separate tokens, but are not tokens themselves
			if c != ' ' {
				ts.tokens = append(ts.tokens, string(c))
			}
		default:
			current += string(c)
		}
	}

	// before returning, make sure we add the last token we were accumulating
	if current != "" {
		ts.tokens = append(ts.tokens, current)
	}

	return ts
}

// parse constructs an ast tree from the given tokens
func parse(tokens *tokens) (node, error) {
	nod, err := parseOr(tokens)
	if err != nil {
		return nil, err
	}

	if len(tokens.tokens) > 0 {
		return nil, fmt.Errorf("unexpected %s", tokens.peek())
	}

	return nod, nil
}

func parseOr(tokens *tokens) (node, error) {
	left, err := parseAnd(tokens)
	if err != nil {
		return nil, err
	}

	for tokens.peek() == "OR" {
		operator, err := tokens.nextAndIsNextNextValid()
		if err != nil {
			return nil, err
		}

		right, err := parseAnd(tokens)
		if err != nil {
			return nil, err
		}

		left = nodeBranch{
			left:     left,
			operator: operator,
			right:    right,
		}
	}

	return left, nil
}

func parseAnd(tokens *tokens) (node, error) {
	left, err := parseExpression(tokens)
	if err != nil {
		return nil, err
	}

	for tokens.peek() == "AND" {
		operator, err := tokens.nextAndIsNextNextValid()
		if err != nil {
			return nil, err
		}

		right, err := parseExpression(tokens)
		if err != nil {
			return nil, err
		}

		left = nodeBranch{
			left:     left,
			operator: operator,
			right:    right,
		}
	}

	return left, nil
}

func parseExpression(tokens *tokens) (node, error) {
	next, err := tokens.nextAndIsNextNextValid()
	if err != nil {
		return nil, err
	}

	if next == "(" {
		tokens.depth++
		if tokens.depth > maxDepth {
			return nil, fmt.Errorf("license expression nested too deeply (limit %d)", maxDepth)
		}

		expr, err := parseOr(tokens)
		if err != nil {
			return nil, err
		}
		tokens.depth--

		if tokens.peek() != ")" {
			return nil, errors.New("missing closing bracket")
		}

		_, err = tokens.nextAndIsNextNextValid()
		if err != nil {
			return nil, err
		}

		return expr, nil
	}

	switch next {
	case ")", "AND", "OR", "WITH":
		return nil, fmt.Errorf("unexpected %s", next)
	}

	// currently WITH expressions are just treated as part of the license
	if tokens.peek() == "WITH" {
		nex2, err := tokens.nextAndIsNextNextValid()
		if err != nil {
			return nil, err
		}

		next += " " + nex2 + " " + tokens.next()
	}

	return nodeLeaf{value: next}, nil
}

// Satisfies checks if the given license expression is satisfied by the allowed licenses
func Satisfies(license models.License, allowlist []string) (bool, error) {
	// An empty expression (e.g. a package license field that was never set)
	// contains no tokens, meaning it cannot be satisfied by anything on the
	// allowlist. Handle it explicitly so it never reaches the tokenizer.
	if strings.TrimSpace(string(license)) == "" {
		return false, nil
	}

	tokens := tokenise(license)
	nod, err := parse(&tokens)

	if err != nil {
		return false, err
	}

	return nod.satisfiedBy(allowlist), nil
}
