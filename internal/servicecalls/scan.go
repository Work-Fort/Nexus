// SPDX-License-Identifier: Apache-2.0

package servicecalls

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ScanRoutes reads the Go sources (tests excluded) of each directory and
// returns every route they register, as "METHOD /path" or, for a pattern
// without a method, "/path". It understands mux.Handle and mux.HandleFunc
// calls and huma.Operation literals whose method and path are string
// literals, http.Method constants, concatenations of these, parameters of a
// function literal called with such values, and fields of struct literals a
// loop ranges over. Anything else is returned as an error, so a route can't
// slip past the check by being registered in an unusual way.
func ScanRoutes(dirs ...string) ([]string, error) {
	seen := map[string]bool{}
	var errs []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		fset := token.NewFileSet()
		var files []*ast.File
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			files = append(files, f)
		}
		consts := stringConsts(files)
		for _, f := range files {
			s := &fileScan{fset: fset, file: f, consts: consts}
			for _, r := range s.routes() {
				seen[r] = true
			}
			errs = append(errs, s.errs...)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("routes that can't be read statically:\n  %s", strings.Join(errs, "\n  "))
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out, nil
}

type fileScan struct {
	fset   *token.FileSet
	file   *ast.File
	consts map[string]string // the package's string constants
	stack  []ast.Node        // the nodes enclosing the one being inspected
	errs   []string
}

// stringConsts returns the package-level string constants of files.
func stringConsts(files []*ast.File) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if v, err := strconv.Unquote(lit.Value); err == nil {
							out[n.Name] = v
						}
					}
				}
			}
		}
	}
	return out
}

func (s *fileScan) fail(n ast.Node, what string) {
	s.errs = append(s.errs, fmt.Sprintf("%s: %s", s.fset.Position(n.Pos()), what))
}

func (s *fileScan) routes() []string {
	var out []string
	ast.Inspect(s.file, func(n ast.Node) bool {
		if n == nil {
			s.stack = s.stack[:len(s.stack)-1]
			return false
		}
		s.stack = append(s.stack, n)
		switch n := n.(type) {
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") || len(n.Args) != 2 {
				return true
			}
			vals, ok := s.eval(n.Args[0])
			if !ok {
				s.fail(n, "pattern of "+sel.Sel.Name)
				return true
			}
			out = append(out, vals...)
		case *ast.CompositeLit:
			sel, ok := n.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Operation" {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "huma" {
				return true
			}
			var method, path ast.Expr
			for _, el := range n.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch k, _ := kv.Key.(*ast.Ident); {
				case k != nil && k.Name == "Method":
					method = kv.Value
				case k != nil && k.Name == "Path":
					path = kv.Value
				}
			}
			if method == nil || path == nil {
				s.fail(n, "huma.Operation without Method and Path")
				return true
			}
			ms, ok1 := s.eval(method)
			ps, ok2 := s.eval(path)
			if !ok1 || !ok2 {
				s.fail(n, "huma.Operation method or path")
				return true
			}
			// A function literal's parameters pair up per call, not as a
			// cross product.
			if len(ms) == len(ps) && len(ms) > 1 {
				for i := range ms {
					out = append(out, ms[i]+" "+ps[i])
				}
				return true
			}
			for _, m := range ms {
				for _, p := range ps {
					out = append(out, m+" "+p)
				}
			}
		}
		return true
	})
	return out
}

// eval returns the string values an expression can take.
func (s *fileScan) eval(e ast.Expr) ([]string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return nil, false
		}
		v, err := strconv.Unquote(e.Value)
		return []string{v}, err == nil
	case *ast.ParenExpr:
		return s.eval(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return nil, false
		}
		l, ok1 := s.eval(e.X)
		r, ok2 := s.eval(e.Y)
		if !ok1 || !ok2 {
			return nil, false
		}
		if len(l) == len(r) && len(l) > 1 {
			out := make([]string, len(l))
			for i := range l {
				out[i] = l[i] + r[i]
			}
			return out, true
		}
		var out []string
		for _, a := range l {
			for _, b := range r {
				out = append(out, a+b)
			}
		}
		return out, true
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok && x.Name == "http" && strings.HasPrefix(e.Sel.Name, "Method") {
			return []string{strings.ToUpper(strings.TrimPrefix(e.Sel.Name, "Method"))}, true
		}
		if x, ok := e.X.(*ast.Ident); ok {
			if elems, ok := s.rangeElems(x.Name); ok {
				var out []string
				for _, el := range elems {
					v, ok := s.structField(el, e.Sel.Name)
					if !ok {
						return nil, false
					}
					out = append(out, v...)
				}
				return out, true
			}
		}
	case *ast.Ident:
		if elems, ok := s.rangeElems(e.Name); ok {
			var out []string
			for _, el := range elems {
				v, ok := s.eval(el)
				if !ok {
					return nil, false
				}
				out = append(out, v...)
			}
			return out, true
		}
		if v, ok := s.paramValues(e.Name); ok {
			return v, true
		}
		if v, ok := s.consts[e.Name]; ok {
			return []string{v}, true
		}
	}
	return nil, false
}

// rangeElems finds the innermost enclosing loop that ranges over a composite
// literal with name as its value variable.
func (s *fileScan) rangeElems(name string) ([]ast.Expr, bool) {
	for i := len(s.stack) - 1; i >= 0; i-- {
		rs, ok := s.stack[i].(*ast.RangeStmt)
		if !ok {
			continue
		}
		v, ok := rs.Value.(*ast.Ident)
		if !ok || v.Name != name {
			continue
		}
		lit, ok := rs.X.(*ast.CompositeLit)
		if !ok {
			return nil, false
		}
		return lit.Elts, true
	}
	return nil, false
}

// structField returns a field of a struct literal, keyed or positional.
func (s *fileScan) structField(e ast.Expr, field string) ([]string, bool) {
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	var names []string
	for i := len(s.stack) - 1; i >= 0 && names == nil; i-- {
		rs, ok := s.stack[i].(*ast.RangeStmt)
		if !ok {
			continue
		}
		outer, ok := rs.X.(*ast.CompositeLit)
		if !ok {
			continue
		}
		arr, ok := outer.Type.(*ast.ArrayType)
		if !ok {
			continue
		}
		st, ok := arr.Elt.(*ast.StructType)
		if !ok {
			continue
		}
		for _, f := range st.Fields.List {
			for _, n := range f.Names {
				names = append(names, n.Name)
			}
		}
	}
	for i, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
				return s.eval(kv.Value)
			}
			continue
		}
		if i < len(names) && names[i] == field {
			return s.eval(el)
		}
	}
	return nil, false
}

// paramValues returns the values passed for name when it is a parameter of an
// enclosing function literal assigned to a variable, from every call of that
// variable in the file.
func (s *fileScan) paramValues(name string) ([]string, bool) {
	for i := len(s.stack) - 1; i >= 0; i-- {
		fl, ok := s.stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		idx, n := -1, 0
		for _, f := range fl.Type.Params.List {
			for _, pn := range f.Names {
				if pn.Name == name {
					idx = n
				}
				n++
			}
		}
		if idx < 0 {
			continue
		}
		// The variable the function literal is assigned to.
		if i == 0 {
			return nil, false
		}
		as, ok := s.stack[i-1].(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 {
			return nil, false
		}
		v, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			return nil, false
		}
		var out []string
		failed := false
		ast.Inspect(s.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == v.Name && idx < len(call.Args) {
				vals, ok := (&fileScan{fset: s.fset, file: s.file, consts: s.consts}).eval(call.Args[idx])
				if !ok {
					failed = true
					return false
				}
				out = append(out, vals...)
			}
			return true
		})
		return out, !failed && len(out) > 0
	}
	return nil, false
}
