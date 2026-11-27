package domain

import "testing"

func TestExprVariablesCoverEveryEnvironment(t *testing.T) {
	for _, env := range ExprEnvs() {
		if len(ExprVariables(env)) == 0 {
			t.Errorf("%s: no variables", env)
		}
	}
}

func TestExprErrorText(t *testing.T) {
	if got := (&ExprError{Kind: ExprCompile, Message: "boom", Line: 1, Column: 5}).Error(); got != "1:5: boom" {
		t.Errorf("got %q", got)
	}
	if got := (&ExprError{Kind: ExprEval, Message: "no such key: x"}).Error(); got != "no such key: x" {
		t.Errorf("got %q", got)
	}
}

func TestExprLimitsDefaults(t *testing.T) {
	l := ExprLimits{}.WithDefaults()
	if l.MaxLength != DefaultExprMaxLength || l.Cost != DefaultExprCost || l.Items != DefaultExprItems {
		t.Errorf("defaults: %+v", l)
	}
	if k := (ExprLimits{Cost: 5}).WithDefaults(); k.Cost != 5 {
		t.Errorf("kept: %+v", k)
	}
}
