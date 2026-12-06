package models

import "testing"

func TestWAFExclusionValidate(t *testing.T) {
	good := []WAFExclusion{
		{RuleID: 942100},
		{RuleID: 942100, Path: "/api/v1/items", Variable: "ARGS:q"},
		{RuleID: 941100, HostID: 3, Variable: "REQUEST_COOKIES:session_id"},
		{RuleID: 920350, Path: " /healthz ", Variable: "REQUEST_HEADERS:User-Agent"},
		{RuleID: 932100, Variable: "ARGS_NAMES"},
	}
	for _, e := range good {
		if err := e.Validate(); err != nil {
			t.Errorf("%+v rejected: %v", e, err)
		}
	}
	bad := []WAFExclusion{
		{RuleID: 0},
		{RuleID: 942100, HostID: -1},
		{RuleID: 942100, Path: "api"},
		{RuleID: 942100, Path: "/a b"},
		{RuleID: 942100, Path: `/a"b`},
		{RuleID: 942100, Path: "/a`b"},
		{RuleID: 942100, Path: "/a\nSecRuleEngine Off"},
		{RuleID: 942100, Variable: "ARGS:q\" \"id:1"},
		{RuleID: 942100, Variable: "TX:anomaly_score"},
		{RuleID: 942100, Variable: "args:q"},
	}
	for _, e := range bad {
		if err := e.Validate(); err == nil {
			t.Errorf("%+v accepted", e)
		}
	}
}
