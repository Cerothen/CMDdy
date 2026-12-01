package models

import "testing"

func TestUpdateSettingsNormalized(t *testing.T) {
	cases := []struct {
		in   UpdateSettings
		want UpdateSettings
	}{
		{UpdateSettings{}, UpdateSettings{Mode: UpdateNotify, Channel: UpdateStable, IntervalHours: 24}},
		{UpdateSettings{Mode: " AUTO ", Channel: "PreRelease", IntervalHours: 6}, UpdateSettings{Mode: UpdateAuto, Channel: UpdatePrerelease, IntervalHours: 6}},
		{UpdateSettings{Mode: "off", Channel: "nightly", IntervalHours: 10000}, UpdateSettings{Mode: UpdateOff, Channel: UpdateStable, IntervalHours: 720}},
		{UpdateSettings{Mode: "bogus", IntervalHours: -3}, UpdateSettings{Mode: UpdateNotify, Channel: UpdateStable, IntervalHours: 24}},
	}
	for _, c := range cases {
		if got := c.in.Normalized(); got != c.want {
			t.Errorf("%+v.Normalized() = %+v, want %+v", c.in, got, c.want)
		}
	}
}
