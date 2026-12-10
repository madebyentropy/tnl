package pathselection

import "testing"

func TestResolve(t *testing.T) {
	for _, test := range []struct {
		name                         string
		option, environment, project Mode
		want                         Mode
	}{
		{name: "default", want: Auto},
		{name: "project", project: PreferDirect, want: PreferDirect},
		{name: "environment", environment: Auto, project: PreferDirect, want: Auto},
		{name: "owner", option: PreferDirect, environment: Auto, project: Auto, want: PreferDirect},
		{name: "explicit auto", option: Auto, environment: PreferDirect, project: PreferDirect, want: Auto},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := Resolve(test.option, test.environment, test.project)
			if err != nil || got != test.want {
				t.Fatal(got, err)
			}
		})
	}
	for _, values := range [][3]Mode{{"direct-first", "", ""}, {"", "invalid", ""}, {"", "", "invalid"}} {
		if _, err := Resolve(values[0], values[1], values[2]); err == nil {
			t.Fatal("accepted invalid selection", values)
		}
	}
}
