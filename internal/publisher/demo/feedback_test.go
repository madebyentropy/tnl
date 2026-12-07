package demo

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFeedbackExamplesAnchorToVisibleDemoElements(t *testing.T) {
	examples := FeedbackExamples()
	if len(examples) != 3 {
		t.Fatal("wrong example count", len(examples))
	}
	for _, example := range examples {
		for _, selector := range example.Anchor.Selectors {
			if !strings.HasPrefix(selector, "#") || !strings.Contains(string(page), fmt.Sprintf(`id="%s"`, strings.TrimPrefix(selector, "#"))) {
				t.Fatal("example refers to a missing demo element", selector)
			}
		}
	}
}

func TestResetDayTracksPacificCalendarAcrossDST(t *testing.T) {
	for _, test := range []struct {
		day   string
		hours int
	}{{"2026-03-08", 23}, {"2026-11-01", 25}, {"2026-12-04", 24}} {
		now, err := time.ParseInLocation("2006-01-02", test.day, resetLocation)
		if err != nil {
			t.Fatal(err)
		}
		day, next := ResetDay(now)
		if day != test.day || next.Sub(now) != time.Duration(test.hours)*time.Hour || next.In(resetLocation).Hour() != 0 {
			t.Fatal(day, next)
		}
	}
}

func TestDemoLabelIsBoundedSingleLinePlainText(t *testing.T) {
	for _, value := range []string{"aws:us-east-1", "your computer", "<b>plain text</b>", strings.Repeat("a", 64), ""} {
		if err := ValidateLabel(value); err != nil {
			t.Fatal(value, err)
		}
	}
	for _, value := range []string{"two\nlines", "two\rlines", "\x00", "bad\u202eline", "bad\u2028line", strings.Repeat("a", 65)} {
		if ValidateLabel(value) == nil {
			t.Fatal("accepted", value)
		}
	}
}

func TestDemoLabelDefaultsToPublisherHostname(t *testing.T) {
	host, err := os.Hostname()
	want := "your computer"
	if err == nil && host != "" && ValidateLabel(host) == nil {
		want = host
	}
	if got := New(Options{}).state.PublisherLabel; got != want {
		t.Fatal("demo did not use the publisher hostname", got, want)
	}
	for _, label := range []string{"aws:us-east-1", "Chase's Mac"} {
		if got := New(Options{Label: label}).state.PublisherLabel; got != label {
			t.Fatal("machine hostname replaced the explicit label", got, label)
		}
	}
}

func TestDemoMachineLabelHandlesUnavailableOrUnsafeHostnames(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{name: "chase-mac.local", want: "chase-mac.local"},
		{name: "browser-publisher", want: "browser-publisher"},
		{want: "your computer"},
		{err: errors.New("hostname unavailable"), want: "your computer"},
		{name: "bad\nname", want: "your computer"},
		{name: "bad\u202ename", want: "your computer"},
		{name: strings.Repeat("a", 65), want: "your computer"},
	} {
		got := machineLabel(func() (string, error) { return test.name, test.err })
		if got != test.want {
			t.Fatal("unexpected machine label", got, test.want)
		}
	}
}
