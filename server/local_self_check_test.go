package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/isolation"
)

type selfCheckTestStore map[string]string

func (s selfCheckTestStore) GetSetting(key string) (string, bool, error) {
	value, found := s[key]
	return value, found, nil
}

func (s selfCheckTestStore) SetSetting(key, value string) error {
	s[key] = value
	return nil
}

func TestLastSelfCheckPassSurvivesFailedAndIncompleteRuns(t *testing.T) {
	store := selfCheckTestStore{}
	initial := localSelfCheckPass{CompletedAt: time.Unix(100, 0).UTC(), ARTEXVersion: "initial", WorkerImageID: "worker-a"}
	fullyPassing := []isolation.LocalCheckResult{{Passed: true}, {Passed: true}}
	saved, err := saveSelfCheckPass(store, fullyPassing, initial)
	if err != nil || saved == nil || *saved != initial {
		t.Fatalf("initial record: %v, %v", saved, err)
	}
	next := localSelfCheckPass{CompletedAt: initial.CompletedAt.Add(time.Hour), ARTEXVersion: "later", WorkerImageID: "worker-b"}
	for _, checks := range [][]isolation.LocalCheckResult{
		{{Passed: true}, {Passed: false}},
		{{Passed: true}, {Skipped: true}},
		nil,
	} {
		record, err := saveSelfCheckPass(store, checks, next)
		if err != nil || record == nil || *record != initial {
			t.Fatalf("incomplete run changed the record: %v, %v", record, err)
		}
	}
	record, err := readSelfCheckPass(store)
	if err != nil || record == nil || *record != initial {
		t.Fatalf("persisted record changed: %v, %v", record, err)
	}
	record, err = saveSelfCheckPass(store, fullyPassing, next)
	if err != nil || record == nil || *record != next {
		t.Fatalf("later successful run did not replace it: %v, %v", record, err)
	}
}
