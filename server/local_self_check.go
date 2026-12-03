package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/isolation"
)

const lastSelfCheckSetting = "local_self_check_last_pass_v1"

type localSelfCheckPass struct {
	CompletedAt   time.Time `json:"completed_at"`
	ARTEXVersion  string    `json:"artex_version"`
	WorkerImageID string    `json:"worker_image_id"`
}

type selfCheckVersions struct {
	ARTEXVersion  string `json:"artex_version"`
	WorkerImageID string `json:"worker_image_id,omitempty"`
}

type localSelfCheckStore interface {
	GetSetting(string) (string, bool, error)
	SetSetting(string, string) error
}

func readSelfCheckPass(store localSelfCheckStore) (*localSelfCheckPass, error) {
	raw, found, err := store.GetSetting(lastSelfCheckSetting)
	if err != nil || !found {
		return nil, err
	}
	var pass localSelfCheckPass
	if err := json.Unmarshal([]byte(raw), &pass); err != nil {
		return nil, err
	}
	return &pass, nil
}

func saveSelfCheckPass(store localSelfCheckStore, checks []isolation.LocalCheckResult, pass localSelfCheckPass) (*localSelfCheckPass, error) {
	if len(checks) == 0 || pass.WorkerImageID == "" {
		return readSelfCheckPass(store)
	}
	for _, check := range checks {
		if !check.Passed || check.Skipped {
			return readSelfCheckPass(store)
		}
	}
	raw, err := json.Marshal(pass)
	if err != nil {
		return nil, err
	}
	if err := store.SetSetting(lastSelfCheckSetting, string(raw)); err != nil {
		return nil, err
	}
	return &pass, nil
}

func (s *Server) localSelfCheckHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	pass, err := readSelfCheckPass(s.m.pg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Could not load the last successful self-check.")
		return
	}
	versions := selfCheckVersions{ARTEXVersion: BuildVersion}
	if pass != nil && isolation.Configured() {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		versions.WorkerImageID, _ = isolation.ConfiguredWorkerImage(ctx)
	}
	writeJSON(w, http.StatusOK, map[string]any{"last_pass": pass, "current_versions": versions})
}

var localSelfCheckSlot = make(chan struct{}, 1)

func (s *Server) localSelfCheck(w http.ResponseWriter, r *http.Request) {
	select {
	case localSelfCheckSlot <- struct{}{}:
		defer func() { <-localSelfCheckSlot }()
	default:
		writeErr(w, http.StatusConflict, "A local self-check is already running")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 24*time.Second)
	defer cancel()
	results, err := isolation.LocalSelfCheck(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Could not initialize the disposable self-check. Check local temporary storage.")
		return
	}
	worker, imageID, workerErr := isolation.CheckWorkerIsolation(ctx)
	if workerErr != nil {
		detail := "ARTEX could not reach the worker self-check. Check that the updated broker is running, then try again."
		if errors.Is(workerErr, isolation.ErrWorkerSelfCheckBusy) {
			detail = "The worker broker is busy. Wait for the current work to finish, then run the self-check again."
		}
		worker = isolation.WorkerChecksUnavailable(detail)
	}
	results = append(results, worker...)
	w.Header().Set("Cache-Control", "no-store")
	pass, saveErr := saveSelfCheckPass(s.m.pg, results, localSelfCheckPass{
		CompletedAt: time.Now().UTC(), ARTEXVersion: BuildVersion, WorkerImageID: imageID,
	})
	if saveErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"checks": results, "current_versions": selfCheckVersions{BuildVersion, imageID}, "history_error": "Could not update the last successful self-check record.",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": results, "last_pass": pass, "current_versions": selfCheckVersions{BuildVersion, imageID}})
}
