package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
)

// Investigation paths: an investigator or a person reports a run's status, adds findings and records the run's one recommendation.
const (
	RunsPath            = "/api/v1/incidents/{ref}/runs"
	FindingsPath        = "/api/v1/incidents/{ref}/findings"
	RecommendationsPath = "/api/v1/incidents/{ref}/recommendations"
)

// Limits on investigation requests, in characters.
const (
	MaxFindingText       = 4000
	MaxRationale         = 4000
	MaxRunError          = 2000
	MaxEvidence          = 20
	MaxEvidenceRef       = 1000
	maxInvestigationBody = 128 << 10
)

// Investigation endpoints, the values of the investigation requests metric's endpoint label.
const (
	endpointRun            = "run"
	endpointFinding        = "finding"
	endpointRecommendation = "recommendation"
)

// Investigation request outcomes beyond the triage ones.
const OutcomeCreated = "created"

// RunRequest is the body of POST /api/v1/incidents/{ref}/runs; error is required for failed and refused otherwise.
type RunRequest struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// RunResponse says whether the call started or moved the run.
type RunResponse struct {
	Run     incident.Run `json:"run"`
	Changed bool         `json:"changed"`
}

// FindingRequest is the body of POST /api/v1/incidents/{ref}/findings; run_id is required for an llm and optional for a person.
type FindingRequest struct {
	RunID    string              `json:"run_id,omitempty"`
	Kind     string              `json:"kind"`
	Text     string              `json:"text"`
	Evidence []incident.Evidence `json:"evidence,omitempty"`
}

// FindingResponse is the stored finding.
type FindingResponse struct {
	Finding incident.Finding `json:"finding"`
}

// RecommendationRequest is the body of POST /api/v1/incidents/{ref}/recommendations.
type RecommendationRequest struct {
	RunID       string `json:"run_id"`
	State       string `json:"state"`
	DuplicateOf string `json:"duplicate_of,omitempty"`
	Rationale   string `json:"rationale"`
	Confidence  string `json:"confidence"`
}

// RecommendationResponse is the stored recommendation.
type RecommendationResponse struct {
	Recommendation incident.Recommendation `json:"recommendation"`
}

// investigationWriter authenticates an investigation write as triage does: a delegate needs a verified user token.
func (h *Handler) investigationWriter(w http.ResponseWriter, r *http.Request, endpoint string) (auth.Actor, bool) {
	return h.authenticate(w, r, h.o.Tokens.ForWrite, endpoint, func(o string) { h.o.Metrics.investigation.WithLabelValues(endpoint, o).Inc() })
}

func (h *Handler) refuse(w http.ResponseWriter, endpoint string, code int, outcome, msg, field string) {
	h.o.Metrics.investigation.WithLabelValues(endpoint, outcome).Inc()
	writeJSON(w, code, errorBody{Error: msg, Field: field})
}

// investigationBody checks the ref and content type and decodes one JSON object with no unknown fields into v.
func (h *Handler) investigationBody(w http.ResponseWriter, r *http.Request, endpoint string, v any) (string, bool) {
	return h.investigationBodyMax(w, r, endpoint, maxInvestigationBody, v)
}

// investigationBodyMax is investigationBody with a body cap of limit bytes.
func (h *Handler) investigationBodyMax(w http.ResponseWriter, r *http.Request, endpoint string, limit int64, v any) (string, bool) {
	ref := r.PathValue("ref")
	if !incident.RefRE.MatchString(ref) {
		h.refuse(w, endpoint, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return "", false
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		h.refuse(w, endpoint, http.StatusUnsupportedMediaType, OutcomeInvalid, "content type must be application/json", "")
		return "", false
	}
	if field, msg := decodeObject(http.MaxBytesReader(w, r.Body, limit), v); field != "" {
		h.refuse(w, endpoint, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return "", false
	}
	return ref, true
}

func decodeObject(body io.Reader, v any) (string, string) {
	b, err := io.ReadAll(body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return "body", "is too large"
		}
		return "body", "could not be read"
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &te) && te.Field != "":
			return te.Field, "has the wrong type"
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`), "is not a known field"
		}
		return "body", "must be one JSON object"
	}
	if trailingData(dec) {
		return "body", "has data after the JSON object"
	}
	return "", ""
}

// trailingData reports whether anything but whitespace follows the value dec just decoded.
func trailingData(dec *json.Decoder) bool { return !errors.Is(dec.Decode(&struct{}{}), io.EOF) }

// storeFailed writes the response for a non-nil investigation store error; it reports whether it wrote one.
func (h *Handler) storeFailed(w http.ResponseWriter, endpoint string, a auth.Actor, ref string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, incident.ErrNotFound):
		h.refuse(w, endpoint, http.StatusNotFound, OutcomeNotFound, "not found", "")
	case errors.Is(err, incident.ErrActorClass):
		h.refuse(w, endpoint, http.StatusForbidden, OutcomeForbidden, err.Error(), "")
	case errors.Is(err, incident.ErrRunOwner):
		h.o.Log.Info(endpoint+" refused: run owner", "ref", ref, "actor", a.Name, "actor_class", a.Class, "via", a.Via)
		h.refuse(w, endpoint, http.StatusForbidden, OutcomeForbidden, err.Error(), "run_id")
	case errors.Is(err, incident.ErrRunNotFound), errors.Is(err, incident.ErrRunRequired):
		h.refuse(w, endpoint, http.StatusBadRequest, OutcomeInvalid, err.Error(), "run_id")
	case errors.Is(err, incident.ErrRunFinished), errors.Is(err, incident.ErrRecommended):
		h.refuse(w, endpoint, http.StatusConflict, OutcomeConflict, err.Error(), "run_id")
	case errors.Is(err, incident.ErrRunStatus):
		h.refuse(w, endpoint, http.StatusConflict, OutcomeConflict, err.Error(), "status")
	case errors.Is(err, incident.ErrTooMany):
		h.refuse(w, endpoint, http.StatusConflict, OutcomeConflict, err.Error(), "")
	case errors.Is(err, incident.ErrTargetRequired), errors.Is(err, incident.ErrTargetSelf), errors.Is(err, incident.ErrTargetNotFound):
		h.refuse(w, endpoint, http.StatusBadRequest, OutcomeInvalid, err.Error(), "duplicate_of")
	default:
		h.o.Log.Warn(endpoint + " not stored")
		h.o.Log.Debug(endpoint+" store error", "err", err)
		h.refuse(w, endpoint, http.StatusServiceUnavailable, OutcomeError, "store failed", "")
	}
	return true
}

func (h *Handler) run(w http.ResponseWriter, r *http.Request) {
	a, ok := h.investigationWriter(w, r, endpointRun)
	if !ok {
		return
	}
	var req RunRequest
	ref, ok := h.investigationBody(w, r, endpointRun, &req)
	if !ok {
		return
	}
	if field, msg := req.check(); field != "" {
		h.refuse(w, endpointRun, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	run, changed, err := h.o.Store.RecordRun(r.Context(), incident.RunUpdate{Ref: ref, RunID: req.RunID, Status: req.Status, Error: req.Error, Actor: a})
	if h.storeFailed(w, endpointRun, a, ref, err) {
		return
	}
	outcome := OutcomeUnchanged
	if changed {
		outcome = OutcomeChanged
		h.o.Log.Info("investigation run recorded", "ref", ref, "run_id", req.RunID, "status", req.Status, "actor", a.Name, "actor_class", a.Class, "via", a.Via)
	}
	h.o.Metrics.investigation.WithLabelValues(endpointRun, outcome).Inc()
	writeJSON(w, http.StatusOK, RunResponse{Run: run, Changed: changed})
}

func (h *Handler) finding(w http.ResponseWriter, r *http.Request) {
	a, ok := h.investigationWriter(w, r, endpointFinding)
	if !ok {
		return
	}
	var req FindingRequest
	ref, ok := h.investigationBody(w, r, endpointFinding, &req)
	if !ok {
		return
	}
	if field, msg := req.check(ref, a.Class == auth.ClassLLM); field != "" {
		h.refuse(w, endpointFinding, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	f, created, err := h.o.Store.AddFinding(r.Context(), incident.NewFinding{Ref: ref, RunID: req.RunID, Kind: req.Kind, Text: req.Text, Evidence: req.Evidence, Actor: a})
	if h.storeFailed(w, endpointFinding, a, ref, err) {
		return
	}
	if !created {
		h.o.Metrics.investigation.WithLabelValues(endpointFinding, OutcomeUnchanged).Inc()
		writeJSON(w, http.StatusOK, FindingResponse{Finding: f})
		return
	}
	h.o.Log.Info("finding added", "ref", ref, "run_id", req.RunID, "kind", req.Kind, "actor", a.Name, "actor_class", a.Class, "via", a.Via)
	h.o.Metrics.investigation.WithLabelValues(endpointFinding, OutcomeCreated).Inc()
	writeJSON(w, http.StatusCreated, FindingResponse{Finding: f})
}

func (h *Handler) recommendation(w http.ResponseWriter, r *http.Request) {
	a, ok := h.investigationWriter(w, r, endpointRecommendation)
	if !ok {
		return
	}
	var req RecommendationRequest
	ref, ok := h.investigationBody(w, r, endpointRecommendation, &req)
	if !ok {
		return
	}
	if field, msg := req.check(ref); field != "" {
		h.refuse(w, endpointRecommendation, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	c, err := h.o.Store.AddRecommendation(r.Context(), incident.NewRecommendation{Ref: ref, RunID: req.RunID, State: req.State,
		DuplicateOf: req.DuplicateOf, Rationale: req.Rationale, Confidence: req.Confidence, Actor: a})
	if h.storeFailed(w, endpointRecommendation, a, ref, err) {
		return
	}
	h.o.Log.Info("recommendation recorded", "ref", ref, "run_id", req.RunID, "state", req.State, "confidence", req.Confidence,
		"actor", a.Name, "actor_class", a.Class, "via", a.Via)
	h.o.Metrics.investigation.WithLabelValues(endpointRecommendation, OutcomeCreated).Inc()
	writeJSON(w, http.StatusCreated, RecommendationResponse{Recommendation: c})
}

func checkRunID(id string, required bool) (string, string) {
	switch {
	case id == "" && required:
		return "run_id", "is required"
	case id != "" && !incident.RunIDRE.MatchString(id):
		return "run_id", "must be 1 to 63 of a-z 0-9 - starting and ending with a letter or digit"
	}
	return "", ""
}

// checkText refuses empty, overlong or unclean text; one-line text also refuses line breaks.
func checkText(field, v string, max int, multiline bool) (string, string) {
	switch {
	case v == "":
		return field, "is required"
	case utf8.RuneCountInString(v) > max:
		return field, "must be at most " + strconv.Itoa(max) + " characters"
	case !cleanText(v):
		return field, "must not contain control or invisible characters"
	case !multiline && strings.ContainsAny(v, "\n"):
		return field, "must be a single line"
	}
	return "", ""
}

func (req *RunRequest) check() (string, string) {
	req.RunID, req.Status, req.Error = strings.TrimSpace(req.RunID), strings.TrimSpace(req.Status), strings.TrimSpace(req.Error)
	if field, msg := checkRunID(req.RunID, true); field != "" {
		return field, msg
	}
	switch {
	case !slices.Contains(incident.RunStatuses, req.Status):
		return "status", "must be one of " + strings.Join(incident.RunStatuses, ", ")
	case req.Status == incident.RunFailed:
		return checkText("error", req.Error, MaxRunError, true)
	case req.Error != "":
		return "error", "is only allowed with status failed"
	}
	return "", ""
}

func (req *FindingRequest) check(ref string, needRun bool) (string, string) {
	req.RunID, req.Kind, req.Text = strings.TrimSpace(req.RunID), strings.TrimSpace(req.Kind), strings.TrimSpace(req.Text)
	if field, msg := checkRunID(req.RunID, needRun); field != "" {
		return field, msg
	}
	if !slices.Contains(incident.FindingKinds, req.Kind) {
		return "kind", "must be one of " + strings.Join(incident.FindingKinds, ", ")
	}
	if field, msg := checkText("text", req.Text, MaxFindingText, true); field != "" {
		return field, msg
	}
	if len(req.Evidence) > MaxEvidence {
		return "evidence", "must have at most " + strconv.Itoa(MaxEvidence) + " items"
	}
	for i := range req.Evidence {
		e := &req.Evidence[i]
		e.Type, e.Ref = strings.TrimSpace(e.Type), strings.TrimSpace(e.Ref)
		field := "evidence[" + strconv.Itoa(i) + "]"
		if !slices.Contains(incident.EvidenceTypes, e.Type) {
			return field + ".type", "must be one of " + strings.Join(incident.EvidenceTypes, ", ")
		}
		if f, msg := checkText(field+".ref", e.Ref, MaxEvidenceRef, false); f != "" {
			return f, msg
		}
		switch e.Type {
		case "incident":
			if !incident.RefRE.MatchString(e.Ref) || e.Ref == ref {
				return field + ".ref", "must be another incident's ref"
			}
		case "link":
			if u, err := url.Parse(e.Ref); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
				return field + ".ref", "must be an http or https URL with no credentials"
			}
		}
	}
	return "", ""
}

func (req *RecommendationRequest) check(ref string) (string, string) {
	req.RunID, req.State, req.DuplicateOf = strings.TrimSpace(req.RunID), strings.TrimSpace(req.State), strings.TrimSpace(req.DuplicateOf)
	req.Rationale, req.Confidence = strings.TrimSpace(req.Rationale), strings.TrimSpace(req.Confidence)
	if field, msg := checkRunID(req.RunID, true); field != "" {
		return field, msg
	}
	switch {
	case !slices.Contains(incident.RecommendableStates, req.State):
		return "state", "must be one of " + strings.Join(incident.RecommendableStates, ", ")
	case req.State == incident.TriageDuplicate && req.DuplicateOf == "":
		return "duplicate_of", "is required for duplicate"
	case req.State != incident.TriageDuplicate && req.DuplicateOf != "":
		return "duplicate_of", "is only allowed with state duplicate"
	case req.DuplicateOf != "" && (!incident.RefRE.MatchString(req.DuplicateOf) || req.DuplicateOf == ref):
		return "duplicate_of", "must be another incident's ref"
	case !slices.Contains(incident.Confidences, req.Confidence):
		return "confidence", "must be one of " + strings.Join(incident.Confidences, ", ")
	}
	return checkText("rationale", req.Rationale, MaxRationale, true)
}
