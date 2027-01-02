package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/0DayMonxrch/warden/pkg/scan"
)

// maxBodySize leaves room for form fields and multipart framing around a 2 MB file.
const maxBodySize = maxFileSize + 64<<10

var errUnsupportedMedia = errors.New("unsupported content type")

// badRequestError is a malformed request, not a bad file.
type badRequestError struct{ msg string }

func (e *badRequestError) Error() string { return e.msg }

var scanTypes = map[string]string{ // form value -> file name used when pasting
	"":           "pasted file",
	"auto":       "pasted file",
	"dockerfile": "Dockerfile",
	"compose":    "docker-compose.yml",
	"kubernetes": "manifest.yaml",
}

// readScanInput reads an upload or a paste from multipart/form-data (the page's form) or
// application/json (API clients). The multipart body is read part by part into memory:
// Request.ParseMultipartForm would write large files to disk, and uploads are never stored (WS1).
func readScanInput(w http.ResponseWriter, r *http.Request) (scanInput, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize) // WS12
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case err == nil && mt == "application/json":
		return readJSONInput(r.Body)
	case err == nil && mt == "multipart/form-data" && params["boundary"] != "":
		return readMultipartInput(multipart.NewReader(r.Body, params["boundary"]))
	default:
		return scanInput{}, errUnsupportedMedia
	}
}

func readJSONInput(body io.Reader) (scanInput, error) {
	var req struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if tooLarge(err) {
			return scanInput{}, errTooLarge
		}
		return scanInput{}, &badRequestError{"The request body is not valid JSON with name, type and content."}
	}
	return newScanInput(req.Type, "", nil, req.Name, []byte(req.Content))
}

func readMultipartInput(mr *multipart.Reader) (scanInput, error) {
	var typ, fileName string
	var file, content []byte
	for parts := 0; ; parts++ {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil || parts == 3 {
			if tooLarge(err) {
				return scanInput{}, errTooLarge
			}
			return scanInput{}, &badRequestError{"The form could not be read."}
		}
		var limit int64 = maxFileSize
		if p.FormName() == "type" {
			limit = 32
		}
		data, err := io.ReadAll(io.LimitReader(p, limit+1))
		if err != nil {
			if tooLarge(err) {
				return scanInput{}, errTooLarge
			}
			return scanInput{}, &badRequestError{"The form could not be read."}
		}
		if int64(len(data)) > limit {
			return scanInput{}, errTooLarge
		}
		switch p.FormName() {
		case "type":
			typ = string(data)
		case "file":
			fileName, file = p.FileName(), data
		case "content":
			// Browsers send textarea line breaks as CRLF.
			content = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		default:
			return scanInput{}, &badRequestError{"The form has an unexpected field."}
		}
	}
	return newScanInput(typ, fileName, file, "", content)
}

// newScanInput checks the choice the user made: exactly one of a file or pasted text, and a
// known type. The file name is only shown back and used to guess the type, never as a path.
func newScanInput(typ, fileName string, file []byte, pasteName string, content []byte) (scanInput, error) {
	defaultName, ok := scanTypes[typ]
	if !ok {
		return scanInput{}, &inputError{"invalid_input", errors.New("choose a file type: auto, dockerfile, compose or kubernetes")}
	}
	switch {
	case len(file) > 0 && len(content) > 0:
		return scanInput{}, &inputError{"invalid_input", errors.New("upload a file or paste its contents, not both")}
	case len(file) > 0:
		return scanInput{Name: cleanName(fileName, defaultName), Type: typ, Data: file}, nil
	case len(content) > 0:
		if len(content) > maxFileSize {
			return scanInput{}, errTooLarge
		}
		return scanInput{Name: cleanName(pasteName, defaultName), Type: typ, Data: content, Pasted: true}, nil
	default:
		return scanInput{}, &inputError{"invalid_input", errors.New("upload a file or paste its contents")}
	}
}

func cleanName(name, fallback string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(r rune) rune {
		// Control characters, and format characters such as the right-to-left override,
		// which would make "evil\u202elmy.exe" display as "evilexe.yml".
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	if name == "." || name == "/" || name == "" {
		return fallback
	}
	if len(name) > 255 { // cut at a character boundary (audit F4)
		cut := 255
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = name[:cut]
	}
	return name
}

func tooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// scanStatus maps a scan error to its HTTP status, API code and a message for the user.
func scanStatus(err error) (status int, code, msg string, retryAfter time.Duration) {
	var rl *rateLimitedError
	var ie *inputError
	var br *badRequestError
	switch {
	case errors.Is(err, errBusy):
		return http.StatusServiceUnavailable, "busy", "Too many scans are running. Try again in a few seconds.", busyRetryAfter
	case errors.As(err, &rl):
		return http.StatusTooManyRequests, "rate_limited", "You can run 10 scans every 10 minutes. Try again later.", rl.retryAfter
	case errors.Is(err, errTooLarge):
		return http.StatusRequestEntityTooLarge, "too_large", "The file is larger than 2 MB.", 0
	case errors.Is(err, errUnsupportedMedia):
		return http.StatusUnsupportedMediaType, "unsupported_media_type", "Send multipart/form-data or application/json.", 0
	case errors.As(err, &br):
		return http.StatusBadRequest, "bad_request", br.msg, 0
	case errors.As(err, &ie):
		if ie.code == "unparseable" {
			return http.StatusUnprocessableEntity, ie.code, unparseableMessage(ie.err), 0
		}
		msg := ie.err.Error()
		return http.StatusUnprocessableEntity, ie.code, strings.ToUpper(msg[:1]) + msg[1:] + ".", 0
	case errors.Is(err, errScanTimeout):
		return http.StatusUnprocessableEntity, "scan_timeout", "The scan took longer than 20 seconds.", 0
	default:
		return http.StatusInternalServerError, "internal", "The scan failed.", 0
	}
}

// unparseableMessage says in plain words why a file was refused. Parser messages are written
// for the CLI (they name flags and YAML internals), so they are not shown here.
func unparseableMessage(err error) string {
	var pe *scan.ParseError
	switch {
	case errors.As(err, &pe) && pe.Type == rules.TargetDockerfile:
		return "This is not a valid Dockerfile. Every line must start with an instruction such as FROM or RUN, and FROM must come before the others except ARG."
	case errors.As(err, &pe) && pe.Type == rules.TargetCompose:
		return "This is not a valid Docker Compose file. Check that it is valid YAML with a top-level services section."
	case errors.As(err, &pe) && pe.Type == rules.TargetKubernetes:
		return "This is not a valid Kubernetes manifest. Check that it is valid YAML and that each object has apiVersion and kind."
	default: // scan.ErrUnknownType
		return "This does not look like a Dockerfile, Docker Compose file or Kubernetes manifest. If it is one, choose its file type and scan again."
	}
}

func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	if d > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(d.Seconds()))))
	}
}

// scanRequest runs one scan for the signed-in user: slot and rate limit first, then the body.
func (s *scanner) scanRequest(w http.ResponseWriter, r *http.Request) (*scanResult, scanInput, error) {
	u := userFrom(r.Context())
	release, err := s.acquire(u.UserID)
	if err != nil {
		return nil, scanInput{}, err
	}
	in, err := readScanInput(w, r)
	if err != nil {
		release()
		return nil, in, err
	}
	res, err := s.run(r.Context(), u.UserID, in, release)
	return res, in, err
}

// apiScan is POST /v1/scans. It returns the report as the CLI's JSON.
func (s *scanner) apiScan(w http.ResponseWriter, r *http.Request) {
	res, _, err := s.scanRequest(w, r)
	if err != nil {
		status, code, msg, retry := scanStatus(err)
		setRetryAfter(w, retry)
		writeError(w, status, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, res.Report)
}

type scanFormPage struct {
	Error, Type, Content string
}

type scanResultPage struct {
	Result *scanResult
}

func (s *scanner) form(p *pages) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.render(w, r, "scan.html", scanFormPage{})
	}
}

// submit is POST /scan, the page's form. Problems the user can fix show on the form; limits
// show as an error page.
func (s *scanner) submit(p *pages) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		res, in, err := s.scanRequest(w, r)
		if err == nil {
			res.Lines = newLines(in.Data, res.Report.Findings, false) // bounded by maxLines
			p.render(w, r, "scan-result.html", scanResultPage{Result: res})
			return
		}
		status, _, msg, retry := scanStatus(err)
		setRetryAfter(w, retry)
		switch status {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusInternalServerError:
			p.error(w, r, status, "Scan not started", msg)
		default:
			form := scanFormPage{Error: msg, Type: in.Type}
			if in.Pasted {
				form.Content = string(in.Data) // keep a paste so it can be fixed; uploads are not echoed
			}
			p.renderStatus(w, r, status, "scan.html", form)
		}
	}
}
