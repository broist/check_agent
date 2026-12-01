package awsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxResponseBody = 8 << 20

// APIError is an error response of an AWS JSON API.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("aws: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("aws: %s: %s", e.Code, e.Message)
}

// JSONClient calls one AWS service that speaks the JSON 1.1 protocol
// (POST / with an X-Amz-Target header).
type JSONClient struct {
	Service      string // signing name, e.g. "lightsail", "ce"
	Region       string // signing region
	TargetPrefix string // e.g. "Lightsail_20161128."
	Endpoint     string // full URL, e.g. https://lightsail.eu-north-1.amazonaws.com/
	Credentials  Credentials
	HTTPClient   *http.Client
	Now          func() time.Time
}

// Call sends one operation and decodes the JSON response into output.
func (c *JSONClient) Call(ctx context.Context, operation string, input, output any) error {
	if !c.Credentials.Valid() {
		return errors.New("aws: no credentials")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", c.TargetPrefix+operation)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	SignV4(req, body, c.Credentials, c.Service, c.Region, now())
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", c.Service, operation, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("%s %s: %w", c.Service, operation, err)
	}
	if resp.StatusCode != http.StatusOK {
		return decodeError(resp.StatusCode, data)
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("%s %s: decode: %w", c.Service, operation, err)
	}
	return nil
}

func decodeError(status int, data []byte) *APIError {
	var failure struct {
		Type    string `json:"__type"`
		Message string `json:"message"`
		Upper   string `json:"Message"`
	}
	_ = json.Unmarshal(data, &failure)
	apiErr := &APIError{Status: status, Message: failure.Message}
	if apiErr.Message == "" {
		apiErr.Message = failure.Upper
	}
	if index := strings.LastIndex(failure.Type, "#"); index >= 0 {
		apiErr.Code = failure.Type[index+1:]
	} else {
		apiErr.Code = failure.Type
	}
	if apiErr.Message == "" {
		apiErr.Message = http.StatusText(status)
	}
	return apiErr
}

// ErrorCode is the AWS error code of err ("AccessDeniedException", ...) or "".
func ErrorCode(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	return ""
}

// IsAccessDenied reports whether err is a permission or credential problem.
func IsAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	for _, marker := range []string{"AccessDenied", "UnrecognizedClient", "InvalidSignature", "NotAuthorized"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}
