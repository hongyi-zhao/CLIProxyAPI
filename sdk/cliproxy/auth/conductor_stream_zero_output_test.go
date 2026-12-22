package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestCanceledStreamRetainsTypedZeroOutputOnly(t *testing.T) {
	zeroOutput := &Error{HTTPStatus: http.StatusBadGateway, Code: ErrorCodeTransientTransport}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"translated failure", zeroOutput, true},
		{"unclassified gateway error", &Error{HTTPStatus: http.StatusBadGateway}, false},
		{"transport failure without response", &Error{Code: ErrorCodeTransientTransport}, false},
		{"caller canceled", errors.Join(context.Canceled, zeroOutput), false},
		{"deadline", errors.Join(context.DeadlineExceeded, zeroOutput), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRecordCanceledUpstreamError("aistudio", tc.err); got != tc.want {
				t.Fatalf("record after cancellation = %t, want %t", got, tc.want)
			}
		})
	}
}
