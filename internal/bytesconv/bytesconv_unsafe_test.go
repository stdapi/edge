package bytesconv

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestString(t *testing.T) {
	assert.Equal(t, String([]byte("foo")), "foo")
}
