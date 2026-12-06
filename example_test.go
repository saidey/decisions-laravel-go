package decisions_test

import (
	"fmt"

	"github.com/saidey/decisions-laravel-go/redact"
)

func Example_redaction() {
	fmt.Println(redact.Error("password=secret"))
	// Output: [REDACTED]
}
