package recaptcha_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(recaptcha.Version != "")
	// Output: true
}
