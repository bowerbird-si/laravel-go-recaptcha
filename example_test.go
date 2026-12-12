package recaptcha_test

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// Example demonstrates verifying reCAPTCHA v2 and v3 tokens over one shared
// stdlib-only client. It compiles in CI and does not run on its own because it
// needs real reCAPTCHA keys and an HTTP listener.
func Example() {
	client, err := recaptcha.NewClient(
		recaptcha.WithHostnames("example.com"),
	)
	if err != nil {
		log.Fatal(err)
	}

	v2, err := client.V2(recaptcha.NewSecret(os.Getenv("NOCAPTCHA_SECRET")))
	if err != nil {
		log.Fatal(err)
	}
	v3, err := client.V3(recaptcha.NewSecret(os.Getenv("RECAPTCHAV3_SECRET")))
	if err != nil {
		log.Fatal(err)
	}

	widget, err := recaptcha.Display(os.Getenv("NOCAPTCHA_SITEKEY"),
		recaptcha.Attr{Name: "data-theme", Value: "light"})
	if err != nil {
		log.Fatal(err)
	}
	script, err := recaptcha.RenderJS()
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("GET /contact", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/contact">`, widget, script, `<button>Send</button></form>`)
	})
	http.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
		if _, err := v2.VerifyRequest(r); err != nil {
			http.Error(w, recaptcha.EnglishMessages().For(recaptcha.Codes(err)[0]), http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprintln(w, "Message received.")
	})
	http.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		token, err := recaptcha.ExtractRequestToken(r)
		if err != nil {
			http.Error(w, recaptcha.EnglishMessages().For(recaptcha.Codes(err)[0]), http.StatusUnprocessableEntity)
			return
		}
		if _, err := v3.Verify(r.Context(), token,
			recaptcha.ExpectAction("register"),
			recaptcha.MinScore(0.5),
		); err != nil {
			http.Error(w, recaptcha.EnglishMessages().For(recaptcha.Codes(err)[0]), http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprintln(w, "Registration received.")
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
