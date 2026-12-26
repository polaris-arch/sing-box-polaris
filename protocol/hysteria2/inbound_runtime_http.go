package hysteria2

import (
	"net/http"

	"github.com/sagernet/sing-box/transport/runtimeingress"
)

func wrapHTTPHandler(r *runtimeingress.Binding, handler http.Handler) http.Handler {
	if handler == nil {
		handler = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		owned, release, err := r.EnterRuntimeIngress(request.Context())
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer release()
		handler.ServeHTTP(w, request.WithContext(owned))
	})
}
