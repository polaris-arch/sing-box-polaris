# sing-openvpn source

Pinned module source from [SagerNet/sing-openvpn](https://github.com/SagerNet/sing-openvpn/tree/d665e5f26dc0dfb910f3f557548012134e5be35c)
(`v0.1.1-0.20261212042432-d665e5f26dc0`). The original license, module metadata,
and Go source are retained. The module archive excludes upstream's separate
interop test module. Polaris maintains endpoint coverage in `test/openvpn_test.go`.

Remove this replacement when the selected upstream client's session restart can
interrupt network retry backoff and preserves explicit authentication delays.
