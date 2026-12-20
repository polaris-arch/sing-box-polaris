# sing-openconnect source

Pinned module source from [polaris-arch/sing-openconnect](https://github.com/polaris-arch/sing-openconnect/tree/146d0e55c427074a200a36847cc3b42643952869)
(`v0.1.1-0.20261212192538-146d0e55c427`), retaining the Windows wrapper fix
already selected by Polaris. The original license, module metadata, and Go
source are retained. The module archive excludes upstream's separate interop test
module. Polaris maintains endpoint coverage in `test/openconnect_test.go`.

Remove this replacement when the selected upstream client retries with bounded
backoff by default even when an outage leaves the default route intact, while
retaining the Windows wrapper behavior, configured limits, and terminal
authentication errors.
