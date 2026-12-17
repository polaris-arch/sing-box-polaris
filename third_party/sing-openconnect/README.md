# sing-openconnect source

Pinned module source from [polaris-arch/sing-openconnect](https://github.com/polaris-arch/sing-openconnect/tree/146d0e55c427074a200a36847cc3b42643952869)
(`v0.1.1-0.20261212192538-146d0e55c427`), retaining the Windows wrapper fix
already selected by Polaris. The original license, module metadata, and Go
source are retained. The module archive excludes upstream's separate interop test
module. Polaris maintains endpoint coverage in `test/openconnect_test.go`.

Remove this replacement when the selected upstream client can recover after a
network outage without consuming its reconnect limit while offline, while
retaining the Windows wrapper behavior and terminal authentication errors.
