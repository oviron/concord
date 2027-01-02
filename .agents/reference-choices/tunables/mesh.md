## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `mesh::service::START_TIMEOUT` | 30 s | B | Analogue: mihomo `3f27ef39` bounds applying the node's preferences by context.WithTimeout 30 s (`adapter/outbound/tailscale.go:194`) and a dial's wait for the node only by the dial's own context (`:261-270`); Concord bounds that wait by the same 30 s as well. |
| `mesh::receipts::STOP_TIMEOUT` | 10 s | B | Analogue: sing-box bounds fatal service stop by `FatalStopTimeout` = 10 s (`824dbcf` `constant/timeout.go:18`, `cmd/sing-box/cmd_run.go:226`); Concord bounds per-directory node stop receipts and `Mesh::drained()` by the same 10 s. |
| `mesh::launch::SWAP_GRACE` | 5 s | B | Analogue: shared teardown deadline for a replaced Tailscale userspace stack to stop its driver and return exclusive `DirectRx` ownership before terminating the node for retry. sing-box bounds a service's close by `StopTimeout` = 5 s (`824dbcf` `constant/timeout.go:17`, `adapter/lifecycle.go:104`); same value. |
| `mesh::tailnet::env::OPEN_TIMEOUT` | 5 s | B | mihomo DefaultTCPTimeout = 5 * time.Second (`component/dialer/dialer.go:22`), for each address of a control or relay host and for a connection into the tailnet; same value. |
| `mesh::tailnet::env::PING_WAIT` | 5 s | B | sing-box's tailscale 1.106.3 `pingTimeoutDuration` (`wgengine/magicsock/magicsock.go:4365`), here for the echo that measures an exit node speaking WireGuard alone; same value. |
| `mesh::outbound::MAX_ADMITTED` | 16384 | B | Analogue: sing-tun 611d83b7 holds at most UDPNATMax UDP flows, by default 16384, and 4096 on iOS (`stack_go.go:110-115`, `udp_nat.go:115-120`); `tunnel::udp::MAX_FLOWS` takes 16384 everywhere, and so does this. Here the targets one Tailscale UDP session remembers. A full record turns nothing away: a target past it is let through and not remembered, so a later flow to it is judged as new once the device has joined an overlapping network. |
