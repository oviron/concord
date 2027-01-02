# Project

Concord is a proxy core written from scratch in Rust; it is not a fork of mihomo, but reads the same configuration
and aims at the same behaviour. A host application controls it over a typed JSON-RPC 2.0 API described by
`schema/api.json`. Its main embedder is FlClash, which checks this repository out as `concord/` and builds it from
there. Toolchain: Rust as pinned in `rust-toolchain.toml`, edition 2024.

## Direction

- **Performance before size.** The release binary's size is a reference, not a ceiling; a reasoned increase is fine,
  and size never justifies a slower data path. Do not propose `panic = "abort"` or dropping QuickJS to save bytes.
- **Lean.** Obsolete compatibility and options with a tiny audience are not implemented; code with no effect is
  deleted; a setting that maps onto an existing mechanism is mapped, not rebuilt.
- **Modern.** Old protocols, ciphers and fingerprints are not replicated for their own sake. What is not supported is
  reported as a clear config warning.
- Fix a functional defect directly. Ask before a change with a trade-off or a visible side effect, with the evidence for
  both sides.

## Scope

Config keys, outbound types, transports and plugins are tiered T0, T1 and T2 by the design. T0 and T1 are implemented;
T2 is not: a node that asks for it is unavailable, and anything else is ignored and reported. The T2 outbound types,
networks and ss plugins are the `T2_*` lists in `crates/config/src/proxy/parse.rs`. Not everything mihomo has is in
scope. When a request and the tiering disagree, report the conflict instead of choosing.

What happens to a profile Concord cannot take as written is in `docs/compatibility.md` (How Unsupported Input Is
Handled).

A profile's `listeners`, `tunnels`, `ss-config`, `vmess-config` and `tuic-server` open with the global ports on
`engine.start` and close on `engine.stop`; `external-controller-tls`, `-unix`, `-pipe` and the like are never opened. The exception is `external-controller`: `concord-controller` serves the Clash API at the
profile's address when the core runs on its own, and at the address a host gives in `config.apply` or
`config.patch` when it is embedded; with neither, nothing opens.
`GEOIP` reads the mmdb, or `GeoIP.dat` under `geodata-mode: true`: profiles for routers name categories that only a
custom `GeoIP.dat` holds. A config reads one of the two, never both.
`docs/compatibility.md` lists what is left out, what is partial and the deliberate differences from mihomo; keep it
current when scope changes.

## Boundary With The Host

The API is Concord's own, not shaped after how Dart called FlClash's Go core, a mihomo fork, and holds what a host uses:
FlClash, the main host, or another. A method goes in with its first caller and out with its last.

| Owner | Owns |
|---|---|
| Concord `crates/proto` | Wire types, error kinds, the method registry (execution class, cancellation, streams, capabilities) and the generated schema |
| Concord `crates/api`, `rpc`, `message`, `ipc`, `ffi` | Typed methods over the engine; their dispatch; JSON-RPC sessions, cancellation and credit-based streams, which neither know the engine nor link it; the socket or pipe framing and token handshake; the C ABI that Android and Dart FFI share |
| Concord `crates/embed` | What every in-process binary does alike: the runtime, the core's assembly and its once-per-process start |
| Concord `bins/desktop`, `bins/android`, `bins/ios`, `bins/ohos` | The `concord` executable, the `libconcord.so` C libraries for Android and HarmonyOS and the `libconcord_ios.a` C library for iOS: argument parsing, signals, platform hooks |
| Concord `bins/flint` | The `concord-flint` executable, which speaks the protocol of the Flint desktop client over the engine itself, with no control API; see [embedding.md](embedding.md) |
| Concord engine | Engine state (`created → initialized → configured → running`, or `failed`) and the route counters; the Core is the source of truth for both |
| The FlClash host | What the user wants: whether the engine is to run, the settings, and making the config it is given. On the desktop also the Core's process: who starts it, who stops it, leases, session generations. `engine.start` and `engine.stop` are requests to the engine, not the user's intent |
| FlClash's Android service and VPN extensions | What only they hold: the TUN's descriptor, `protect`, the network under the tunnel and the memory left |
| FlClash build hooks | `plugins/setup/` and the `:core` Gradle module's `cargoCore` task run `cargo xtask dist` and package what it returns: `concord` as `FlClashCore` on desktop, `libconcord.so` beside FlClash's own JNI glue over its C ABI on Android; both set `CONCORD_PRODUCT_NAME` |
| FlClash `test/core/api/contract_test.dart` | Checks every Dart call and DTO against `schema/api.json` |

The Core keeps no record of intent. Latest-intent arbitration for start, stop and restart happens in the host before
it sends a request; a queued request the host supersedes is cancelled and never runs.

A host validates only what it can know itself. What only the Core can resolve (filters, provider contents,
runtime selections) is left to the Core, which must report the problem as an error or event, never crash on it; a
dial that would loop through its own `dialer-proxy`, for example, fails with `DialerLoop`.

Nothing in Concord is named after a host. The name end users see (the MITM CA's subject and the Android TUN device) is
`concord_common::PRODUCT_NAME`, read from `CONCORD_PRODUCT_NAME` at build time with `Concord` as the default; a host
sets it, and Concord's code, docs and file names stay neutral.

A protocol change regenerates `schema/` (`cargo xtask schema`) in the same commit and needs the matching FlClash
change; a behaviour a host relies on without the signature showing it belongs in `.agents/behaviour-checklist.md`.
