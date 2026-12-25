# SENTINEL: Egress Security Model

Version 2. Owners: `core/policy/scope_validator.py` (decides), `core/egress/` (enforces).

**Status: the path and proxy hooks were proven in M0 with a network namespace. Docker and Podman are untested.**

## 1. Topology
```mermaid
flowchart LR
  subgraph SB[Sandbox with no network]
    R[Scanner or browser] --> F[In-sandbox forwarder]
  end
  F -->|mounted Unix socket, one per job| RL[Host relay]
  RL --> PX[Egress proxy]
  PX --> PD{Policy decision}
  PD -->|deny| AU[(Audit log)]
  PD -->|allow| DNS[Resolve and check addresses]
  DNS -->|connect to the checked IP| T[Target]
```
- Sandboxes get **no network interface** beyond their own loopback. There is nothing to leak through: no DNS, no UDP, no QUIC.
- The socket identifies the job, so each connection is judged against that job's ticket.
- The engine's own HTTP checks go through the same proxy.
- Repository scanners get no socket at all.
- The proxy exits if it loses the engine heartbeat (fail closed).

## 2. Request flow
```mermaid
flowchart TB
  A[Parse once, reject ambiguity] --> B[Origin in signed scope]
  B --> C[Path not excluded]
  C --> D[Classify side effect and match ticket]
  D --> E[Budget, rate, stop flag]
  E --> F[Resolve DNS]
  F --> G[Every address allowed]
  G --> H[Connect to that IP, verify peer]
  H --> I[Write intent, then send]
```
Any failing step denies the request with `SCOPE_VIOLATION`, `SIDE_EFFECT_BLOCKED`, `BUDGET_EXHAUSTED` or `STOPPED`.

## 3. URL and message rules
Rejected: userinfo in URLs, backslashes, encoded slashes or dot segments, double encoding, IPv4 in decimal, octal, hex or short form, IPv6 zone ids, mismatched URL authority, `Host` header or TLS SNI, method-override headers or parameters, ambiguous `Content-Length` and `Transfer-Encoding`, protocol upgrades including WebSocket (MVP), any request target inside a tunnel that carries its own authority. HTTP/2 is disabled in the MVP. Hostnames are IDNA-normalised and compared exactly. `HTTP_PROXY` and similar environment variables are ignored.

## 4. Address rules
| Destination | Rule |
|---|---|
| Public | Every resolved address must be globally routable |
| Private (RFC 1918, unique local, carrier-grade NAT) | Allowed only if each resolved address is one of the exact addresses in the signed scope, plus ownership proof |
| Loopback | Only the signed address **and port**, in a `local` scope |
| Cloud metadata (for example 169.254.169.254, fd00:ec2::254, 100.100.100.200) | Never, even if signed |
| Link-local, multicast, unspecified, broadcast | Never |
| SENTINEL's own ports and sockets | Never |

IPv4-mapped, NAT64 and 6to4 addresses are unpacked and the embedded address is checked too. No address ranges can be signed: each private host is listed. Links or addresses discovered in the target never enter the scope.

## 5. DNS rebinding and redirects
- The sandbox cannot resolve names. The proxy resolves, checks **all** answers, and connects to a checked IP while keeping the original `Host` and SNI.
- A private answer that differs from the signed set fails the request.
- The proxy must not open an upstream connection before the policy decision (mitmproxy `connection_strategy=lazy`, to be verified) and must not reuse a connection across origins.
- The proxy never follows redirects. The client's follow-up request is judged from the start, so an off-scope `Location` goes nowhere.

## 6. TLS
The proxy terminates TLS so it can see method and path, using a CA generated per job and trusted only inside that sandbox. It verifies the real target certificate. For local self-signed targets the operator pins the certificate fingerprint in the scope; verification is never just switched off. Consequence: sandboxed tools cannot assess the target's TLS setup. `testssl.sh` will later need a second mode, a byte relay pinned to signed IP and port with a connection budget and no HTTP inspection.

## 7. Engine service traffic
Updates of tools and vulnerability databases are made by a separate engine component with a fixed host allowlist, only on operator command. Sandboxes never use it. Scanner telemetry and auto-update are disabled.

## 8. Limits of this design
- The proxy runs on the host with host networking. A bug in it, or in our policy code, is not contained by the sandbox.
- A container escape defeats it.
- Third-party origins (CDNs, hosted Supabase or Firebase) are blocked, so some applications will be only partly testable. Use local emulators.
- A target behind a shared reverse proxy may route to services the operator did not intend. SENTINEL cannot see that.
- Native Windows is unsupported until an equivalent isolation is designed.

## 9. Tests and evidence
A hostile fixture with a rebinding DNS server, redirect chains, encoded and IPv6 address forms, and a canary listener that must receive **zero** connections. From inside each sandbox, attempts at direct TCP, UDP and DNS must fail. Each decision logs job, rule, verdict, method, origin, chosen IP and a path with query values removed.
