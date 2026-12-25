# SENTINEL: User Journey

All dialogue below is illustrative. It is not output from a real assessment.

## 1. Discover and install
```
pipx install sentinel-sec        # proposed name, availability not yet checked
sentinel setup                   # creates signing key with a passphrase, checks containers
sentinel doctor                  # shows each tool: present, version, verified
claude mcp add sentinel -- sentinel mcp
```
`setup` asks before downloading any third-party tool.

## 2. First conversation
> **You:** Check my website for vulnerabilities.
>
> **Agent:** I can do that with SENTINEL. What is the URL, and do you own it or have written permission to test it?
>
> **You:** http://localhost:3000, it's mine.
>
> **Agent:** I've prepared a draft. Authorization has to come from you directly, so please run `sentinel approve A-7f3k` in your own terminal. It shows exactly what will be tested and what I will be able to see.

## 3. Authorize
```
$ sentinel approve A-7f3k
Target      http://localhost:3000  -> 127.0.0.1 (loopback)
Profile     safe_active
Limits      5 req/s, 2 concurrent, 2000 total
Excluded    /logout, /api/payments/*
What may the AI agent see?
  [1] local_only (default)  [2] metadata_only  [3] source_assisted
> 3
This sends file paths, routes and redacted code excerpts to your agent's provider.
Type SHARE SOURCE to confirm: SHARE SOURCE
I own this application or have permission to test it.
Passphrase: ********
Scope signed. Valid for 24 hours.
```
Non-loopback targets, public or private, also need a token at `/.well-known/sentinel-verify.txt` or in a DNS TXT record. Private targets show the exact addresses being authorized.

For a repository-only audit the same screen lists the path instead of a target.

## 4. Discover, then approve checks
> **Agent:** Discovery finished. I found a login form and 14 API routes. To test whether one user can read another's data, I need two test accounts you created, with fake data.

```
$ sentinel accounts add A-7f3k        # credentials and owned record ids, typed here only
$ sentinel approve A-7f3k
Check C-0012  authorization
  GET /api/orders/{id}   ids: 101 (acct_a), 202 (acct_b)
  side effect: controlled_state_change (endpoint behaviour unknown)
  Is this endpoint read-only? [y/N] y  -> read_only_verification
  max requests 8, expires in 60 minutes
Passphrase: ********
```
Login needs its own approval, because it creates sessions and can trigger lockouts.

## 5. Monitor
> **You:** How far along is it?
>
> **Agent:** 9 of 14 planned checks are done, 1 is running (object-level authorization), 4 are pending.

Counts come from the engine. No invented percentages.

## 6. Review and understand
This example assumes `source_assisted`.
> **Agent:** One confirmed issue: test user B could read an order belonging to test user A at `GET /api/orders/{id}`. Want the evidence or the fix?

In `metadata_only` the agent can say that a high-severity object-level authorization issue is confirmed, but not where. In `local_only` it says to run `sentinel show A-7f3k`.

Simple level: "Anyone logged in can see other people's orders by changing a number."
Technical level: BOLA, API1:2023, A01:2025, CWE-639, CVSS 4.0 vector, redacted requests and responses.

## 7. Fix and retest
The agent may propose a diff; SENTINEL never writes to the project.
> **You:** I fixed it, retest.
>
> **Agent:** The original assessment is closed, so this is a new verification run. Please sign it with `sentinel approve A-8q1z`.
>
> *(after signing and the run)*
>
> **Agent:** Fixed. User B is now refused, and user A can still read their own order.

## 8. Export
> **You:** Give me a report.

Markdown and JSON in the assessment folder, including what was not tested.

## 9. When things go wrong
| Situation | Result |
|---|---|
| Containers unavailable | Live testing and sandboxed scanners unavailable; `sentinel doctor` explains |
| Many 5xx or slow target | `paused` (circuit breaker); operator runs `sentinel resume` |
| Engine crashed mid-run | `interrupted`, then `paused` after reconciliation; operator resumes |
| Authorization expired | Cannot resume; `sentinel finish` for a partial report, then start a new assessment |
| Agent closed mid-run | Job continues; a new chat lists it by id |
| Panic | `sentinel stop --all`; final, stopped runs do not resume |

## 10. Onboarding rule
The first reply explains what SENTINEL does, the modes, authorization, needed input and outputs in under ten lines. Options appear only when relevant.

## 11. Without any AI
```
sentinel init --repo ./shop && sentinel approve A-9m2p
sentinel audit A-9m2p && sentinel show A-9m2p && sentinel report A-9m2p
```
