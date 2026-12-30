# pqc-gateway: quantum-safe connections for an existing website

The gateway sits in front of a website and offers visitors quantum-safe key exchange (X25519MLKEM768).
Visitors with older browsers still connect in the usual way. The website itself does not change.

**Version 0.1: for demonstrations and testing. Do not use it for a real customer until a security engineer has reviewed it.**

## Show the demo on a laptop

Install Go 1.25 or later, then run in this folder:

    go test ./...
    go run . demo

Open **before**, https://localhost:9443, and **after**, https://localhost:8443. The browser warns about the certificate
because it was made on your computer for the demo. Continue past the warning for these two addresses only.
To confirm with the checker: `python ../pqc_check.py localhost:9443 localhost:8443`

## Use it with a test website

1. Build the program with `go build -o pqc-gateway .`, copy `config.example.json` to `config.json`, and fill in the website address and certificate files.
2. Check it: `./pqc-gateway test -config config.json`
3. Start it: `./pqc-gateway run -config config.json`

| Setting | Meaning |
| --- | --- |
| listen | Address visitors connect to |
| website | The existing site. Use https unless it is on the same machine |
| certificate, private_key | Normal website certificate files. Renewed files are picked up within a minute |
| redirect_http, hostname | Optional: send plain http visitors to https |
| require_quantum_safe | `true` refuses older browsers. Leave `false` for public sites |
| status | Optional local page showing how many connections were quantum-safe |

The website receives `X-Quantum-Safe: yes` or `no` with every request. Trust it, and `X-Forwarded-For`, only if visitors
cannot reach the website except through the gateway.

## What it protects

It protects data on the way between the visitor's browser and the gateway from being recorded now and decrypted later.

It does **not** protect against hacking, stolen passwords, viruses, fake sites or denial-of-service attacks. It does not
protect stored data or make the certificate quantum-safe. The link from the gateway to the website is protected only by
the encryption that website already supports. Say "quantum-safe connections", never "quantum-proof" or "fully secure".

## Tests passed

Ten automated tests: new and old browsers, strict mode, forged headers, a 16 MB upload, live (WebSocket-style)
connections, 100 stalled visitors, a website that is down or has a bad certificate, certificate renewal, redirects and
bad settings. The demo was also checked in Chromium 159 on Linux. The Windows and Mac programs were built but not run.

## Before a real customer

- Independent code review and security test, plus a load test at the customer's traffic level
- A check of the source with Go's `govulncheck` tool (set up to run automatically on GitHub)
- Automatic start, central logs, alerts, a second gateway in case one fails, and a tested way to switch back
- Updates: rebuild and redeploy whenever Go publishes a security fix
- Protection against denial-of-service attacks in front of it
- A written agreement covering scope, support and liability

Cryptography comes from Go's standard library. None of it was written for this project.
