<p><img src="assets/logo.svg" alt="Kunji" width="260"></p>

Kunji helps Indian organisations find the encryption that quantum computers could break, and plan its replacement.
On 4 December 2026, [CERT-In advised](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063)
organisations to list their encryption, plan the move and test hybrid methods such as X25519MLKEM768.

[Website](https://vineet05k.github.io/kunji/) | [Demo results](https://vineet05k.github.io/kunji/gateway.html) | [Sample report](https://vineet05k.github.io/kunji/sample-report.html) | [Report a security fault](SECURITY.md)

![The Kunji home page, showing one website connected through the quantum-safe gateway](assets/social.png)

> **Status:** Kunji is being set up. It is not a registered company yet and is not taking paid work. The gateway is
> version 0.1, a demonstration that has not been independently reviewed. Do not use it for live traffic.

## What is here

| Part | What it does | Folder |
| --- | --- | --- |
| Quantum-safe gateway | Sits in front of a website and offers visitors a quantum-safe connection | [`tools/pqc-gateway`](tools/pqc-gateway) |
| Website checker | Shows whether a website offers quantum-safe key exchange | [`tools/pqc_check.py`](tools/pqc_check.py) |
| Website | The Kunji site. Plain HTML, CSS and a little JavaScript. No build step, no cookies | this folder |

## How the gateway works

```mermaid
flowchart LR
  A[Modern browser] -->|X25519MLKEM768| G[Kunji gateway]
  B[Older browser] -->|X25519 or P-256| G
  G -->|ordinary TLS| W[Existing website, unchanged]
```

The gateway combines today's X25519 with ML-KEM-768, published by NIST as FIPS 203. The connection is designed to stay
safe as long as either one holds. The cryptography comes from Go's standard library. None of it was written for this project.

## Try it

You need Go 1.25 or later and Python 3.8 or later.

```sh
cd tools/pqc-gateway
go test ./...
go run . demo
```

In a second window, from the main folder:

```sh
python tools/pqc_check.py localhost:9443 localhost:8443
```

The checker asks you to confirm that you have permission, then reports:

```text
localhost:9443: Not yet ready  X25519, P-256 only
localhost:8443: Key exchange ready  X25519MLKEM768
```

## What it does not do

It does not stop hacking, stolen passwords or fake sites. It does not protect stored data or internal systems, and the
website certificate stays an ordinary one. See [SECURITY.md](SECURITY.md) for all known limits.

## More

- [Publishing and editing the website](docs/PUBLISHING.md)
- [Changelog](CHANGELOG.md)
- Contact: vineet05k@gmail.com

Kunji is a personal project of Vineet Kumar. It is not connected with or endorsed by any university or employer.

## Licence

No licence has been chosen yet, so all rights are reserved. The Hanken Grotesk font is under the SIL Open Font License
([licence text](assets/hanken-grotesk-LICENSE.txt)).
