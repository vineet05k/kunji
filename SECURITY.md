# Security policy

## Report a fault

Email vineet05k@gmail.com with the subject "Security report". Do not open a public issue.

Please include the file, how to repeat the fault, and what someone could do with it. Please give us time to fix it
before you publish. There is no reward programme.

## What is supported

| Software | Version | Status |
| --- | --- | --- |
| pqc-gateway | 0.1 | Demonstration only. Not independently reviewed. Do not use it for live traffic |
| pqc_check.py | current | Looks only at public connections. Not a security audit |

## Known limits

- The gateway protects data between the visitor's browser and the gateway, not beyond it.
- The website certificate stays an ordinary one. It is not quantum-safe.
- The checker reads the website's own certificate, not the whole chain. Check the chain for P-256 keys separately.
- There has been no load test and no protection against denial-of-service attacks.
- The Windows and Mac programs have been built but not run by us.

## Testing websites

Check only websites you own or have written permission to check.
