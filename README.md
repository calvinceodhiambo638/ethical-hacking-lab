# Ethical Hacking Lab

A focused, defensive reconnaissance tool for systems you are authorized to test. It performs only:

- Host reachability and TCP connection checks
- HTTP and HTTPS security-header auditing
- TLS certificate inspection
- JSON or terminal reporting

By design, targets are restricted to loopback addresses and RFC1918 private networks.

The public Render deployment is a static project showcase only; the scanner runs locally and is not exposed as a network service.

Live showcase: https://ethical-hacking-lab-showcase.onrender.com

## Run

```powershell
python src/main.py scan localhost --ports 22,80,443,8080
python src/main.py audit https://127.0.0.1:8443
python src/main.py all 192.168.1.10 --ports 80,443,8080 --json report.json
```

## Test

```powershell
python -m unittest discover -s tests -v
```

## Safety

Run this project only in an isolated lab or against systems you own or are explicitly authorized to assess. It does not exploit vulnerabilities or perform intrusive enumeration.

This is a local command-line utility, not a hosted scanner. Never expose a network-scanning service to the public internet. The repository includes automated tests through GitHub Actions; after publishing, check the Actions tab for test results.

## Static showcase

The `site/` directory contains the read-only project page. Render publishes it using the root `render.yaml`; the static site does not execute the scanner.
