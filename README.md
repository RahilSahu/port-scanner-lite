# Port Scanner Lite
![tests](https://github.com/RahilSahu/port-scanner-lite/actions/workflows/tests.yml/badge.svg)

A small, careful TCP connect scanner written in Python, for checking
your own systems during lab work and authorised security assessments.

It answers two questions quickly: which of the common ports are open on
this host, and what does the service on each open port say it is.

For anything larger, use Nmap. This tool exists to be readable: the
whole scanner is one short file, and it is a good way to learn how
connect scanning and banner grabbing actually work.

## Features

- Built-in top ports list (25 common services), or your own list/range
- Concurrent connections with a bounded worker pool (max 200)
- Banner grabbing with short timeouts
- Notes on risky exposures (Telnet, open Redis or MongoDB, SMB, RDP, VNC)
- JSON output for scripting
- `--fail-on-risky` exits 1 when a risky service is open, so a CI job can gate on it
- Zero dependencies

## Installation

There is nothing to install. Clone the repository and run the script
with Python 3.9 or newer:

```bash
git clone https://github.com/RahilSahu/port-scanner-lite.git
cd port-scanner-lite
```

The tool uses only the Python standard library, so there are no
third-party packages to add and no virtual environment to manage.

## Usage

```bash
python3 port_scan.py 192.168.1.10
python3 port_scan.py scanme.example.com --ports 22,80,443,8000-8100
python3 port_scan.py 192.168.1.10 --json --no-banner
python3 port_scan.py 192.168.1.10 --fail-on-risky
```

Example output:

```text
OPEN     22/tcp  ssh  banner: SSH-2.0-OpenSSH_9.6
OPEN    443/tcp  https
OPEN   6379/tcp  redis
      Note: Redis is often deployed without authentication. Never expose it to untrusted networks.
```

## Requirements

Python 3.9 or newer. No packages to install.

## Tests

The tests spin up a local test server on 127.0.0.1, so they run fully
offline:

```bash
python3 -m unittest discover -s tests
```

## Responsible use

Only scan hosts you own or are explicitly authorised to test.
Unauthorised scanning can break the law and will get your network
blocked. This tool is intentionally modest in speed and scope.

## Options

```text
--ports LIST    ports to scan, for example 22,80,443 or a range such
                as 8000-8100
--top           scan the built-in top ports list (the default)
--workers N     maximum concurrent connections (default 50, the pool
                is capped at 200)
--timeout SECS  per-connection timeout in seconds
--no-banner     skip banner grabbing and report open ports only
--json          print the results as JSON
--fail-on-risky exit 1 if any open port is a risky service
                (Telnet, plain FTP, Redis, MongoDB, RDP, VNC, SMB),
                for use as a CI gate; exit 0 otherwise
```

## Output

Plain text by default: one OPEN line per open port with the service
name, any banner the service returned, and a note where the exposure
is risky, as in the example above. With `--json`, the results are
printed as a JSON object with the host, its IP address and one entry
per open port.

## Project structure

```text
port_scan.py                 the tool itself, one self-contained file
tests/test_port_scan.py      offline unit tests, run in CI on every push
CONTRIBUTING.md              how to propose a change
SECURITY.md                  how to report a security issue in this tool
LICENSE                      MIT license
```

## Development

The ground rules live in CONTRIBUTING.md: Python 3.9 or newer,
standard library only (pull requests must not add dependencies), all
tests passing, and new behaviour covered by new tests. The same test
command runs in GitHub Actions on every push and pull request through
`.github/workflows/tests.yml`, on Python 3.12. To report a security
issue in the tool itself, follow SECURITY.md instead of opening a
public issue.

## Author

Rahil Sahu, Penetration Tester and Application Security Engineer.

- GitHub: [@RahilSahu](https://github.com/RahilSahu)
- Portfolio: https://rahilsahu-portfolio.netlify.app

## License

MIT, see LICENSE.
