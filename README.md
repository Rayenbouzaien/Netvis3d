[![CI](https://github.com/Rayenbouzaien/Netvis3d/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Rayenbouzaien/Netvis3d/actions/workflows/ci.yml) [![Security](https://github.com/Rayenbouzaien/Netvis3d/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Rayenbouzaien/Netvis3d/actions/workflows/security.yml)

# NetVis3D

NetVis3D is a Python-based network traffic analysis and visualization project. It captures authorized TCP traffic, dissects supported HTTP/JSON-RPC payloads, reassembles TCP streams, and exposes a local FastAPI/WebSocket dashboard.

## Project documentation

The full feature guide, setup instructions, API reference, architecture, and troubleshooting documentation live in [netvis3d_improved/README.md](netvis3d_improved/README.md).

## Quick start

```bash
git clone https://github.com/Rayenbouzaien/Netvis3d.git
cd Netvis3d/netvis3d_improved
python start.py
```

Python 3.11 or newer is required. Live packet capture may require Npcap on Windows or elevated capture permissions on Linux/macOS. Use demo replay to explore the dashboard without capturing live traffic.

## Tests

```bash
python -m pip install -r requirements.txt
python -m pytest tests/ -v
```

The launcher and CI run the complete test suite. A passing test run is not a substitute for testing live packet capture on the target operating system.

## CI and repository protection

Pull requests targeting `main` must pass the required GitHub Actions checks before they can be merged. The active `main-ci-protection` ruleset also blocks branch deletion and force pushes, requires the branch to be up to date, and enforces CodeQL/code-quality findings at the configured thresholds.

Required checks:

- `Python 3.11 / ubuntu-latest`
- `Python 3.11 / windows-latest`
- `Python 3.14 / ubuntu-latest`
- `Python 3.14 / windows-latest`
- `Python dependency audit`
- `CodeQL analysis`

CI runs the complete pytest suite on Ubuntu and Windows with Python 3.11 and 3.14. Security automation runs `pip-audit` against declared dependencies and CodeQL analysis. Dependabot checks pip dependencies and GitHub Actions weekly. See the [CI workflow](.github/workflows/ci.yml), [Security workflow](.github/workflows/security.yml), and [Dependabot configuration](.github/dependabot.yml).

Before opening a pull request, run the local suite from `netvis3d_improved`:

```bash
python -m pip install -r requirements.txt
python -m pytest tests/ -v
```

## Security

- Unauthenticated operation is restricted to loopback addresses.
- Non-loopback binds require an API token of at least 32 characters.
- Capture only traffic you are authorized to inspect; packet payloads can contain credentials and personal data.
- Do not expose the API publicly without TLS/WSS, network restrictions, and a reviewed authentication/deployment design.
- API clients authenticate with the `X-API-Key` header. The browser dashboard exchanges the token for a 10-minute `HttpOnly`, `SameSite=Strict` session cookie; WebSocket connections use that cookie. Reusable tokens are not accepted in URL query strings.

## License

NetVis3D is released under the [MIT License](LICENSE). It is provided for educational and research purposes. The license permits use, modification, and redistribution, including in other contexts; it does not impose an educational-use-only restriction.

The software is provided "as is", without warranty of any kind. The license includes a limitation of liability to the extent permitted by applicable law. Users are responsible for ensuring that their use of the software complies with applicable laws and that they have authorization to capture or inspect network traffic.
