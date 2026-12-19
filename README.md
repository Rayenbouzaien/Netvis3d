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

## Security

- Unauthenticated operation is restricted to loopback addresses.
- Non-loopback binds require an API token of at least 32 characters.
- Capture only traffic you are authorized to inspect; packet payloads can contain credentials and personal data.
- Do not expose the API publicly without TLS/WSS, network restrictions, and a reviewed authentication/deployment design.
- API clients authenticate with the `X-API-Key` header. The browser dashboard exchanges the token for a 10-minute `HttpOnly`, `SameSite=Strict` session cookie; WebSocket connections use that cookie. Reusable tokens are not accepted in URL query strings.

## License

No license is currently declared. Do not assume the project is MIT-licensed until a license file is added and ownership/permission is confirmed.
