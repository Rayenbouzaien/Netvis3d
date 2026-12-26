# NetVis3D — Network Traffic Visualization Engine

A powerful, real-time network packet analysis and visualization platform with an interactive 3D dashboard, protocol dissection engine, and JSON-RPC support.

![Status](https://img.shields.io/badge/status-active%20development-blue)
![Python](https://img.shields.io/badge/python-3.11%E2%80%933.14-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## 🎯 Features

- **Real-Time Packet Capture**: Raw TCP packet sniffing with Scapy and Npcap
- **Protocol Dissection**: Parsing for supported HTTP messages and JSON-RPC payloads
- **Interactive 3D Dashboard**: WebGL-based network visualization with live frame streaming
- **TCP Payload Buffering**: Reassembles observed TCP payload chunks for supported application-message parsing
- **Demo Mode**: Built-in replay tool with 13 pre-recorded HTTP/JSON-RPC exchanges
- **RESTful API**: REST interface with header authentication and short-lived browser sessions
- **WebSocket Support**: Real-time frame streaming to connected clients
- **Cross-Platform**: Runs on Windows (Npcap), macOS, and Linux

## 📋 System Requirements

| Component | Version | Notes |
|-----------|---------|-------|
| Python | 3.11 - 3.14 | 3.14 requires pydantic ≥ 2.11.0 |
| pip | Latest | Dependency management |
| Npcap (Windows) | Latest | Raw packet capture driver |
| Node.js | Optional | For frontend build (not required for demo) |

## 🚀 Quick Start

### 1. Clone & Setup

```bash
git clone https://github.com/Rayenbouzaien/Netvis3d.git
cd Netvis3d/netvis3d_improved
```

### 2. Automated Installation & Launch

**Single command (recommended):**
```bash
python start.py
```

This will:
- ✅ Check Python version compatibility
- ✅ Create virtual environment
- ✅ Install dependencies from `requirements.txt`
- ✅ Run the complete pytest suite (including API tests)
- ✅ Start API server (http://127.0.0.1:8000)
- ✅ Start the API and its single managed packet-capture lifecycle
- ✅ Open dashboard in browser

**Skip tests for faster startup:**
```bash
python start.py --skip-tests
```

### 3. View Dashboard

Navigate to: **http://127.0.0.1:8000**

You should see:
- 📊 Real-time frame counter
- 📈 Protocol distribution chart (HTTP, JSON-RPC, etc.)
- 🎮 Interactive 3D visualization
- 📋 Network activity table

### 4. Populate Dashboard (Demo)

**Option A: Live Packet Capture**
- Run the launcher with the required capture permissions.
- Generate authorized network traffic (browse websites, API calls)
- Frames appear in dashboard in real-time

**Option B: Inject Demo Data**
```bash
.venv/Scripts/python.exe -m tools.replay --url http://localhost:8000
```
- Injects the bundled HTTP/JSON-RPC demo scenarios
- Useful for testing without live traffic

## 📚 API Reference

### Core Endpoints

#### `GET /api/frames`
Retrieve captured network frames.

**Query Parameters:**
| Parameter | Type | Example | Description |
|-----------|------|---------|-------------|
| `limit` | int | 100 | Max frames to return (default: 100, max: 1000) |
| `app_protocol` | str | "http" | Filter by protocol: `http`, `json_rpc`, `unknown` |
| `direction` | str | "request" | Filter by direction: `request`, `response` |

**Example:**
```bash
curl -H "X-API-Key: your-secret-token-here" http://localhost:8000/api/frames?app_protocol=http&limit=50
```

**Response:**
```json
[
  {
    "id": 1,
    "ts": 1716734400.123,
    "src": "192.168.1.10:51000",
    "dst": "192.168.1.1:80",
    "app": "http",
    "direction": "request",
    "method": "GET",
    "uri": "/api/users",
    "status": null,
    "color": "#4f7cff"
  },
  ...
]
```

#### `GET /api/frames/{frame_id}`
Get detailed information about a specific frame.

```bash
curl -H "X-API-Key: your-secret-token-here" http://localhost:8000/api/frames/1
```

#### `GET /api/stats`
Get network statistics and system status.

**Response:**
```json
{
  "total_frames": 150,
  "auth_enabled": false,
  "interfaces": [
    "\\Device\\NPF_{GUID}",
    "Ethernet"
  ],
  "protocols": {
    "http": 100,
    "json_rpc": 30,
    "unknown": 20
  }
}
```

#### `GET /api/interfaces`
List available network interfaces for capture.

#### `POST /api/inject`
Inject pre-formatted frames into the store (useful for testing/demo). Requests are limited to 256 KiB and validated against a strict top-level schema; unknown fields are rejected.

**Request Body:**
```json
{
  "id": 1,
  "ts": 1716734400.123,
  "src_ip": "192.168.1.10",
  "src_port": 51000,
  "dst_ip": "192.168.1.1",
  "dst_port": 80,
  "app_protocol": "http",
  "direction": "request",
  "http_request": {
    "method": "GET",
    "uri": "/api/users",
    "version": "HTTP/1.1",
    "headers": {"Host": "api.example.com"},
    "body": null
  }
}
```

### WebSocket Endpoint

#### `WS /ws`
Real-time frame streaming.

**Connection:**
```javascript
const ws = new WebSocket('ws://localhost:8000/ws');
ws.onmessage = (event) => {
  const frame = JSON.parse(event.data);
  console.log('New frame:', frame);
};
```

**Message Format:**
Same as `GET /api/frames` response (single frame object).

## 🏗️ Architecture

```
netvis3d_improved/
├── bridge/                      # API & WebSocket server
│   └── api_server.py           # FastAPI application
├── capture/                     # Packet capture engine
│   ├── sniffer.py              # Scapy-based packet sniffer
│   ├── pipeline.py             # Frame dissection pipeline
│   ├── tcp_reassembler.py      # TCP stream reassembly
│   ├── models.py               # Pydantic data models
│   └── dissectors/             # Protocol dissectors
│       ├── http_dissector.py   # HTTP parsing
│       └── json_dissector.py   # JSON-RPC parsing
├── visualization/               # Frontend assets
│   └── web/
│       └── public/
│           └── index.html      # Dashboard UI
├── tools/                       # Utility scripts
│   └── replay.py               # Demo frame injector
├── tests/                       # Automated test suite
│   ├── test_http_dissector.py
│   ├── test_json_dissector.py
│   ├── test_tcp_reassembler.py
│   ├── test_pipeline.py
│   ├── test_api.py
│   └── ...
├── config.py                    # Environment configuration (Pydantic)
├── start.py                     # Automated launcher
├── requirements.txt             # Python dependencies
├── .env                         # Configuration (gitignored)
└── README.md                    # This file
```

## ⚙️ Configuration

Edit `.env` file or set environment variables:

```env
# API Server
API_HOST=127.0.0.1
API_PORT=8000
API_TOKEN=                      # Blank is allowed only for loopback binds

# Packet Capture
CAPTURE_INTERFACE=              # Auto-detect if blank
CAPTURE_FILTER=tcp              # BPF filter (e.g., "tcp port 80")

# Logging
LOG_LEVEL=info                  # debug, info, warning, error
```

## 🧪 Testing

Run full test suite:
```bash
.venv/Scripts/pytest.exe tests/ -v
```

Run specific test module:
```bash
.venv/Scripts/pytest.exe tests/test_http_dissector.py -v
```

**Test Coverage:**
- ✅ HTTP/JSON-RPC dissection (30+ tests)
- ✅ TCP stream reassembly (11 tests)
- ✅ API endpoints (15+ tests)
- ✅ Integration tests (10+ tests)
- Run `pytest tests/ -v` to obtain the current pass/fail count. The repository does not publish a hard-coded test count.

## 🔧 Usage Examples

### Example 1: Capture HTTP Traffic

**Terminal 1 - Start server:**
```bash
python start.py --skip-tests
```

**Terminal 2 - Generate authorized traffic:**
```bash
curl http://www.example.com
```

**Result:** Dashboard shows HTTP GET/response frames in real-time.

### Example 2: Inject Test Data

```bash
.venv/Scripts/python.exe -m tools.replay --url http://localhost:8000
```

Injects 11 pre-recorded exchanges:
- 6 HTTP requests/responses (GET, POST, DELETE)
- 4 JSON-RPC calls
- 3 Error responses (404, 500)

### Example 3: Query API Programmatically

```python
import requests

# Get latest 10 HTTP frames
response = requests.get(
    'http://localhost:8000/api/frames',
    params={'limit': 10, 'app_protocol': 'http'}
)

for frame in response.json():
    print(f"{frame['src']} → {frame['dst']}: {frame['method']} {frame['uri']}")
```


## Windows/Npcap runtime acceptance

The automated GitHub Actions matrix verifies the Python test suite on Windows and Ubuntu, but it does not prove that Npcap is installed or that live capture works on a real Windows host. Run the dedicated acceptance harness on the target Windows machine.

1. Install Npcap from its official installer and select the compatibility option for WinPcap API if the environment requires it.
2. Open **PowerShell as Administrator** in `netvis3d_improved`.
3. Install the project requirements into the project virtual environment if not already installed:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. Run the acceptance check:
   ```powershell
   .\.venv\Scripts\python.exe .\tools\validate_windows_runtime.py
   ```

The harness verifies the Npcap service and Scapy interface enumeration, starts one local Uvicorn process (the FastAPI lifespan owns the single managed sniffer), checks the dashboard and authenticated API, replays synthetic demo exchanges, verifies that frames appear through REST, and sends a graceful shutdown signal. It does not generate external traffic or save packet captures.

Evidence is written to:
- `logs/windows-runtime-validation.json` — machine-readable results, OS/Python details, interfaces, and pass/fail checks.
- `logs/windows-runtime-validation-server.log` — API, sniffer startup, and shutdown output.

A successful run must report `"status": "passed"` and pass all checks, including `single_managed_sniffer_start`, `demo_replay_to_rest`, and `graceful_api_and_capture_shutdown`. Attach both evidence files to Netvis3d issue #2 (redact any sensitive interface or environment information before publishing). The repository audit remains open until this target-host evidence is reviewed.

## Scope and limitations

NetVis3D is a focused traffic-inspection prototype, not a full TCP/IP analyzer or an intrusion-detection system.

- The application dissectors currently target supported HTTP and JSON/JSON-RPC payloads. HTTPS/TLS application content remains encrypted and is not decrypted by this project.
- The TCP reassembler buffers payload chunks in the order Scapy delivers them. It does **not** implement TCP sequence-number tracking, retransmission de-duplication, or out-of-order segment reconstruction. Loss, duplication, or reordering can therefore produce incomplete or incorrectly combined application messages.
- HTTP message-boundary handling is heuristic. Chunked transfer encoding, close-delimited responses, unusual framing, and protocol edge cases require additional validation before treating parsed output as authoritative.
- The default capture filter is limited to selected TCP ports. Change `CAPTURE_FILTER` deliberately when testing other services.
- Parsed payloads may contain sensitive data. This tool does not provide payload redaction or production-grade data-loss prevention.

Treat the dashboard as an aid for controlled lab analysis. Do not use its output as forensic evidence or as the sole basis for security decisions without independent packet-level verification.

## 🐛 Troubleshooting

### Issue: "Permission denied" or "Cannot open device"

**Windows:** Packet capture requires Administrator privileges.
```bash
# Run in Administrator PowerShell
python -m capture.sniffer
```

**Linux/macOS:** Use `sudo`:
```bash
sudo venv/bin/python -m capture.sniffer
```

### Issue: Dashboard shows 0 frames

**Solution 1 (Live capture):** Start sniffer in admin terminal and generate traffic
```bash
# Terminal 1 (Admin)
.venv/Scripts/python.exe -m capture.sniffer

# Terminal 2
curl http://www.example.com
```

**Solution 2 (Demo mode):** Inject demo frames
```bash
.venv/Scripts/python.exe -m tools.replay --url http://localhost:8000
```

### Issue: "Port 8000 already in use"

Find and kill process:
```bash
# Windows
netstat -ano | findstr :8000
taskkill /PID <PID> /F

# Linux/macOS
lsof -i :8000
kill -9 <PID>
```

Then restart: `python start.py`

### Issue: Python 3.14 with ImportError

Ensure `pydantic >= 2.11.0`:
```bash
.venv/Scripts/pip.exe install "pydantic>=2.11.0"
```

## 📊 Performance

Performance figures are not published until reproducible benchmark scripts, test environments, and measurement results are committed.

## 🔐 Security

### Authentication

Set a strong API token to enable authentication:

```env
API_TOKEN=<at-least-32-character-random-token>
```

- API clients send the token in the `X-API-Key` request header.
- The dashboard prompts for the token and exchanges it for a 10-minute, `HttpOnly`, `SameSite=Strict` browser-session cookie.
- WebSocket authentication uses that cookie. Reusable API tokens are not accepted in URL query strings.
- The demo replay tool reads `API_TOKEN` from the project `.env` and sends it as a request header.
- Non-loopback binds require a token of at least 32 characters. Use TLS/WSS and network restrictions for remote access; do not expose the development server directly to the public internet.

```bash
curl -H "X-API-Key: your-secret-token-here" http://localhost:8000/api/frames
```

### Packet-capture privacy

Capture only traffic you own or are explicitly authorized to inspect. Captured HTTP headers and bodies may contain credentials, session cookies, personal information, or application data. Use narrow capture filters, restrict access to the dashboard, and do not publish screenshots, logs, or captures containing sensitive traffic. Frames are held in a bounded in-memory store and are cleared when the API process restarts; this is not a redaction or data-loss-prevention control. Review applicable laws and organizational policies before capturing traffic.

### CORS

API server restricts cross-origin requests to configured host (default: `http://127.0.0.1:8000`).

## 📦 Dependencies

Core libraries:
- **FastAPI** 0.136.3 - REST API framework
- **Uvicorn** 0.48.0 - ASGI server
- **Scapy** 2.7.0 - Packet dissection
- **Pydantic** 2.13.4+ - Data validation
- **httpx** - Async HTTP client

Development:
- **pytest** 9.0.3 - Test framework
- **pytest-asyncio** 1.4.0 - Async test support

See `requirements.txt` for full list.

## 🚦 Launching from Start

**Minimal setup:**
```bash
python start.py --skip-tests --no-browser
```

**With auto-open browser:**
```bash
python start.py --skip-tests
```

**Full setup with all checks:**
```bash
python start.py
```

## 📄 License

No license file is currently published. The MIT badge/claim was removed because a license must not be asserted without the corresponding license text and confirmed ownership. Add a license only after the project owner confirms the intended terms.

## 🤝 Contributing

1. Create feature branch: `git checkout -b feature/my-feature`
2. Make changes and run tests: `pytest tests/ -v`
3. Commit: `git commit -m "Add feature"`
4. Push: `git push origin feature/my-feature`
5. Create pull request

## 📞 Support

For issues or questions:
1. Check [Troubleshooting](#-troubleshooting) section
2. Review [API Reference](#-api-reference)
3. Check test examples in `tests/` directory

## 🎓 Learning Resources

- **HTTP Dissection:** See `capture/dissectors/http_dissector.py`
- **JSON-RPC:** See `capture/dissectors/json_dissector.py`
- **TCP Reassembly:** See `capture/tcp_reassembler.py`
- **API Tests:** See `tests/test_api.py`

---

**Last Updated:** December 19, 2026  
**Version:** 1.0.0-stable
