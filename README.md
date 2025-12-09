<p align="center">
  <img src="docs/logo.png" alt="Chainbreaker logo" width="180">
</p>

# Chainbreaker

FastAPI service that streams real-time updates from multiple package registries (npm, PyPI, Go modules, Maven Central, crates.io) with integrated YARA malware scanning. Built with clean architecture, full type safety, and production-ready patterns.

## Features

- **Multi-Registry Support** - Monitor 5 major package ecosystems with normalized change events
- **Real-Time Streaming** - WebSocket broadcasting and webhook delivery with registry filtering
- **Malware Scanning** - YARA-based security analysis with customizable rules and auto-scan pipeline
- **Clean Architecture** - PEP 8 compliant, fully typed Python with proper separation of concerns
- **Production Ready** - Comprehensive logging, error handling, and validated configuration

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Configure environment (optional)
cp .env.example .env

# Run the service
python main.py
```

API documentation available at `http://localhost:8000/docs`

### YARA Setup (Optional)

For malware scanning capabilities:

```bash
# macOS
brew install yara && pip install yara-python

# Ubuntu/Debian
sudo apt-get install yara && pip install yara-python
```

## API Endpoints

**Health & Status**
- `GET /` - Service information
- `GET /health` - Health check
- `GET /status` - Registry metrics and polling state

**Real-Time Updates**
- `WS /ws` - WebSocket connection for live package changes

**Webhooks**
- `POST /webhook/subscribe` - Register webhook with optional registry filter
- `POST /webhook/unsubscribe` - Remove webhook subscription
- `GET /webhook/list` - List active webhooks

**Package Scanning**
- `POST /scan/package` - Scan a package for malware
- `GET /scan/{scan_id}` - Get scan results
- `GET /scan/recent` - List recent scans
- `POST /scan/reload-rules` - Reload YARA rules

## Usage Examples

### WebSocket Monitoring

```python
import asyncio
import websockets
import json

async def monitor():
    async with websockets.connect("ws://localhost:8000/ws") as ws:
        async for message in ws:
            data = json.loads(message)
            print(f"New: {data['package_name']}@{data['version']}")

asyncio.run(monitor())
```

### Webhook Integration

```python
from fastapi import FastAPI, Request

app = FastAPI()

@app.post("/webhook")
async def webhook(request: Request):
    change = await request.json()
    # Process package change
    return {"status": "received"}
```

Subscribe your endpoint:

```bash
curl -X POST http://localhost:8000/webhook/subscribe \
  -H "Content-Type: application/json" \
  -d '{"url": "https://your-server.com/webhook", "registries": ["npm", "pypi"]}'
```

### Package Scanning

```bash
curl -X POST http://localhost:8000/scan/package \
  -H "Content-Type: application/json" \
  -d '{
    "registry": "npm",
    "package_name": "lodash",
    "version": "4.17.21"
  }'
```

## Configuration

Configure via `.env` file:

```bash
# Enabled Registries
ENABLED_REGISTRIES=npm,pypi,go,maven,cargo

# Polling Intervals (seconds)
NPM_POLLING_INTERVAL=5
PYPI_POLLING_INTERVAL=30
GO_POLLING_INTERVAL=60
MAVEN_POLLING_INTERVAL=120
CARGO_POLLING_INTERVAL=60

# Scanning
ENABLE_YARA_SCANNING=true
ENABLE_AUTO_SCAN=false
AUTO_SCAN_REGISTRIES=npm,pypi
MAX_SCAN_SIZE_MB=10

# Downloads
MAX_DOWNLOAD_SIZE_MB=100
CLEANUP_DOWNLOADS=true
```

## Project Structure

```
src/
├── api/              # FastAPI application and routes
├── core/             # Configuration and logging
├── models/           # Domain models
├── schemas/          # API request/response schemas
└── services/         # Business logic
    ├── adapters/     # Registry adapters (npm, PyPI, Go, Maven, Cargo)
    ├── downloader.py # Secure package downloads
    ├── scanner.py    # YARA malware scanning
    └── polling.py    # Multi-registry orchestration
```

## Development

```bash
# Run with auto-reload
uvicorn src.api.app:create_app --factory --reload

# Format code
black src/ && isort src/

# Type checking
mypy src/
```

## License
MIT

<p align="center">
  <img src="docs/logo.png" alt="Chainbreaker footer logo" width="140">
</p>
