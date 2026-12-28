# Elyvienne Python SDK (`elyvienne`)

Python SDK, in-memory `.py.enc` import hook, and FastAPI/Django middleware backed by the audited Rust `elyvienne-ffi` engine.

## Quickstart

### 1. Decrypt Encrypted Assets in Memory

```python
from elyvienne import ElyvienneClient

with ElyvienneClient(
    core_url="https://core.example.com:8443",
    client_id="client_123",
    agent_signing_key_hex="...",
    core_public_key_hex="...",
    enable_sse_revocation=True,
) as client:
    html = client.decrypt_file("/var/www/enc/index.html.enc", expected_resource_id="/index.html")
```

### 2. In-Memory `.py.enc` Import Hook (Django / FastAPI / Flask)

```python
from elyvienne import ElyvienneClient, install_import_hook

client = ElyvienneClient(...)
install_import_hook(client, "/var/www/app_enc")

import my_protected_module  # Loaded & decrypted strictly in RAM, zero .py or .pyc on disk
```

### 3. FastAPI / Starlette ASGI Middleware

```python
from fastapi import FastAPI
from elyvienne import ElyvienneClient, ElyvienneASGIMiddleware

app = FastAPI()
client = ElyvienneClient(...)
app.add_middleware(ElyvienneASGIMiddleware, client=client, storage_root="/var/www/enc")
```
