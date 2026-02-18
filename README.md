# https — Official Wyn Package

HTTPS/TLS server and client for Wyn. Wraps mbedTLS.

## Install

```bash
# Install mbedTLS first
brew install mbedtls          # macOS
apt install libmbedtls-dev    # Ubuntu/Debian

# Then install the package
wyn pkg install github.com/wynlang/https
```

## Usage

```wyn
// HTTPS Server
var server = Https_listen(443, "cert.pem", "key.pem")
while true {
    var req = Https_accept(server)
    Https_respond_json(req, 200, "{\"secure\": true}")
}

// HTTPS Client
var resp = Https_get("https://api.example.com/data")
```

## Note

For production, consider using a reverse proxy (nginx/caddy) for TLS termination and running your Wyn app on HTTP behind it.

## Test

```bash
wyn run tests/test_https.wyn
```
