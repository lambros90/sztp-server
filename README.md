# sZTP Server -- RFC 8572 Reference Implementation

A standalone Secure Zero Touch Provisioning (sZTP) bootstrap server for IOS-XR devices, implementing the RESTCONF API defined in [RFC 8572](https://datatracker.ietf.org/doc/html/rfc8572).

> **Note:** This is a reference/lab implementation for testing and learning. For production deployments, use [Cisco Network Controller (CNC)](https://www.cisco.com/c/en/us/products/cloud-systems-management/crosswork-network-controller/index.html).

## What is sZTP?

Classic ZTP has no authentication -- any device can contact the server, and any server can push configuration. sZTP (RFC 8572) adds mutual TLS authentication using hardware-anchored certificates:

1. Device boots and receives the sZTP server URL via DHCP option 143
2. Device connects over HTTPS with mutual TLS (device presents its SUDI cert, server presents its TLS cert)
3. Server returns an Ownership Voucher (signed by Cisco MASA), Owner Certificate, and CMS-signed onboarding information
4. Device validates the trust chain and applies the configuration

## Supported Platforms

| Platform | TAm Chip | Cisco CA Chain |
|----------|----------|----------------|
| Cisco 8000 (all models) | Aikido | Root CA 2099 / HA SUDI CA |
| NCS 5700 | Aikido | Root CA 2099 / HA SUDI CA |
| NCS 540 | Aikido | Root CA 2099 / HA SUDI CA |
| NCS 5500 | ACT2 | Root CA 2048 / ACT2 SUDI CA |

Requires IOS-XR 7.3.1 or later with `ztp secure-mode enable`.

## Quick Start

### Prerequisites

- Python 3.10+
- OpenSSL (command-line tool)
- Device serial number (from shipping label)
- Cisco.com account for [masa.cisco.com](https://masa.cisco.com)

### 1. Clone and Install

```bash
git clone https://github.com/lambros90/sztp-server.git
cd sztp-server

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Generate Certificates

```bash
./scripts/gen-certs.sh 10.0.0.10
```

Replace `10.0.0.10` with your server's IP address. This creates:

| File | Purpose |
|------|---------|
| `certificates/owner/pdc.cert` | PDC -- upload to MASA |
| `certificates/owner/pdc.key` | PDC private key (guard carefully) |
| `certificates/owner/owner.cert` | Owner Certificate (signs onboarding data) |
| `certificates/owner/owner.key` | Owner Certificate private key |
| `certificates/tls/server.crt` | Server TLS certificate (with SAN) |
| `certificates/tls/server.key` | Server TLS private key |

### 3. Get Ownership Voucher from MASA

1. Go to [https://masa.cisco.com](https://masa.cisco.com)
2. Click **New Request**
3. Paste the contents of `certificates/owner/pdc.cert`
4. Enter the device serial number
5. Set OS Type to **IOS XR**
6. Download the `.vcj` file

```bash
mkdir -p vouchers
cp ~/Downloads/SERIAL123.vcj vouchers/
```

### 4. Download Cisco SUDI CA Chain

The server needs the Cisco CA chain to validate device SUDI certificates during mutual TLS.

**For Aikido TAm platforms (Cisco 8000, NCS 5700, NCS 540):**

```bash
mkdir -p certificates/cisco
curl -o certificates/cisco/cisco-root-ca-2099.pem \
  https://www.cisco.com/security/pki/certs/crca2099.pem
curl -o certificates/cisco/ha-sudi-ca.pem \
  https://www.cisco.com/security/pki/certs/hasudi.pem

cat certificates/cisco/cisco-root-ca-2099.pem \
    certificates/cisco/ha-sudi-ca.pem \
    > certificates/cisco/sudi-ca-chain.pem
```

**For ACT2 TAm platforms (NCS 5500):**

```bash
mkdir -p certificates/cisco
curl -o certificates/cisco/cisco-root-ca-2048.pem \
  https://www.cisco.com/security/pki/certs/crca2048.pem
curl -o certificates/cisco/act2-sudi-ca.pem \
  https://www.cisco.com/security/pki/certs/ACT2SUDICA.pem

cat certificates/cisco/cisco-root-ca-2048.pem \
    certificates/cisco/act2-sudi-ca.pem \
    > certificates/cisco/sudi-ca-chain.pem
```

### 5. Configure

```bash
cp config.yaml.example config.yaml
```

Edit `config.yaml` and update:
- `voucher.path` -- path to your `.vcj` file
- Server IP/port if different from defaults
- Certificate paths if you changed the defaults

### 6. Run

```bash
python3 app.py --port 7000
```

Verify the server is running:

```bash
curl -k https://10.0.0.10:7000/server-status
# Expected: OK
```

Test the bootstrap endpoint (will be rejected without a valid SUDI cert):

```bash
curl -k -X POST \
  -H "Content-Type: application/yang.data+json" \
  -d '{"hw-model":"8201","os-name":"exr","os-version":"25.1.1"}' \
  https://10.0.0.10:7000/restconf/operations/ietf-sztp-bootstrap-server:get-bootstrapping-data
# Expected: 403 Invalid Client certificate
```

### 7. Docker (Alternative)

```bash
# Generate certs and config first (steps 2-5 above)
docker compose up --build
```

## Project Structure

```
sztp-server/
|-- app.py                              # Flask application (RFC 8572 endpoints)
|-- config.yaml.example                 # Example configuration
|-- requirements.txt                    # Python dependencies
|-- Dockerfile
|-- docker-compose.yml
|-- scripts/
|   |-- gen-certs.sh                    # Certificate generation script
|-- sztp/                               # Core library
|   |-- config.py                       # YAML configuration loader
|   |-- model.py                        # RFC 8572 data models
|   |-- crypto.py                       # High-level crypto operations
|   |-- cms.py                          # OpenSSL CMS CLI wrapper
|   |-- db.py                           # In-memory state (hit counter, reports)
|   |-- util.py                         # Shell execution, AttrDict
|   |-- exceptions.py                   # Custom exceptions
|-- examples/
|   |-- onboarding-config-only.json     # Config-only onboarding
|   |-- onboarding-with-image.json      # Onboarding with OS image install
|   |-- day1-config.cfg                 # Sample IOS-XR Day-1 config
|-- certificates/                       # Generated certs (gitignored)
|   |-- owner/                          # PDC and Owner Certificate
|   |-- tls/                            # Server TLS certificate
|   |-- cisco/                          # Cisco SUDI CA chain
|-- vouchers/                           # Ownership Voucher files (gitignored)
|-- tests/
    |-- test_config.py                  # Configuration tests
```

## API Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/restconf/operations/ietf-sztp-bootstrap-server:get-bootstrapping-data` | Bootstrap endpoint (mutual TLS required) |
| POST | `/restconf/operations/ietf-sztp-bootstrap-server:report-progress` | Device progress reports |
| GET | `/server-status` | Health check |

## How It Works

```
Device                                  sZTP Server
  |                                        |
  |-- DHCP Discover ---------------------->|  (DHCP server returns IP + option 143)
  |                                        |
  |-- HTTPS POST (SUDI client cert) ----->|  get-bootstrapping-data
  |                                        |
  |                                        |-- Validate SUDI cert against Cisco CA
  |                                        |-- Load Ownership Voucher (.vcj)
  |                                        |-- CMS-sign onboarding info with Owner Cert
  |                                        |
  |<-- JSON: OV + OC + signed CIA --------|
  |                                        |
  |-- Validate OV (Cisco MASA signature)   |
  |-- Extract PDC from OV                  |
  |-- Validate OC chains to PDC            |
  |-- Validate CIA signature (OC)          |
  |-- Apply configuration                 |
  |                                        |
  |-- HTTPS POST ----------------------->|  report-progress
  |                                        |
```

## Command-Line Options

```
python3 app.py [OPTIONS]

  --host HOST          Listen address (default: from config.yaml)
  --port PORT          Listen port (default: from config.yaml)
  --config PATH        Path to config.yaml (default: config.yaml)
  --no-client-cert     Disable SUDI cert validation (testing only)
```

## References

- [RFC 8572 -- Secure Zero Touch Provisioning](https://datatracker.ietf.org/doc/html/rfc8572)
- [RFC 8366 -- Voucher Artifact](https://datatracker.ietf.org/doc/html/rfc8366)
- [Cisco MASA Portal](https://masa.cisco.com)
- [Cisco PKI Repository](https://www.cisco.com/security/pki/)

## License

This project is provided as a reference implementation for lab and testing purposes.
