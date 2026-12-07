# RESQNET Runtime Configuration & Deployment Guide

This guide documents how to build, configure, start, and connect the **Android Application**, **Embedded HTTP Gateway**, and **React Command Dashboard**.

---

## 1. Security & Mode Separation

| Aspect | Debug Builds (`BuildConfig.DEBUG == true`) | Release / Production Builds (`BuildConfig.DEBUG == false`) |
|---|---|---|
| **Demo Key Provisioning** | Explicit opt-in **Enable Local Demo Keys (Debug Only)** + **Export / Import `RESQNET-DEMO-PROVISION-V1`** | **Disabled** — fails closed (`PRODUCTION_FAIL_CLOSED`) unless provisioned via `RESQNET-GWKEY-V1` signed by a production Trust Anchor |
| **Cleartext HTTP (`http://`)** | Permitted in debug `network_security_config.xml` and `HttpGatewayClient` for local Wi-Fi / hotspot LAN Gateways (`http://192.168.x.x:8080`) | Disallowed by default in `main/res/xml/network_security_config.xml` (`localhost`/`127.0.0.1` loopback exception only); `HttpGatewayClient` requires `https://` for non-loopback hosts |
| **Debug Key Fetch Endpoint** | `GET /api/v1/demo/gateway-key-bundle` enabled only when Gateway owner holds private key | Returns `404 Not Found` |
| **Dashboard Fallback** | Explicit **DEMO DATA** only when zero live API URL is configured | Never falls back to mock demo data when live API requests fail |

---

## 2. Android Application Build & Setup

### Build Debug & Test APKs

```powershell
cd D:\RESQNET\android\app
.\gradlew.bat :app:testDebugUnitTest --rerun-tasks
.\gradlew.bat :app:assembleDebug :app:assembleDebugAndroidTest
```

Generated APK: `D:\RESQNET\android\app\app\build\outputs\apk\debug\app-debug.apk`

### Install onto Connected Android Devices

```powershell
adb devices -l
adb -s <GATEWAY_SERIAL> install -r -d D:\RESQNET\android\app\app\build\outputs\apk\debug\app-debug.apk
adb -s <SENDER_SERIAL> install -r -d D:\RESQNET\android\app\app\src\... # same app-debug.apk
adb -s <SENDER_SERIAL> install -r -d D:\RESQNET\android\app\app\build\outputs\apk\debug\app-debug.apk
```

---

## 3. Starting the Embedded Android Gateway

On the designated **Gateway phone**:

1. Grant runtime BLE / Wi-Fi Direct / Location permissions from the **Mesh Network & Permissions** card if testing peer relay.
2. In **Security Trust & Gateway Bridge**:
   - In **Debug** builds, tap **Enable Local Demo Keys (Debug Only)** (and **Export / Share Gateway Key** to transfer the signed public `RESQNET-DEMO-PROVISION-V1` bundle to sender phones via Share/Copy/Paste or **Fetch from URL**).
   - Enable **Embedded Local Gateway HTTP** (default port `8080`, durable state saved to `filesDir/resqnet_gateway/gateway_state.json`, auto-restored on app restart).
   - Leave **Expose Gateway on Wi-Fi LAN** ON (`0.0.0.0:8080`) when connecting from another laptop or sender phone on the same Wi-Fi/hotspot; turn it OFF to restrict binding to `127.0.0.1:8080` only.
3. Read the displayed **Dashboard URL** (e.g. `http://192.168.1.24:8080`) or tap **Copy URL**.

### USB Loopback Alternative (`adb forward`)

If Wi-Fi client isolation blocks direct phone IP access on a public hotspot, tunnel port `8080` over USB from the laptop:

```powershell
adb -s <GATEWAY_SERIAL> forward tcp:8080 tcp:8080
```

Then connect the laptop dashboard and sender tests to `http://127.0.0.1:8080`.

---

## 4. Starting & Deploying the React Command Dashboard

### Local Development / LAN Access

```powershell
cd D:\RESQNET\dashboard
npm.cmd install
npm.cmd run dev
```

`vite.config.ts` binds `host: true` on port `5173` so another laptop on the same network can open `http://<dev-laptop-ip>:5173`.

Connect to the live Android Gateway using any of these methods (precedence order):

1. URL query parameter: `http://localhost:5173/?gateway=http://192.168.1.24:8080`
2. Topbar **Connect Gateway** input (validates `http://`/`https://` without embedded credentials and persists to `localStorage`)
3. Environment file `D:\RESQNET\dashboard\.env.local` (copied from `.env.example`):

```env
VITE_RESQNET_API_BASE_URL=http://192.168.1.24:8080
VITE_RESQNET_POLL_INTERVAL_MS=5000
```

### Production Build & Static Hosting

```powershell
cd D:\RESQNET\dashboard
# Set production HTTPS Gateway base URL (never put tokens/secrets in VITE_* variables)
$env:VITE_RESQNET_API_BASE_URL = "https://gateway.resqnet.example"
$env:VITE_RESQNET_POLL_INTERVAL_MS = "5000"
npm.cmd run lint
npm.cmd run test
npm.cmd run build
npm.cmd run preview
```

Production static assets are emitted to `D:\RESQNET\dashboard\dist\`.
Keep Gateway REST endpoints HTTPS-terminated behind your production reverse proxy with dispatcher authentication when deploying outside a trusted local LAN/tunnel.
