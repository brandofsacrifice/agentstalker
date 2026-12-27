# Windows 11 Smart App Control & Code Signing

## Why Unsigned Builds Get Blocked
Windows 11 **Smart App Control (SAC)** evaluates every executable (`.exe`, `.dll`, Go test binaries in `%TEMP%\go-build*`) using two signals:

1. **Cloud Reputation (Microsoft Intelligent Security Graph):** Brand-new locally compiled binaries have zero global download history.
2. **Authenticode Digital Signature:** When reputation is unknown, SAC requires a valid signature chained to a CA in the **Microsoft Trusted Root Program**.

Freshly built unsigned Go binaries — especially those calling native Win32 process inspection/termination APIs (`CreateToolhelp32Snapshot`, `TerminateProcess`) — are blocked outright with:
> *An Application Control policy has blocked this file.*

There is **no** "Run anyway" button under Smart App Control, and AgentStalker will **never** ask users to bypass or weaken OS security policies.

---

## Sanctioned Permanent Fix for Open-Source Releases

### Option A: SignPath Foundation (Recommended — Free for Public OSS)
- **SignPath Foundation** provides free Organization-Validated (OV) Authenticode signing for public open-source GitHub repositories using a Microsoft-trusted root CA.
- Signing runs inside isolated CI/CD policies so private keys never touch developer laptops or GitHub secrets.
- Workflow placeholder is ready in [`.github/workflows/release.yml`](../.github/workflows/release.yml).
- Once approved, flip the repo public, connect the SignPath GitHub App, and release artifacts will pass Smart App Control out of the box.

### Option B: Microsoft Artifact Signing (formerly Azure Trusted Signing)
- Microsoft's cloud-native signing service eliminates expensive physical USB HSM tokens ($300–$600/yr).
- Signed binaries using a **Public Trust** certificate profile are recognized immediately by Windows 11 Smart App Control.
- Works directly with GitHub Actions via `azure/trusted-signing-action`.

### Always Sign Everything You Ship
If you ever add helper binaries or installers, sign **every** `.exe` and `.dll` in the chain. An unsigned companion DLL loaded by a signed executable will still trigger a block.

---

## Sanctioned Options for Local Development

1. **Run Full Unit Tests in GitHub Actions (`windows-latest`)**
   - [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `go vet` and `go test` on clean Windows runners where Smart App Control does not block `%TEMP%\*.test.exe`.
2. **Isolated Dev/Test Environment**
   - Test freshly built unsigned binaries inside **Windows Sandbox** or a **Hyper-V dev VM** without weakening your host machine's security posture.
3. **Self-Signed Certs (Local Testing Only)**
   - Self-signed certificates can help with internal lab testing if manually trusted on a test VM, **but they do NOT satisfy Smart App Control on end-user Windows 11 machines.**
4. **User-Controlled OS Mode**
   - If you run unsigned local developer builds directly on your own PC, Microsoft documents Developer Mode / user-controlled Smart App Control settings inside *Windows Security → App & browser control*. Never automate or bypass these settings in scripts.
