# iOS & macOS SSL/TLS Pinning Assessment Script (FRIDA 17.27.0. & above*)

A Frida-based script for assessing SSL/TLS certificate pinning implementations in iOS and macOS applications during authorized security testing.

This project explores different certificate-validation and trust-handling implementations across Apple's networking ecosystem and commonly used third-party frameworks.

<img width="1600" height="965" alt="Bypass pinning (macOS   iOS) - POC" src="https://github.com/user-attachments/assets/8e08b0af-0db7-4b0d-a80e-c51bcbb44799" />

## Overview

SSL/TLS certificate pinning is a security mechanism that allows applications to restrict the certificates or public keys they trust when establishing secure connections.

During authorized penetration testing, testers may need to assess how an application handles certificate validation and whether its network traffic can be inspected within a controlled testing environment.

This script uses Frida's dynamic instrumentation capabilities to inspect and interact with several certificate-validation implementations.

## Coverage

The script attempts to interact with multiple networking and TLS implementations, including:

- **NSURLSession** — Objective-C delegate-based server-trust challenge handling.
- **AFNetworking** — SSL security policy-related methods.
- **TrustKit** — Pinning validation methods.
- **Cordova** — Certificate fingerprint validation.
- **Apple Security Framework** — SSL/TLS-related functions.
- **CoreTLS** — Selected lower-level trust functions.
- **BoringSSL** — Custom certificate-verification functionality.


Implementation availability and behavior may vary depending on the application, operating system, framework version, architecture, and runtime environment.

## Compatibility

| Component | Version / Platform |
|---|---|
| Frida | Tested with 17.27.0 |
| iOS | Testing performed on an iOS application |
| MacOS | Target platform; compatibility requires separate validation |
| Objective-C Runtime | Required |
| JavaScript | Frida instrumentation runtime |

> Frida 17.27.0 is the version tested during development. Compatibility with later releases should be verified independently.

## Project Structure

```text
.
├── scripts/
│   └── ios-macos-ssl-pinning-bypass.js
├── screenshots/
│   └── ios-pinning-bypass-demo.png
├── docs/
│   └── testing-notes.md
├── README.md
├── LICENSE
└── .gitignore
```

## Testing

The script was tested in a controlled iOS application assessment environment.

The testing process involved:

- Identifying the target application's networking and certificate-validation behavior.
- Reviewing runtime instrumentation output.
- Identifying relevant networking frameworks and validation methods.
- Evaluating the behavior of instrumentation hooks.
- Validating whether the application behaved as expected within the authorized testing environment.

A screenshot of the test session is available in the `screenshots/` directory.

## Limitations

This script is not guaranteed to work against every application.

Results may depend on:

- iOS/macOS versions.
- Frida versions.
- Application architecture.
- Networking libraries and frameworks.
- Custom certificate-validation implementations.
- Runtime protections and anti-instrumentation mechanisms.
- Application-specific TLS behavior.

Successful hook installation does not necessarily prove that all application traffic is successfully intercepted or that all certificate-pinning mechanisms have been neutralized.

## Responsible Use

This project is intended for educational purposes, security research, and authorized penetration testing.

Only use it against applications and devices for which you have explicit authorization.

The author is not responsible for unauthorized use, misuse, damages, or violations of applicable laws or contractual obligations.

## Disclaimer

This project is provided "as is", without warranties of any kind.

It is intended to support security assessments and research into application certificate-validation behavior. It is not intended to facilitate unauthorized interception of communications.

## Author

**Omar Muhammed Khattab**

Cybersecurity | Penetration Testing | Mobile Application Security

GitHub: [3amur](https://github.com/3amur)
