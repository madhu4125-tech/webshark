# WebShark Portable (v1.0)

Standalone, offline Windows 10/11 desktop application (`WebShark.exe`) for analyzing PCAP and PCAPNG captures with deterministic SIP, SDP, RTP, and RTCP VoIP diagnostics.

## Core Guarantees
- **100% Offline Execution:** Zero cloud services, telemetry, DNS lookups, or external API calls.
- **Zero-Retention Policy:** Original captures are opened strictly read-only without modification. Stripped session metadata resides in an isolated temporary SQLite workspace deleted on session close, manual wipe, or next-launch crash recovery.
- **Portable Single-File Delivery:** Self-contained Windows 64-bit executable bundling Python, PySide6-Essentials, and an isolated TShark dissection runtime. No administrator privileges, Python, Wireshark, or Npcap installation required.

## GitHub Web Branching Workflow
- `main`: Verified stable releases only.
- `develop`: Integrated milestone branch (merged via Pull Requests after GitHub Actions CI passes).
- `feature/*`: Individual module implementation branches.
- `release/*`: Packaging, compatibility, and QA branches.

## License
Licensed under **GNU General Public License v2.0 or later (GPL-2.0-or-later)**. Third-party notices and source/build manifests are documented in `THIRD_PARTY_NOTICES.txt` and bundled inside the application.
