# GitLoad

![C++20](https://img.shields.io/badge/C%2B%2B20-00599C?style=flat-square&logo=cplusplus&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white)
![Windows](https://img.shields.io/badge/Windows_10%2F11-x64-0078D4?style=flat-square&logo=windows&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-2F81F7?style=flat-square)

GitLoad is a native Windows desktop application for GitHub repository publishing, multi-layer security inspection, isolated file sanitization, optional certificate/key filtering, diff review, and signed release auto-updating.

**Developer:** papiniz  
**Attribution:** papiniz also here

## Architecture

- **Native Backend:** C++20, MSVC, CMake, Windows APIs (WinHTTP, CNG `bcrypt.lib`, Windows Credential Manager, `IFileOpenDialog`), SQLite3 (WAL mode), `miniz`, Git CLI, Git LFS.
- **Frontend:** Microsoft WebView2 hosting React + TypeScript + Vite + Monaco Editor (offline local workers), EN/TR/DE localization.
- **Security & Publishing:** GitHub REST API + atomic Git Data API (`blobs` → `tree` → `commit` → `ref`), branch drift conflict detection, isolated staging workspace, mandatory second security scan before publish.
- **Updater:** GitHub Releases API checker with HTTPS-only streaming downloads, SHA-256 manifest verification, ECDSA P-256 cryptographic signature verification, and atomic handoff with automatic `.rollback` recovery.

## Core Features

- GitHub authentication via OAuth Device Flow, local Git Credential Manager import, or token stored exclusively in Windows Credential Manager.
- Repository browsing, creation (visibility, README, `.gitignore`, license), branch discovery, and file preview.
- Multi-file, multi-folder, mixed selection, native drag-and-drop, and arbitrary repository destination mapping.
- Four publishing modes: **Preserve Existing**, **Replace Matching**, **Synchronize Selected Directory**, and **Replace Repository Contents** (with destructive confirmation).
- Multi-layer Project Scanner: 35+ secret patterns, Shannon entropy detection, custom SQLite regex rules, sensitive file content checks, calibrated privacy/PII findings, project-aware unnecessary files + SHA-256 duplicate detection, safe non-extracting ZIP archive inspection (with zip-slip detection), and binary/executable checks.
- **Optional Certificate, Key & Signing File Filter:** 20+ extensions plus PEM/DER/JKS/CMS content inspection across 9 categories and 7 user-controlled modes. Never silently deletes files and never exposes private key contents.
- Isolated Staging & Sanitization Engine preserving original local files untouched, paired with a Myers unified & side-by-side Diff Viewer with automatic secret redaction and per-file undo.
- Mandatory Final Security Gate re-scanning exact staged content before publishing.
- Monaco Editor (multi-tab, diff vs original, staging-only saves) and split-pane README Builder with 40+ searchable technology badges.
- Publishing history in SQLite and full EN / TR / DE interface localization.

## Build from Source

Requires Visual Studio 2022 (MSVC C++20), Windows 10/11 SDK, CMake 3.24+, Ninja, Node.js 20+, and Microsoft WebView2 SDK NuGet package.

```powershell
# 1. Build frontend
cd frontend
npm install
npm run build
cd ..

# 2. Configure and build native C++20 backend + tests
cmd /c """C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"" && cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 && cmake --build build --parallel"

# 3. Run automated tests
ctest --test-dir build --output-on-failure
```

## Packaging a Signed Release

```powershell
.\scripts\package_release.ps1 -Version 1.0.0
```

Produces `GitLoad-<version>-win64-setup.exe`, `GitLoad-<version>-win64-portable.zip`, `SHA256SUMS.txt`, and `SHA256SUMS.txt.sig` under `dist/`. The private ECDSA P-256 signing key lives outside this repository.

## License

MIT — Copyright (c) 2026 papiniz (`papiniz also here`).
