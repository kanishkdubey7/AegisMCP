# AegisMCP — Zero-Trust Security Firewall & Endpoint Privacy Guard

**AegisMCP** is a local-first Windows desktop security suite and zero-trust proxy for Model Context Protocol (MCP) AI agents. Aligned with the **OWASP MCP Top 10** and **OWASP Agentic AI Security** standards, it inspects tool calls in real time while enforcing OS-level camera, microphone, and spyware lockdowns.

## Core Security Layers
- **Cryptographic Tool Schema Pinning (`MCP03`):** SHA-256 verification of tool definitions to prevent unauthorized tool tampering and rug-pull attacks.
- **Hybrid Prompt-Injection & Taint Detection (`MCP06`):** Combines regex heuristics, session-taint tracking, and a local `scikit-learn` classifier to block indirect prompt injections.
- **Non-Human Identity & Scope Enforcement (`ASI03`):** Least-privilege role verification blocking unauthorized administrative tool calls.
- **Human-in-the-Loop (HITL) Approval Gate (`MCP02`):** Pauses high-risk outbound actions (such as sending emails or modifying files) until explicitly approved by the user.
- **OS Privacy Shield & Tamper-Proof Audit Ledger (`MCP08`):** One-click process-level camera/microphone lockdowns, active spyware scanning, and a SHA-256 hash-chained SQLite forensic ledger.

## Benchmark & Tech Stack
- **Validation:** 100% attack detection (50/50 adversarial scenarios), 0% false positives (50/50 benign workflows), ~1.7 ms average latency.
- **Stack:** Python, FastAPI, Uvicorn, Scikit-Learn, SQLite, Psutil, React (Vite), PyWebView, PyInstaller.