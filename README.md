# SecureChain Reporter

A tamper-proof cybersecurity incident reporting system built on Stellar using Soroban smart contracts.

## Problem

Security teams at financial institutions cannot prove when incidents were first reported, who documented them, or whether reports were altered—creating compliance risk during regulatory audits.

## Solution

Analysts submit incident reports through a web interface, sign with Freighter Wallet, and the Soroban contract permanently records a cryptographic hash of the report with the reporter's identity and timestamp—creating a verifiable, immutable audit trail.

---

## Timeline

| Phase | Duration | Deliverable |
|-------|----------|-------------|
| Week 1 | 5 days | Smart contract development + tests |
| Week 2 | 5 days | Frontend (React + Freighter integration) |
| Week 3 | 3 days | Integration testing + testnet deployment |
| Week 3 | 2 days | Demo prep + documentation |

---

## Stellar Features Used

- **Soroban Smart Contracts** — Incident storage, verification, access control
- **Freighter Wallet** — Transaction signing for reporter authentication
- **XLM** — Transaction fees (minimal cost ~0.00001 XLM per report)

---

## Vision and Purpose

Create a trustless, auditable incident reporting system that:
1. Provides cryptographic proof of report integrity
2. Establishes immutable timestamps for regulatory compliance
3. Ensures accountability through wallet-based authentication
4. Enables independent verification by auditors

---

## Prerequisites

- [Rust](https://rustup.rs/) (1.74+)
- [Soroban CLI](https://soroban.stellar.org/docs/getting-started/setup) (v21.0.0+)
- [Node.js](https://nodejs.org/) (18+) for frontend
- [Freighter Wallet](https://freighter.app/) browser extension

### Install Soroban CLI

```bash
cargo install --locked soroban-cli

## Deployed Contract

| Field | Value |
|-------|-------|
| Contract ID | `CBB6A7L6AFIZUJVXE2PZHJNPV6EUFANVPWSJ3XOODGU4FUKIZQXUNJIJ` |
| Network | testnet |
| Explorer | [View on stellar.expert](https://stellar.expert/explorer/testnet/contract/CBB6A7L6AFIZUJVXE2PZHJNPV6EUFANVPWSJ3XOODGU4FUKIZQXUNJIJ) |
| Deploy Tx | [View transaction](https://stellar.expert/explorer/testnet/tx/26e0395b6d55ecd76009d302bdc1ae5fc286a3e807bc967f87668e88a5514db6) |
| Deployed | 2026-06-26 08:04:05 UTC |
| Wallet | freighter (`GDKE…TU7F`) |
![TimothyJamesOrtiz.png](./assets/TimothyJamesOrtiz.png)