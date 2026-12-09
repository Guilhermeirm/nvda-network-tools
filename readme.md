# Network Tools for NVDA

**Diagnose, monitor, and manage your network entirely from the keyboard.**

Network Tools is an [NVDA](https://www.nvaccess.org/) add-on that brings a unified, keyboard-driven suite of network diagnostics to Windows — built to streamline the workflow of IT technicians, network administrators, and power users who rely on screen readers.

## Overview

Network Tools centralizes essential network diagnostics and management utilities into a single, organized menu structure. Instead of switching between multiple separate Windows applications, command-line tools, or deep configuration settings, this add-on brings everything a professional needs day to day into a seamless, keyboard-optimized workflow. Every feature — from quick IP checks to live connection monitoring — is designed to interact perfectly with NVDA commands, delivering data clearly and efficiently.

## Features

- **IP & Gateway Status** — full adapter configuration at a glance, with per-adapter tabs when more than one is active
- **DNS tools** — view current servers, find the fastest and most stable one from a fully editable server list, apply a custom DNS (with a DNS-over-HTTPS fallback for blocked networks), or test a single server on demand
- **IPv6 diagnostics** — connectivity, DNS resolution, and a combined diagnosis pinpointing whether the router or the provider is the problem, plus enabling or disabling IPv6 per adapter
- **Wi-Fi info & password**, public IP lookup, and external IP geolocation
- **Smart Ping** (ICMP or TCP-port mode) and **Traceroute** (IPv4, IPv6, or automatic)
- **Device Scan** — discover devices on the local network, with an optional full IEEE MAC-vendor database for manufacturer identification
- **Internet Speed Test** — download/upload, latency, jitter, and packet loss via Cloudflare's public infrastructure, with parallel connections for accurate results on fast links
- **Static IP / DHCP**, **DNS repair** (flush, re-register, renew, Winsock/TCP-IP reset), and **Firewall management** (rules, port checks, per-profile status)
- **Connection Monitor** — background monitoring with live alerts, tracking latency and stability separately per network visited during the session, with an event history (drops with the measured cause, disconnected adapter, high latency), an optional high-latency alert, a latency report (min/max with time, average, median, 95th percentile, jitter) over a configurable period, check-now, pause, and statistics reset
- **Results as lists with actions** — most result screens (device scan, firewall rules, IP status, ports, and more) are lists where Enter opens actions on the selected item: ping it, test the port, copy, activate or remove a rule
- **Administrator only when needed** — actions that change the system ask Windows for permission on demand (UAC), so NVDA does not have to run elevated
- **Command Log** — an in-memory list of every command the add-on ran, split into your actions and the add-on's background work, with copy and save-on-request
- **Progress and sounds** — long tasks (device scan, speed test) speak their progress, beep discreetly and can be cancelled with Escape; all sounds are configurable
- **Clear messages in restricted environments** — stopped or policy-blocked Windows Firewall, proxy/SSL/firewall blocking the speed test, and blocked PowerShell are explained in plain words
- **Advanced Adapter Diagnostics** via PowerShell (MTU, route metric, error counters)
- A dedicated settings panel inside NVDA's own Preferences, organized in groups with a Restore Defaults button, and full menus in **8 languages**: English, Portuguese (Brazil), Spanish, French, Italian, German, Russian, and Simplified Chinese

## Installation

**NVDA Add-on Store** (recommended, once published there): search for "Network Tools" in NVDA's Add-on Store and install directly.

**Manual installation**: download the latest `.nvda-addon` file from the [Releases](https://github.com/Guilhermeirm/nvda-network-tools/releases) page and open it — NVDA will handle the installation prompt automatically.

## Usage

Once installed, press **NVDA+Shift+R** anywhere to open the main menu, and **NVDA+Shift+C** to instantly hear the current connection status (requires the Connection Monitor to be running). Everything else is organized into a straightforward menu and submenus, navigable with the arrow keys.

This README intentionally keeps things brief — the add-on ships with a complete, in-depth guide covering every screen, field, and setting, available both in [English](https://htmlpreview.github.io/?https://github.com/Guilhermeirm/nvda-network-tools/blob/main/doc/en/readme.html) and [Portuguese](https://htmlpreview.github.io/?https://github.com/Guilhermeirm/nvda-network-tools/blob/main/doc/pt_BR/readme.html), and directly from within NVDA (Add-ons Store → Network Tools → About).

## Compatibility

- **NVDA**: 2024.1 or later (last tested with 2026.3.1)
- **Windows**: 10 or later
- Core features work with zero external dependencies — only **Advanced Adapter Diagnostics** requires PowerShell to be available on the system
- An internet connection is needed for the **Speed Test**, **Find Best DNS**, and the optional **full MAC-vendor database download**; everything else works fully offline on the local network

## License

Distributed under the **GNU General Public License v2 (or later)**. See [LICENSE](LICENSE) for the full text.

## Author

Guilherme — [guilhermeirm21@gmail.com](mailto:guilhermeirm21@gmail.com)
