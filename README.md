# OMEGA FLOODER v6.0 - Wi-Fi Stress Tester by Marchy

![Version](https://img.shields.io/badge/version-6.0-red.svg)
![License](https://img.shields.io/badge/license-Educational-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

I created this tool because I wanted to see how far I could push 802.11 frame injection using low-level C and Linux kernel optimizations. It's built to be fast, multi-threaded, and extremely aggressive.

---

## What I built into it

I didn't want a generic flooder. I wanted something that hits hard and stays stable:

*   **Multi-Threaded Engine**: It uses all your CPU cores with dedicated raw sockets for each thread to bypass kernel bottlenecks.
*   **Real-Time Priority**: I implemented `SCHED_FIFO` and `mlockall()` so the OS doesn't slow down the packet timing. In this kind of testing, precision is everything.
*   **Packet Sniper Technology**:
    *   **CTS Sniper**: Floods Clear-to-Send frames with the max NAV duration. It basically tells every other device on the channel to wait, silencing the medium.
    *   **RTS Sniper**: Disrupts the handshaking process.
    *   **Deauth/Disassoc Killer**: Rapid targeted or broadcast disconnection frames.
*   **Smart Hopping**: Intelligent scanning across 2.4GHz and 5GHz bands with configurable dwell times.
*   **Kernel Bypass**: It uses `PACKET_QDISC_BYPASS` to get the absolute maximum packets-per-second (PPS) throughput your hardware can handle.
*   **Auto-Config**: It handles Monitor Mode and regional power limits (`iw reg set`) for you, and restores your network services when you exit.

---

## My Experience & Hardware Tips

I personally developed and tested this tool using my **"cheap ass" RT5572 Wireless Adapter** (Bus 003 Device 005: ID 148f:5572). Even with this budget hardware, the flooder was functional.

If we really want to test the full potential of my software, you're going to need a serious, "badass" antenna like the ones I've listed below. If you give them a try, let me know your results!

### Chipsets that actually work
Don't waste time with cards that have buggy injection drivers. I recommend:
*   **ALFA AWUS036ACM / AWUS1900**: The best for 5GHz power.
*   **Atheros AR9271 (ALFA AWUS036NHA)**: The gold standard for 2.4GHz stability.
*   **Ralink RT5572**: My budget favorite—it works great, but it really shines when you swap the stock antenna.


---

## How to use it

### Compilation
Make sure you have `gcc` and `libpthread` installed:
```bash
gcc omega_flooder.c -o omega_flooder -lpthread
```

### Execution
I built an interactive setup, but you can also use it via CLI:

**Interactive Mode:**
```bash
sudo ./omega_flooder
```

**CLI Mode:**
```bash
sudo ./omega_flooder <interface> <threads> <target_bssid> <hold_ms>
# Example:
sudo ./omega_flooder wlan0 4 AA:BB:CC:DD:EE:FF 500
```

---

## ⚠️ A Personal Note (Legal Disclaimer)

**I made this tool for educational and authorized penetration testing only.**

1.  **Don't be a jerk**: Using this against networks you don't own without permission is **illegal**. I take no responsibility for how you use this code.
2.  **Hardware Risk**: You are pushing your hardware to the absolute limit. Prolonged use at max power can permanently damage your Wi-Fi card.
3.  **Critical Services**: This can interfere with emergency communications or medical devices. **NEVER** use it in public spaces or near hospitals.

---
*Created by Marchy*