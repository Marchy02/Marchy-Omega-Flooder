# OMEGA FLOODER v7 — Wi-Fi Stress Tester

![Version](https://img.shields.io/badge/version-7.0-red.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

Multi-threaded 802.11 frame injector scritto in C. CTS/RTS sniper, deauth/disassoc killer, beacon/probe flood, channel hopping, verification thread, chipset auto-detection.

L'ho costruito per vedere quanto si può spingere l'iniezione di frame 802.11 con C basso livello e ottimizzazioni del kernel Linux. Ha funzionato. Ora è più robusto.

---

## Why this exists

La maggior parte dei tool in circolazione per stress test Wi-Fi sono script Python lenti o robe vecchie che non sfruttano l'hardware moderno. Volevo qualcosa che:

- Usasse **tutti i core** della CPU con socket raw dedicati per thread
- Bypassasse **qdisc** del kernel per massimo throughput
- **Verificasse** che i frame uscissero davvero in aria (non solo "send() ha ritornato OK")
- Funzionasse su **chipset diversi** senza modificare il codice
- Ti desse **numeri reali** — pacchetti tentati, inviati, falliti, verificati

Omega Flooder è nato così. v7 è il risultato di averlo usato, rotto, e riparato.

---

## Cosa fa

### Frame engine

| Tipo | Descrizione |
|------|-------------|
| **CTS Sniper** | Flood di Clear-to-Send con NAV massimo. Silenzia il medium — tutti gli altri dispositivi aspettano. |
| **RTS Sniper** | Disturba l'handshaking RTS/CTS. |
| **Deauth Killer** | Disconnessione rapida — mirata o broadcast. |
| **Disassoc Killer** | Come deauth ma a livello di associazione. |
| **Beacon Flood** | Inonda di beacon falsi. |
| **Probe Flood** | Richieste probe massive. |

### Multi-threading

Ogni thread apre il **suo socket raw** con `PACKET_QDISC_BYPASS` — niente colli di bottiglia del kernel. Thread scalabili da 1 a 32 via `--threads=N`.

### Real-time priority

`SCHED_FIFO` con priorità massima + `mlockall()` + `nice -20`. La schedulazione del sistema operativo non tocca i tempi di invio.

### Chipset auto-detection

Rileva automaticamente il driver via `iw phy` e regola:
- **Formato radiotap** (present flags diversi per Atheros, Ralink, MediaTek, Broadcom, Realtek)
- **Potenza trasmissione** (calibrata per chipset — 12-20 dBm a seconda del driver)

### Verification thread

Un thread separato apre un socket raw in ascolto (pcap-style), sniffa i frame in onda e conta quelli che effettivamente escono dall'antenna. Così sai se `send()` ha funzionato **davvero**.

### Injection test mode

`--test` invia 100 frame, sniffa con verifica, e ti dice subito se l'iniezione funziona — senza fare flood. Utile per configurare l'hardware senza danni.

### Channel hopping

Salta tra canali 2.4GHz e 5GHz con tempo di permanenza configurabile (`--hold=MS`). Supporta canali custom (`--channels="1 6 11 36 40 44"`).

### Modalità interattiva e CLI

- **Interattiva**: lancia senza argomenti — scegli interfaccia, thread, canali, target.
- **CLI**: tutti i parametri via flag — ideale per script o automatismi.

### Sicurezza del codice

- `send()` con **controllo del return value** reale (non assume che funzioni)
- Contatori separati: **tentati vs inviati vs falliti vs verificati in aria**
- Peak PPS tracker
- `mlockall()` su vera macchina — non finge real-time
- `system()` rimosso — solo `exec*` sicuri

---

## Usage

### Compilation

```bash
make
# or manually:
gcc -Wall -Wextra -O2 -Wno-format-overflow -Wno-stringop-truncation omega_flooder.c -o omega_flooder -lpthread
```

### Interactive mode

```bash
sudo ./omega_flooder
# Scegli interfaccia, thread, canali, BSSID — tutto interattivo.
```

### CLI mode (flags)

```bash
sudo ./omega_flooder <interface> [options]

Options:
  --threads=N         Thread worker (default: 4, max: 32)
  --hold=MS           Millisecondi per canale prima di hop (default: 1000)
  --bssid=XX:XX:XX:XX:XX:XX   Target MAC (broadcast se omesso)
  --channels="1 6 11"         Canali da usare (default: scan automatico)
  --lock-channel      Resta sul canale del BSSID target (no hopping, max pps)
  --allowlist=FILE    Limita discovery e targeting ai soli BSSID elencati
                      (un MAC per riga, '#' per i commenti)
  --test              Modalità test injection (200 frame + verify, no flood)
  --no-verify         Disabilita verification/recon thread
  -h, --help          Mostra l'aiuto ed esce (non richiede root)

Examples:
  sudo ./omega_flooder wlan0 --threads=8 --bssid=AA:BB:CC:DD:EE:FF --lock-channel
  sudo ./omega_flooder wlan1 --test
  sudo ./omega_flooder wlan0 --threads=4 --hold=500 --channels="1 6 11 36"
  sudo ./omega_flooder wlan0 --bssid=AA:BB:CC:DD:EE:FF --no-verify
  sudo ./omega_flooder wlan0 --allowlist=mio_lab.txt --bssid=AA:BB:CC:DD:EE:FF
```

### Effectiveness contro un target

Quando passi un singolo `--bssid`, il tool lavora in modo *mirato* (non un flood
indiscriminato): invia deauth/disassoc in **entrambe le direzioni** (AP→client e
client→AP), un deauth **broadcast** più un deauth **unicast per ogni client**
scoperto, ai frame al rate base più robusto (1 Mbps). Con `--lock-channel` resta
fisso sul canale del target per il massimo di pacchetti utili al secondo.

### Recon / intelligence

Il thread di ascolto, oltre a verificare i frame in aria, fa recon passivo:

- **Client discovery**: impara i MAC dei client associati a ogni BSSID dai frame
  802.11 (in aggiunta alla scoperta via `nmcli`).
- **PMF / WPA3 detection**: legge l'IE RSN nei beacon/probe-response e mostra se
  il Protected Management Frames è *capable* o *required* per ogni BSSID.
- **RSSI per BSSID**: mostra il segnale (dBm) ricevuto da ogni AP.

### Allowlist (scope)

Con `--allowlist=FILE` la scoperta e il targeting sono ristretti ai soli BSSID
elencati (un MAC per riga, `#` per i commenti). Tutto il resto viene ignorato:
è la salvaguardia per restare sulla *tua* rete.

### Test injection rapido

Prima del flood vero:

```bash
sudo ./omega_flooder wlan0 --test
```

Se il test passa (vedi "Verificati aria: 80+"), sei pronto. Se no, controlla driver e monitor mode.

---

## File structure

```
omega-flooder/
├── omega_flooder.c      # Singolo source, tool + helper testabili
├── omega_flooder        # Binary compilato (gitignored)
├── tests/
│   └── test_omega.c     # Unit test delle funzioni pure (make test)
├── .github/workflows/
│   └── ci.yml           # CI: make + make test ad ogni push
├── README.md            # Questo file
├── Makefile             # Build system (target: all, test, clean, install)
├── LICENSE              # MIT
└── .gitignore           # Binary + log
```

### Test

```bash
make test   # compila ed esegue gli unit test (no root, no hardware)
```

I test coprono le funzioni pure: `parse_mac`, `mac_str`, parsing delle RSN
capabilities (PMF), parser dell'allowlist e lo stamping degli indirizzi 802.11
per direzione (AP→client / client→AP).

Un file .c solo perché l'ho scritto così — tutto quello che serve è qui, niente header file inutili per un progetto che fa una cosa sola e la fa bene.

---

## Hardware consigliato

Funziona su qualsiasi chipset con driver `mac80211` in monitor mode. Testato su:

| Chipset | Driver | Bande | Note |
|---------|--------|-------|------|
| **Realtek RTL8812AU** | rtl88xxau | 2.4 / 5GHz | ALFA AWUS036ACM — best 5GHz |
| **Atheros AR9271** | ath9k_htc | 2.4GHz | ALFA AWUS036NHA — stabilità mostruosa |
| **Ralink RT5572** | rt2800usb | 2.4 / 5GHz | Budget re, funziona bene con antenna decente |
| **MediaTek MT76x2U** | mt76x2u | 2.4 / 5GHz | Buoni risultati |
| **Broadcom BCM43xx** | b43/brcmsmac | 2.4GHz | Supporto base, potenza limitata |

**Se vuoi numeri seri**: ALFA AWUS036ACM o AWUS1900. Con RT5572 stock tira ma non aspettarti miracoli — swap antenna e vola.

---

## Requirements

- Linux con kernel 4.0+ (PACKET_QDISC_BYPASS disponibile da 3.14)
- gcc, libpthread
- Interfaccia Wi-Fi con supporto monitor mode
- **Root** (socket raw + SCHED_FIFO + monitor mode)

---

## Stats che vedi

Durante il flood vedi in tempo reale:

```
PPS: 12450  |  Tentati: 1,234,567  |  OK: 1,200,000  |  FAIL: 34,567  |  Aria: 1,180,000  |  Peak: 15,200 pps
```

`Aria` = frame confermati via sniffing real-time. Se Aria è vicino a OK, la tua antenna sta funzionando bene.

---

## ⚠️ Legal & Safety

**Questo tool è per test di penetrazione autorizzati e ricerca educativa.**

1. Usarlo su reti che non possiedi è illegale. Punto.
2. Spingere la scheda al massimo per ore può **friggere l'hardware**. Fallo a tuo rischio.
3. Può interferire con comunicazioni importanti. Non usarlo vicino a ospedali, aeroporti, o eventi pubblici.

Non mi assumo responsabilità per come usi questo codice.

### Limite tecnico: PMF / WPA3

Onestamente: il **deauth/disassoc è inefficace** contro gli AP che richiedono i
*Protected Management Frames* (802.11w / PMF *required*) — cioè tutte le reti
**WPA3** e le WPA2 con PMF obbligatorio. Quei frame di management sono protetti
crittograficamente, quindi un deauth iniettato viene semplicemente ignorato dal
client. Il tool rileva questa condizione leggendo l'IE RSN dei beacon e mostra
chiaramente `PMF: required -> deauth INEFFICACE` per quel BSSID. Se vedi quel
warning, l'attacco di deauth non funzionerà, ed è giusto così.

---

## License

MIT — fai quello che vuoi. Se ti è utile, una stella è gradita.

*Creato da Marchy*
