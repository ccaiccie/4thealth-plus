# Network Diagram

The **Network Diagram** tab draws the firewalls you pick in one ADOM as a topology:
each firewall as a card with its ports, aggregates and VLANs underneath, and lines
between firewalls that share a network or an IPsec tunnel. Nothing is changed on
FortiManager or the firewalls; every call is a read.

This is phase 1 of the design plan: the **FMG config** diagram. The **Live** link
state button and **Export** (HTML, PDF, print) are shown but switched off until
later phases.

![Illustrative Network Diagram](screenshots/network-diagram-example.svg)

*Illustrative example with fictional names and addresses.*

## Using it

1. Pick an ADOM. FortiManager's own `Forti*` ADOMs are left out, and you only see
   the ADOMs your groups allow.
2. Open the firewall picker, search, and tick up to 12 firewalls.
3. Press **Draw**.

On the drawing:

- **Wheel** zooms, **drag** pans, **Fit** brings everything back into view.
- **Click** a firewall, a port or a link to highlight it and dim the rest. The
  details panel on the right shows what was clicked.
- **Hide IPs** replaces every IPv4 address with `x.x.x.x` before you take a
  screenshot. It only changes what your browser shows.
- **Show unaddressed** adds ports that have no IP address. They are hidden by
  default, unless a VLAN under them has one.
- On a firewall with more than 40 addressed interfaces, each parent's VLANs fold
  into one `vlan × N` pill; click it to open the list.

### What each part means

| Drawn as | Meaning |
|---|---|
| Firewall card | Name, model, FortiOS version and HA mode. Chips flag an HA cluster, a peer, **config may differ from device** (out of sync in FortiManager), **read from device** (the FortiManager database read failed and the app asked the firewall instead) and **couldn't read** |
| VDOM band | Each VDOM's interfaces sit under their own label; the management VDOM is marked |
| Port pill | Interface name, VLAN ID, host IP and network (`x.x.x.x/x`). Aggregate, redundant and switch members are folded into their parent pill |
| Bracket | Ports in the same SD-WAN zone |
| Solid line | Two firewalls have an interface in the same network (point-to-point `/30` or smaller, or WAN-role networks) |
| Dashed line | An IPsec tunnel whose remote gateway is an interface IP of the other firewall. Both directions are drawn as one line |
| Dotted line | A VDOM link between two VDOMs on the same firewall |
| Stub | An IPsec tunnel to a gateway that isn't one of the drawn firewalls, or a dial-up tunnel |
| Cloud | No shared network or tunnel was found between two groups of firewalls. It could be WAN, internet or LAN; the app does not guess which |
| Peer firewall (lighter card) | A firewall you didn't pick that links to one you did. Only its linked ports are drawn |

Two firewalls that share a larger LAN subnet (bigger than `/30`, not WAN role) are
**not** joined by a line, because many sites reuse the same LAN ranges. The
warnings bar lists those cases so you can check them.

## Where the data comes from

- **Interfaces, VLANs, aggregates:** FortiManager's device database
  (`/pm/config/device/<firewall>/global/system/interface`). This works even when a
  firewall is offline. If that read fails, the app falls back to asking the firewall
  through FortiManager's proxy and marks the card **read from device**.
- **IPsec tunnels:** `/pm/config/device/<firewall>/vdom/<vdom>/vpn/ipsec/phase1-interface`.
- **SD-WAN zones:** `/pm/config/device/<firewall>/vdom/<vdom>/system/sdwan`.
- **Peers:** the other firewalls in the same ADOM are scanned for matching networks
  and tunnel gateways, up to 60 of them per drawing.

What FortiManager holds can differ from what is running on the firewall. An
out-of-sync firewall gets the **config may differ from device** chip and a warning.

Run **Admin → API Self-Test** after a FortiManager upgrade or a token change: the
check **Device interfaces (FMG device database)** shows whether this read works on
your FortiManager.

## Handling the diagram (NERC CIP)

A diagram shows network addressing. Every drawing carries a footer, on the page and
inside the SVG, that defaults to:

> CONFIDENTIAL · BCSI · This diagram shows network addressing. Handle under your
> CIP-011 information protection program.

Set `NETWORK_DIAGRAM_FOOTER` in `.env` to use your own wording. Use **Hide IPs**
before sharing a screenshot outside the people who may see BCSI.

## Permissions

The tab key is `network_diagram`. Give it to a group in **Admin → Groups**. Admins
always have it. ADOM access follows the group's allowed ADOMs, as on every other tab.

## API

| Method | Path | Description |
|---|---|---|
| GET | `/api/diagram/adoms` | ADOMs the user may draw (FortiManager `Forti*` ADOMs left out) |
| GET | `/api/diagram/adoms/<adom>/devices` | Picker rows: name, model, version, HA, VDOMs, in sync |
| POST | `/api/diagram/adoms/<adom>/build` | Body `{"devices": [names], "mode": "config"}`. Returns the graph: firewalls, links, stubs, clouds, warnings. `mode: "live"` returns 400 until phase 2 |

## Demo mode

Demo mode adds three firewalls to `Ent-1` for this tab (see
[demo-mode.md](demo-mode.md)). Pick `FW-DAL-CORE` and `FW-BRANCH-07` to see a peer
(`FW-MSP-EDGE`), a `/30` link, an IPsec tunnel, a dial-up stub, VLANs, a VDOM link,
an SD-WAN zone and a cloud.

## For contributors

- `app/network_diagram.py` is the pure engine: it normalizes interfaces and IPsec
  phase 1 entries and builds the graph. No FortiManager calls; tests in
  `tests/test_network_diagram_engine.py` and `tests/test_network_diagram_peers.py`.
- `app/network_diagram_data.py` reads FortiManager in a thread pool (8 workers),
  falls back to the proxy, and calls the engine.
- `FMGClient.get_device_db_interfaces`, `get_device_db_ipsec_phase1` and
  `get_device_db_sdwan_members` read the device database with `verbose: 1` so enum
  fields come back as names.
- `app/routes/network_diagram_routes.py` has the page and the three API routes.
- `app/static/js/network_diagram.js` draws plain SVG (no library); element IDs are
  prefixed `nd`, CSS classes `nd-`.
