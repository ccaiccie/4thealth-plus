"""Network Diagram tab: /network-diagram page and /api/diagram/* endpoints.

``mode: "config"`` draws FortiManager's copy of the config; ``mode: "live"``
draws the same topology colored by live link and tunnel state. Every call is a
read; see ``app/network_diagram_data.py`` and ``docs/network-diagram.md``.
"""

from flask import Blueprint, jsonify, render_template, request, session

from app import inventory, network_diagram_data, registry
from app.config import Config
from app.decorators import check_adom_access, tab_required
from app.fmg_client import FMGError
from app.fmg_helpers import make_client
from app.security import internal_api_error, upstream_api_error

bp = Blueprint("network_diagram", __name__)

registry.register(
    "network_diagram", "🕸️ Network Diagram", "network_diagram.network_diagram_page"
)

_AREA = "network_diagram"


@bp.route("/network-diagram")
@tab_required("network_diagram")
def network_diagram_page():
    return render_template(
        "network_diagram.html",
        footer=Config.NETWORK_DIAGRAM_FOOTER,
        max_selected=network_diagram_data.MAX_SELECTED,
    )


@bp.route("/api/diagram/adoms")
@tab_required("network_diagram")
def diagram_adoms():
    """ADOMs the user may open (FortiManager's own "Forti*" ADOMs left out)."""
    from app.groups import get_allowed_adoms

    try:
        with make_client() as client:
            raw = inventory.adoms(client)
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    names = []
    for a in raw:
        if isinstance(a, dict):
            name = str(a.get("name") or a.get("adom") or "")
            if name and not name.lower().startswith("forti"):
                names.append(name)
    allowed = get_allowed_adoms(
        session.get("user", ""), ad_groups=session.get("ad_groups", [])
    )
    if allowed is not None:
        names = [n for n in names if n in allowed]
    return jsonify([{"name": n} for n in names])


@bp.route("/api/diagram/adoms/<adom>/devices")
@tab_required("network_diagram")
def diagram_devices(adom: str):
    """The firewall picker: name, model, firmware, HA mode, VDOMs, sync state."""
    if err := check_adom_access(adom):
        return err
    try:
        with make_client() as client:
            devices = inventory.devices(client, adom) or []
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    items = [
        network_diagram_data.device_summary(d)
        for d in devices
        if isinstance(d, dict) and d.get("name")
    ]
    items.sort(key=lambda d: d["name"].lower())
    return jsonify(items)


@bp.route("/api/diagram/adoms/<adom>/build", methods=["POST"])
@tab_required("network_diagram")
def diagram_build(adom: str):
    """Build the diagram graph.

    Body: ``{"devices": ["FW-A", "FW-B"], "mode": "config" | "live"}``. Live
    mode reads link and tunnel state from each firewall through FortiManager;
    it's never cached, because a stored link state isn't live.
    """
    if err := check_adom_access(adom):
        return err
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "config")
    if mode not in ("config", "live"):
        return jsonify({"error": 'mode must be "config" or "live"'}), 400
    names = data.get("devices")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return jsonify({"error": "devices must be a list of firewall names"}), 400
    names = [n.strip() for n in names if n.strip()]
    if not names:
        return jsonify({"error": "Pick at least one firewall"}), 400
    if len(names) > network_diagram_data.MAX_SELECTED:
        return jsonify(
            {
                "error": f"Pick up to {network_diagram_data.MAX_SELECTED} firewalls "
                "per diagram"
            }
        ), 400
    try:
        with make_client() as client:
            devices = inventory.devices(client, adom) or []
        graph = network_diagram_data.collect(adom, names, devices, mode)
    except network_diagram_data.UnknownDevices as exc:
        return jsonify(
            {"error": f"Not a firewall in {adom}: {', '.join(exc.names)}"}
        ), 404
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    return jsonify(graph)
