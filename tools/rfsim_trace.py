"""Reduce private radio events and closed N2/N4 captures to non-secret evidence."""

import argparse
from ipaddress import IPv4Address
import json
from pathlib import Path
import re

from tools.probe_trace import probe_frames
from tools.transport_plan import gnb_address
from tools.reference_plan import require
from tools.reference_trace import frames, session, single
from tools.rfsim import argv
from tools.rfsim_config import OAI, TUN, parse_private

NAS = "nas-5gs.mm."
EXTRA = ["ngap.pLMNIdentity", "ngap.tAC", "ngap.sST", "ngap.sD", "ngap.transportLayerAddress",
         NAS + "message_type", NAS + "nas_sec_algo_enc", NAS + "nas_sec_algo_ip"]
EVENTS = {
    "synchronized": r"Initial sync successful, PCI: 0\b",
    "random_access": r"RA procedure succeeded\. CBRA: Contention Resolution is successful",
    "rrc": r"Generating RRCSetupComplete",
    "as_cipher": r"Security algorithm is set to nea([0-3])\b",
    "as_integrity": r"Integrity protection algorithm is set to nia([0-3])\b",
    "as_complete": r"encoding securityModeComplete",
    "registration": r"Send NAS_UPLINK_DATA_REQ message\(RegistrationComplete\)",
    "session": r"Received PDU Session Establishment Accept, UE IPv4: ([0-9.]+)",
}


def milestones(log):
    """A failed attempt can retain partial observations. Never print an input line."""
    result = {}
    for key, pattern in EVENTS.items():
        matches = list(re.finditer(pattern, log))
        if matches:
            result[key] = dict(count=len(matches), line=log.count("\n", 0, matches[0].start()) + 1,
                               value=matches[0].group(1) if matches[0].groups() else None)
    return result


def control(n2, core, profile="direct"):
    local = gnb_address(profile)
    session(n2, core)
    setup = single(n2, **{"ngap.procedureCode": "21", "ngap.successfulOutcome_element": ""})
    response = single(n2, **{"ngap.procedureCode": "21", "ngap.successfulOutcome_element": "1"})
    require(setup["ip.src"] == response["ip.dst"] == local
            and setup["ip.dst"] == response["ip.src"] == "172.28.0.12"
            and int(setup["frame.number"]) < int(response["frame.number"]), "NG Setup direction")
    require(set(setup["ngap.pLMNIdentity"].split(",")) == {"99f907"} and setup["ngap.tAC"] == "1"
            and setup["ngap.sST"] == "01" and not setup["ngap.sD"], "wrong tracking area or slice")
    messages = [(int(row["frame.number"]), row[NAS + "message_type"]) for row in n2]
    auth = single(n2, **{NAS + "message_type": "0x57"})
    mode = single(n2, **{NAS + "message_type": "0x5d"})
    enc, integrity = (mode[NAS + "nas_sec_algo_" + name] for name in ("enc", "ip"))
    require(any(mt == "0x56" and no < int(auth["frame.number"]) for no, mt in messages)
            and int(auth["frame.number"]) < int(mode["frame.number"])
            and enc in {"0", "1", "2", "3"} and integrity in {"1", "2", "3"}, "NAS security evidence")
    resources = [r for r in n2 if r["ngap.procedureCode"] == "29" and r["ngap.gTP_TEID"]]
    require([r["ngap.transportLayerAddress"] for r in resources] == ["ac1c0013", IPv4Address(local).packed.hex()]
            and resources[0]["ngap.sST"] == "01" and not resources[0]["ngap.sD"]
            and resources[0]["ngap.pDUSessionID"] == "1", "unexpected bearer profile")
    return dict(ng_setup=[setup["frame.number"], response["frame.number"]], auth_response=auth["frame.number"],
                auth_failures=sum(mt == "0x59" for _, mt in messages), security_mode=mode["frame.number"],
                nas_cipher="NEA" + enc, nas_integrity="NIA" + integrity,
                resources=[r["frame.number"] for r in resources])


def analyze(run):
    intent = json.loads((run / "intent.json").read_text())
    require(intent["oai_commit"] == OAI and intent["radio_args"] == {r: argv(r) for r in ("gnb", "ue")},
            "unexpected access configuration")
    config = Path(".private/keys") / intent["project"] / "ue.yaml"
    uicc = parse_private(config.read_text())["uicc0"]
    amf = (run / "amf.log").read_text(errors="replace")
    require(sum(uicc["imsi"] in line and "Registration complete" in line for line in amf.splitlines()) == 1,
            "AMF subscriber registration")
    radio = milestones((run / "radio-ue.private").read_text(errors="replace"))
    require(radio.keys() == EVENTS.keys() and all(v["count"] == 1 for v in radio.values()),
            "missing or repeated radio event")
    info = json.loads((run / "session.json").read_text())
    require(info["address"] == radio["session"]["value"] and info["tunnel"] == TUN
            and 0 < int(info["elapsed_ns"]) <= 180_000_000_000, "session mismatch")
    require(radio["as_integrity"]["value"] != "0", "null RRC integrity")
    result = control(frames(run, "amf", EXTRA), probe_frames(run, "upf"), intent.get("profile", "direct"))
    result.update(as_cipher="NEA" + radio["as_cipher"]["value"], as_integrity="NIA" + radio["as_integrity"]["value"],
                  ue_lines={k: v["line"] for k, v in radio.items()}, tunnel_mtu=info["mtu"],
                  readiness_seconds=int(info["elapsed_ns"]) / 1e9, trial_kind=intent["trial_kind"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.run), indent=2))
