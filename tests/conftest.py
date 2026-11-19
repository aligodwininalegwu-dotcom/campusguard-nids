import os
import shutil

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def cfg(tmp_path):
    """A complete config pointing every path into a temp folder."""
    with open(os.path.join(ROOT, "config", "campusguard-nids.yaml"), encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    policy_dir = tmp_path / "policy"
    shutil.copytree(os.path.join(ROOT, "policy"), policy_dir)
    data["server"].update(secret_key="test-secret", database=str(tmp_path / "nids.db"),
                          policy_dir=str(policy_dir), sensor_tokens={"S1-EDGE": "tok-edge-0123456789abcdef"})
    data["agent"].update(sensor_name="S1-EDGE", api_token="tok-edge-0123456789abcdef", server_url="http://test",
                         eve_file=str(tmp_path / "eve.json"), state_file=str(tmp_path / "agent.state"))
    data["rules"].update(local_policy_dir=str(tmp_path / "sensor-policy"),
                         live_rules_dir=str(tmp_path / "live"), archive_dir=str(tmp_path / "archive"),
                         suricata_conf=str(tmp_path / "suricata.yaml"))
    path = tmp_path / "campusguard-nids.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    from campusguard_nids import config
    return config.load(str(path))


def alert_event(sid=1000010, severity=1, src="203.0.113.5", dst="192.0.2.10",
                ts="2026-10-24T10:00:00.000000+0100", **extra):
    event = {"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 40000,
             "dest_ip": dst, "dest_port": 80, "proto": "TCP", "app_proto": "http",
             "community_id": "1:abc=", "flow_id": 1,
             "alert": {"signature_id": sid, "rev": 1, "signature": f"TEST sig {sid}",
                       "category": "Web Application Attack", "severity": severity}}
    event.update(extra)
    return event
