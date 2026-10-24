import json
import os

from campusguard_nids.agent import EveTailer

from conftest import alert_event


def _write(path, events, partial=None):
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e) + "\n")
        if partial:
            fh.write(partial)


def test_tailer_filters_and_waits_for_complete_lines(cfg):
    eve, state = cfg["agent"]["eve_file"], cfg["agent"]["state_file"]
    _write(eve, [alert_event(), {"event_type": "flow"}, {"event_type": "stats", "stats": {}}],
           partial='{"event_type": "alert", "src')
    t = EveTailer(eve, state)
    events, inode, offset = t.read_batch(100, {"alert", "stats"})
    assert [e["event_type"] for e in events] == ["alert", "stats"]
    assert offset < os.path.getsize(eve)          # partial line not consumed
    t.commit(inode, offset)
    # finish the partial line; a new tailer resumes from the saved offset
    with open(eve, "a", encoding="utf-8", newline="\n") as fh:
        fh.write('_ip": "1.1.1.1"}\n')
    t2 = EveTailer(eve, state)
    events, _, _ = t2.read_batch(100, {"alert"})
    assert len(events) == 1 and events[0]["src_ip"] == "1.1.1.1"


def test_tailer_handles_rotation(cfg):
    eve, state = cfg["agent"]["eve_file"], cfg["agent"]["state_file"]
    _write(eve, [alert_event(sid=1)] * 5)
    t = EveTailer(eve, state)
    _, inode, offset = t.read_batch(100)
    t.commit(inode, offset)
    os.replace(eve, eve + ".1")          # logrotate moves the file away
    _write(eve, [alert_event(sid=2)])
    events, _, _ = t.read_batch(100)
    assert [e["alert"]["signature_id"] for e in events] == [2]


def test_tailer_skips_malformed_lines(cfg):
    eve = cfg["agent"]["eve_file"]
    with open(eve, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("not json\n" + json.dumps(alert_event()) + "\n")
    events, _, _ = EveTailer(eve, cfg["agent"]["state_file"]).read_batch(10)
    assert len(events) == 1
