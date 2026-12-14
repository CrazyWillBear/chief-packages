"""The fill engine."""

from __future__ import annotations

import bw_fill


def test_frames_flattens_the_tree_with_the_top_frame_first() -> None:
    def node(name: str, *children: object) -> dict[str, object]:
        frame = {"id": name, "loaderId": f"l-{name}", "url": f"https://{name}.test/"}
        return {"frame": frame, "childFrames": list(children)}

    leaf = {"frame": {"id": "c", "loaderId": "l-c", "url": "u", "urlFragment": "#f"}}
    tree = node("top", node("a", leaf), node("b"))
    assert [(f.id, f.loader_id, f.url) for f in bw_fill.frames(tree)] == [
        ("top", "l-top", "https://top.test/"),
        ("a", "l-a", "https://a.test/"),
        ("c", "l-c", "u#f"),
        ("b", "l-b", "https://b.test/"),
    ]
