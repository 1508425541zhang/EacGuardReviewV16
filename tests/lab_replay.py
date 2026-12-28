"""Offline, synthetic LabV9 replay. The worker receives no labels or credentials."""
import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import sys
import time


BATCH = 8
UNKNOWN = 6
THRESHOLD = 0.98


def check(valid, field):
    if not valid:
        raise ValueError("Invalid LabV9 " + field)


def bounded(value, low, high):
    return type(value) is int and low <= value <= high


def vector(tensor, bound):
    check(tuple(tensor.shape) == (2, 16), "signal shape")
    numbers = (tensor * 40).round().int().flatten().tolist()
    check(all(bounded(x, -bound, bound) for x in numbers), "signal range")
    return numbers


def window(stamp, frames, senders):
    check(len(frames) == 4, "window size")
    times, events = [], []
    for ticks, payload in frames:
        seconds, remainder = divmod(ticks, 10**7)
        offset = seconds - stamp
        check(remainder == 0 and bounded(offset, 0, 39) and
              (not times or times[-1] < offset), "window time")
        times.append(offset)
        events.append(json.loads(payload))
    severity = [event["severity"] for event in events]
    check(all(bounded(x, 0, 3) for x in severity), "severity")
    candidate, rem = divmod(events[0]["pid"] - 4096, 4)
    check(rem == 0 and bounded(candidate, 0, senders - 1), "sender alias")
    owner = events[2]["aux"]
    check(owner in (24576, events[0]["pid"]), "owner alias")
    thread, rem = divmod(events[2]["tid"], 4)
    check(rem == 0 and bounded(thread, 1000, 7999) and
          events[2]["tid"] == events[3]["tid"], "thread alias")
    tail = events[3]["id"]
    check(tail in (42, 45, 48), "tail")
    return dict(times=times, severity=severity, candidate=candidate,
                owner=-1 if owner == 24576 else candidate, thread=thread, tail=tail)


def wire_graph(row, signal_frame, make_frame, rebuild=None):
    """Only transfer measured values from the original synthetic sensor windows."""
    frames = signal_frame(row)
    check(1 <= len(frames) == len(row["layers"]) <= 16, "graph depth")
    roots = expected = len(frames[0][0])
    check(3 <= roots <= 6, "root count")
    layers = []
    for layer, (tx, observations, _) in zip(row["layers"], frames, strict=True):
        dt, stamp = layer["dt"], layer["stamp"]
        check(bounded(dt, 1, 604800) and len(tx) == expected, "handover")
        check(roots <= len(observations) <= 9, "node count")
        nodes = []
        for inputs, ports in zip(observations, layer["ports"], strict=True):
            check(1 <= len(inputs) <= 2, "port count")
            node = []
            for (rx, mode), port in zip(inputs, ports, strict=True):
                check(bounded(mode, 0, 2), "sensor mode")
                original = make_frame(stamp, port)
                w = window(stamp, original, expected)
                if rebuild is not None:
                    check(rebuild(stamp, w) == original, "round-trip frame")
                node.append(dict(mode=mode, rx=vector(rx, 95), window=w))
            nodes.append(node)
        layers.append(dict(dt=dt, tx=[vector(t, 120) for t in tx], nodes=nodes))
        expected = len(nodes)
    check(expected == roots, "terminal node count")
    epoch = row["layers"][0]["stamp"] - layers[0]["dt"]
    check(bounded(epoch, 10_000_000, 29_999_999), "simulated clock origin")
    return dict(layers=layers, query=0, epoch_sec=epoch)


def observed_chains(graph):
    """Control using only explicit wire aliases. No predictions or reference labels."""
    previous = list(range(len(graph["layers"][0]["tx"])))
    for layer in graph["layers"]:
        current = []
        for node in layer["nodes"]:
            links = {previous[w["candidate"]] if w["owner"] == w["candidate"] else -1
                     for w in (port["window"] for port in node)}
            current.append(next(iter(links)) if len(links) == 1 else -1)
        previous = current
    return previous


def measure(counts, row, index, origin, wire, answer):
    roots, scores = answer["roots"], answer["scores"]
    check(len(roots) == len(scores) == 3, "prediction views")
    n = len(row["credentials"])
    valid = lambda root: bounded(root, 0, n - 1)
    direct = answer["direct"]
    verified = answer.get("verified", direct)
    check(valid(origin) or origin == UNKNOWN, "reference")
    check(direct == wire, "direct propagation")
    predicted = roots[0]
    agree = valid(predicted) and all(valid(r) and r == predicted for r in roots)
    finite = all(type(x) in (float, int) and math.isfinite(x) and 0 <= x <= 1.0001 for x in scores)
    confident = agree and finite and min(scores) >= THRESHOLD
    certified = valid(direct)
    supported = certified and valid(verified) and verified == direct
    conflict = certified and direct != predicted
    # No action lookup or penalty path. Only after inference may the evaluator
    # consult a simulated credential, and only for the proposed root.
    if not finite or any(not valid(r) and r != UNKNOWN for r in roots):
        reason = "invalid_output"
    elif UNKNOWN in roots:
        reason = "unknown"
    elif not agree:
        reason = "disagree"
    elif not confident:
        reason = "low_confidence"
    elif conflict or verified not in (-1, predicted):
        reason = "direct_conflict"
    elif certified and not supported:
        reason = "direct_unverified"
    elif row["credentials"][predicted] != "N":
        reason = "not_normal"
    else:
        reason = None
    auto = reason is None

    # Ground truth and latent identities enter counters only, never the gate.
    truth = row["truth"][index]
    actual = row["actual"][index]
    normal = row["credentials"][actual] == "N"
    baseline_auto = wire >= 0 and row["credentials"][wire] == "N"
    known = origin != UNKNOWN
    correct = predicted == origin
    counts.update({
        "queries":1, "correct":correct, "known":known, "known_correct":known and correct,
        "unknown":not known, "unknown_correct":not known and correct,
        "unknown_predictions":predicted == UNKNOWN,
        "unresolved_known":known and predicted == UNKNOWN,
        "wrong_known":known and valid(predicted) and not correct,
        "claimed_unknown":not known and valid(predicted),
        "invalid_root":not valid(predicted) and predicted != UNKNOWN,
        "direct":certified, "direct_correct":certified and direct == origin,
        "direct_supported":supported, "direct_agree":certified and agree and not conflict,
        "direct_strict":supported and confident and not conflict, "direct_conflicts":conflict,
        "unbound_correct":not certified and correct,
        "wire_correct":(wire if wire >= 0 else UNKNOWN) == origin,
        "wire_auto":baseline_auto, "wire_wrong_auto":baseline_auto and (truth != "N" or wire != origin),
        "errors_referred":not correct and not auto,
        "confident":confident, "auto":auto, "auto_direct":auto and certified,
        "wrong_auto":auto and truth != "N", "wrong_auto_root":auto and not correct,
        "required":truth in ("?", "P"), "missed":auto and truth in ("?", "P"),
        "normal":normal, "normal_auto":normal and auto, "normal_correct":normal and correct,
        "normal_wrong_root":normal and valid(predicted) and predicted != actual,
        "normal_unknown":normal and not known, "normal_direct":normal and certified,
        "normal_wrong_auto":normal and auto and (truth != "N" or not correct)
    })
    if reason:
        counts["review_" + reason] += 1


def ratio(n, d):
    return n / d if d else None


def report(c):
    n, normal, direct = c["queries"], c["normal"], c["direct"]
    reasons = {k[7:]:v for k,v in sorted(c.items()) if k.startswith("review_")}
    check(n > 0 and c["auto"] + sum(reasons.values()) == n, "review totals")
    check(c["correct"] + c["wrong_known"] + c["unresolved_known"] +
          c["claimed_unknown"] + c["invalid_root"] == n, "relationship totals")
    return {
        "graphs":c["graphs"], "queries":n, "windows":c["windows"],
        "relationship":{
            "correct":c["correct"], "errors":n-c["correct"], "accuracy":ratio(c["correct"], n),
            "known":c["known"], "known_correct":c["known_correct"],
            "known_accuracy":ratio(c["known_correct"], c["known"]),
            "reference_unknown":c["unknown"], "correct_unknown":c["unknown_correct"],
            "predicted_unknown":c["unknown_predictions"], "unknown_on_known":c["unresolved_known"],
            "wrong_known_root":c["wrong_known"], "claimed_unknown":c["claimed_unknown"],
            "invalid_root":c["invalid_root"], "unbound":n-direct, "unbound_correct":c["unbound_correct"]
        },
        "direct":{
            "certified":direct, "coverage":ratio(direct,n), "correct":c["direct_correct"],
            "supported":c["direct_supported"], "all_views_agree":c["direct_agree"],
            "strict_agreement":c["direct_strict"], "strict_agreement_rate":ratio(c["direct_strict"],direct),
            "fused_conflicts":c["direct_conflicts"]
        },
        "review":{
            "high_confidence_agreement":c["confident"], "auto_normal":c["auto"],
            "auto_direct":c["auto_direct"], "auto_inferred":c["auto"]-c["auto_direct"],
            "manual":n-c["auto"], "manual_rate":ratio(n-c["auto"],n), "reasons":reasons,
            "wrong_auto_normal":c["wrong_auto"], "wrong_auto_root":c["wrong_auto_root"],
            "relationship_errors_referred":c["errors_referred"],
            "required":c["required"], "missed_required":c["missed"]
        },
        "normal":{
            "queries":normal, "certified":c["normal_direct"], "reference_unknown":c["normal_unknown"],
            "relationship_correct":c["normal_correct"], "wrong_actual_root":c["normal_wrong_root"],
            "auto_normal":c["normal_auto"], "manual":normal-c["normal_auto"],
            "manual_rate":ratio(normal-c["normal_auto"],normal), "wrong_auto":c["normal_wrong_auto"]
        },
        "wire_only":{
            "model_loaded":False, "direct":direct, "unknown":n-direct,
            "relationship_correct":c["wire_correct"], "accuracy":ratio(c["wire_correct"],n),
            "auto_normal":c["wire_auto"], "wrong_auto":c["wire_wrong_auto"],
            "manual":n-c["wire_auto"], "manual_rate":ratio(n-c["wire_auto"],n)
        }
    }


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--fixtures-only", action="store_true")
    parser.add_argument("--limit", type=int, help="Maximum number of graphs per split")
    args = parser.parse_args()
    if not args.root.is_absolute() or (args.limit is not None and args.limit < 1):
        parser.error("An absolute --root and a positive --limit are required when supplied")
    if args.output is None and not args.fixtures_only:
        parser.error("--output is required for replay")
    if args.output and args.output.resolve() == args.fixture.resolve():
        parser.error("Use distinct report and fixture paths")
    root = args.root.resolve(strict=True)
    sys.dont_write_bytecode = True
    deps = Path(os.environ.get("EG_LABV9_DEPS") or root / "EacGuardLabV2" / ".gpu")
    if deps.is_dir():
        sys.path.insert(0, str(deps))
    sys.path.insert(0, str(root / "EacGuardLabV9"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloud"))
    if args.fixtures_only:
        os.environ["CUDA_VISIBLE_DEVICES"] = ""
        engine = None
    else:
        from labv9_worker import Engine
        engine = Engine(root)
    from signals import rows9, signal_frame, make_frame, reference

    result = dict(schema="eacguard.labv9.replay.v1", synthetic=True, enforcement=False,
                  model_loaded=engine is not None, limit_per_split=args.limit, splits={})
    total = Counter()
    for split in ("test", "extra"):
        dataset = rows9(split)[:args.limit]
        counts = Counter()
        for offset in range(0, len(dataset), BATCH):
            batch = dataset[offset:offset+BATCH] if engine else dataset[:1]
            graphs = [wire_graph(row, signal_frame, make_frame, getattr(engine, "frame", None)) for row in batch]
            if split == "test" and offset == 0:
                save(args.fixture, dict(schema="eacguard.labv9.v1", session_id="synthetic-session",
                                        request_id="1"*32, sent_at_ms=time.time_ns() // 1_000_000, **graphs[0]))
                if engine is None:
                    if args.output:
                        save(args.output, result)
                    print("PASS LabV9 synthetic fixture only, no model evaluation")
                    return
            answers = engine.predict(graphs)
            for row, graph, nodes in zip(batch, graphs, answers, strict=True):
                counts["graphs"] += 1
                counts["windows"] += sum(len(node) for layer in graph["layers"] for node in layer["nodes"])
                query_rows = zip(reference(row), observed_chains(graph), nodes, strict=True)
                for index, (origin, direct, answer) in enumerate(query_rows):
                    measure(counts, row, index, origin, direct, answer)
        result["splits"][split] = report(counts)
        total.update(counts)
        print(f"PASS LabV9 {split} replayed {counts['graphs']} graphs and {counts['queries']} final nodes",
              flush=True)
    result.update(batch_size=BATCH, threshold=THRESHOLD, total=report(total),
                  interpretation=[
                      "Synthetic LabV9 test and extra scenarios only. Variants share scenarios.",
                      "Relationship compares the fused root with reference(), including unknown root 6.",
                      "Direct coverage follows explicit aliases. Strict agreement adds supported anchors and three confident views.",
                      "Only unanimous valid roots with all three scores at least 0.98 and simulated credential N can support a normal association.",
                      "All other results require review. No penalties or real-world performance estimates are produced.",
                      "Normal uses the actual simulated starting credential. Wire-only allows a direct observed origin with the same simulated N credential."
                  ])
    save(args.output, result)


if __name__ == "__main__":
    main()
