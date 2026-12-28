"""Local LabV9 inference. stdin carries only validated graph fields, with no player identifiers."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys
from types import SimpleNamespace

# Pin the deployed release independently of the training directory's metadata.
LOCKED = {
    "EacGuardLabV3/out/run02/shadow.pt": "4bee2f317f263c8f9f62acd02595a1b9b692de0453db4233ae09a7e3ee47cfe0",
    "EacGuardLabV7/out/run02b/dual.pt": "12c86b6eba3669a83b7d7106013c0b576d5159c079d28cb29f692dd8325bbcd7",
    "EacGuardLabV8/out/local01/local.pt": "caa6951c8e7494b0fbb2a58ca6cb4413bc02370d4836610c6a79c9e8a980f686",
    "EacGuardLabV9/out/a01/local.pt": "aedff3964b1f72b827fd953acf68f728d9e5d3ef35aca88323a118e2ecdd145d",
    "EacGuardLabV9/out/m01/match.pt": "c3d41346f40bcb80dbb56cf958b8c76a4dcda1a98e04b7538c73ca744c79d0f2",
}


class Engine:
    def __init__(self, root):
        root = Path(root).resolve(strict=True)
        if not __debug__:
            raise RuntimeError("Optimized interpreter not supported")
        for rel, expected in LOCKED.items():
            with (root / rel).open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != expected:
                    raise ValueError("Lab checkpoint mismatch")
        folder = root / "EacGuardLabV9"
        sys.path.insert(0, str(folder))
        import match9 as lab
        self.lab = lab
        torch = lab.torch
        if not torch.cuda.is_available() or not torch.cuda.is_bf16_supported():
            raise RuntimeError("LabV9 requires CUDA with BF16")
        torch.set_num_threads(2)
        if (lab.N9, lab.R, lab.T, lab.V, lab.D9, lab.M) != (9, 6, 16, 2, 16, 3):
            raise ValueError("Unexpected LabV9 shape")
        match = folder / "out/m01"
        local = folder / "out/a01"
        choice = json.loads((match / "choice.json").read_bytes())
        if (choice["depth"], choice["temperature"]) != (16, 8.0):
            raise ValueError("Unsupported operating point")
        if choice["lock"] != lab.sha(match / "lock.json"):
            raise ValueError("Model lock mismatch")
        self.net = lab.local9(local)
        self.matcher, _ = lab.restore9(match, local)

    def frame(self, stamp, w):
        # Reproduce the LabV7 wire layout with aliases and its deterministic
        # synthetic page placeholder. No OS page, pid or wall clock is needed.
        a, b, c, d = w["times"]
        tail = {42: "S", 45: "D", 48: "A"}[w["tail"]]
        seq = self.lab.parse(f"{a}Ha-- {b}Cb-- {c}Rztga {d}{tail}zt-")
        result = []
        for i, (_, blob) in enumerate(self.lab.records(seq)):
            event = json.loads(blob)
            event["pid"] = 4096 + 4*w["candidate"] if i == 0 else 12340 + i//2
            event["severity"] = w["severity"][i]
            if i == 2:
                event["aux"] = 24576 if w["owner"] == -1 else 4096 + 4*w["owner"]
            if i >= 2:
                event["tid"] = 4*w["thread"]
            result.append(((stamp + w["times"][i])*10**7, json.dumps(event, separators=(",", ":")).encode()))
        return result

    def range_receiver(self, measured, delta):
        """Convert the game's collision reading into the mode-0 receiver basis.

        Match was trained with different channel bases for tx and rx. Use
        the fixed transform from LabV9/signals.py, gain 1 and no noise.
        The transform never reads tx, origin, candidate, or target identity.
        """
        basis = self.lab.sensors()[:, 0]
        mixed = (measured[:, None, :] @ basis).squeeze(1)
        blend = math.log1p(delta) / 13
        mixed = mixed + (blend - .6) * .52 * mixed.roll(1, -1)
        return (1.3 * (mixed * .95).tanh() * 40).round().clamp(-95, 95) / 40

    def predict(self, graphs):
        with self.lab.torch.inference_mode():
            return self._predict(graphs)

    def warmup(self):
        # Compile the kernels and initialize GPU libraries before advertising
        # readiness. This empty-input check is local, never a player sample.
        nodes = [[{"mode": 0, "rx": [0] * 32,
                   "window": {"times": [0, 1, 2, 3], "severity": [0] * 4, "candidate": k,
                              "owner": -1, "thread": 1000 + k, "tail": 42}}] for k in range(3)]
        graph = {"domain": "range.render_hit.v1",
                 "layers": [{"dt": 3, "tx": [[0] * 32 for _ in range(3)], "nodes": nodes}]}
        rows = self.predict([graph])[0]
        if len(rows) != 3 or any(row["roots"] != [6, 6, 6] for row in rows):
            raise ValueError("Missing-observation check failed")

    def _predict(self, graphs):
        lab = self.lab
        torch = lab.torch
        if not 1 <= len(graphs) <= 16:
            raise ValueError("Invalid batch")
        size = (len(graphs), lab.T, lab.N9)
        tx = torch.zeros(*size, 2, 16)
        rx = torch.zeros(*size, 2, 2, 16)
        mode = torch.zeros(*size, 2, 4)
        mask = torch.zeros(*size, 2, dtype=torch.bool)
        active = torch.zeros(*size, dtype=torch.bool)
        hint = torch.zeros(*size, 2, lab.N9)
        frames, locations, direct, shapes, depths = [], [], [], [], []
        for i, graph in enumerate(graphs):
            layers = graph["layers"]
            depths.append(len(layers))
            shapes.append({"credentials": range(len(layers[0]["tx"])),
                           "layers": [{"ports": layer["nodes"]} for layer in layers]})
            # Synthetic clock offset, unrelated to Unix time or the device clock.
            stamp = graph.get("epoch_sec", 20_000_000)
            for t, layer in enumerate(layers):
                stamp += layer["dt"]
                n = len(layer["tx"])
                active[i, t, :n] = True
                tx[i, t, :n] = torch.tensor(layer["tx"]).reshape(n, 2, 16)/40
                for j, node in enumerate(layer["nodes"]):
                    for a, port in enumerate(node):
                        pos = (i, t, j, a)
                        mask[pos] = True
                        mode[pos][port["mode"]] = 1
                        mode[pos][3] = math.log1p(layer["dt"])/13
                        reading = torch.tensor(port["rx"]).reshape(2, 16)/40
                        if graph.get("domain") == "range.render_hit.v1":
                            if port["mode"] != 0:
                                raise ValueError("Unexpected receiver mode")
                            reading = self.range_receiver(reading, layer["dt"])
                        rx[pos] = reading
                        w = port["window"]
                        frame = self.frame(stamp, w)
                        links = lab.symbolic(lab.wire_view(frame)[0])
                        direct.append(w["candidate"] if (0, 2) in links and (2, 3) in links else -1)
                        frames.append(frame)
                        locations.append((*pos, w["candidate"]))
        with torch.autocast("cuda", torch.bfloat16):
            prob = torch.cat([self.net(lab.batch(frames[k:k+64]), 1)[1]
                              for k in range(0, len(frames), 64)]).float().sigmoid().cpu()
        if not torch.isfinite(prob).all() or prob.numel() != len(locations):
            raise ValueError("Invalid anchor result")
        hint[tuple(torch.tensor(locations).T)] = prob.flatten()
        d = SimpleNamespace(x=tuple(v.cuda() for v in (tx, rx, mode, mask, active, hint)),
                            depth=torch.tensor(depths, device="cuda"))
        answers = lab.solve9(self.matcher(d.x)[0], d, [16], scale=8.0)[16]
        scores, origins = answers.max(-1)
        if not torch.isfinite(answers).all():
            raise ValueError("Nonfinite prediction")
        roots = origins.masked_fill(scores <= .50001, lab.R).permute(1, 2, 0).tolist()
        values = scores.permute(1, 2, 0).tolist()
        raw = iter(direct)
        supported = iter(src if p >= .98 else -1 for src, p in zip(direct, prob.flatten().tolist()))
        results = []
        for i, shape in enumerate(shapes):
            chain = lab.audit_graph(shape, raw)
            verified = lab.audit_graph(shape, supported)
            results.append([dict(direct=k, verified=verified[j], roots=roots[i][j], scores=values[i][j])
                            for j, k in enumerate(chain)])
        return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--deps")
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, str(Path(args.deps).resolve(strict=True)))
    engine = Engine(args.root)
    engine.warmup()
    print('{"ready":true}', flush=True)
    while True:
        line = sys.stdin.buffer.readline(196609)
        if not line:
            return
        if not line.endswith(b"\n") or len(line) > 196608:
            raise ValueError("Invalid frame")
        job = json.loads(line)
        result = engine.predict([job])[0][job["query"]]
        print(json.dumps({"id": job["id"], **result}, allow_nan=False, separators=(",", ":")), flush=True)
        del job, line, result


if __name__ == "__main__":
    main()
