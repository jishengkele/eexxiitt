"""KR isolated fixture only. Two iperf3 servers and DNS/HTTP echo in edge.
Do not run on a shared host. Exercise only lab, laba and labb.
"""
import subprocess as sp
import os, time, json, glob, concurrent.futures as cf
import socket

if (
    not __debug__
    or socket.gethostname() != "sle725-test"
    or os.getenv("SHLII_DISPOSABLE_VM") != "yes"
):
    raise SystemExit("Disposable VM only")


def snap():
    def proc(f):
        return open(f).read()

    cpu = list(map(int, proc("/proc/stat").splitlines()[0].split()[1:9]))
    net = list(
        map(
            int,
            next(l for l in proc("/proc/net/dev").splitlines() if "sle1:" in l)
            .split(":")[1]
            .split(),
        )
    )
    services = [
        glob.glob("/sys/fs/cgroup/system.slice/" + q + ".service")[0]
        for q in ("shlii-exit", "system-shlii*/shlii-proxy@1")
    ]
    return [
        time.monotonic(),
        cpu,
        net,
        [
            (int(proc(d + "/cpu.stat").split()[1]), int(proc(d + "/memory.current")))
            for d in services
        ],
    ]


def run(n, r, t, down, port=5201, g="laba"):
    a = sp.run(
        [
            "incus",
            "exec",
            g,
            "--",
            "iperf3",
            "-c",
            "192.0.2.9",
            "-p",
            str(port),
            "-P",
            str(n),
            "-t",
            str(t),
            "-b",
            r,
            "-J",
        ]
        + (["-R"] if down else []),
        text=True,
        capture_output=True,
        timeout=t + 24,
    )
    j = json.loads(a.stdout)
    assert not j.get("error"), j.get("error")
    return round(j["end"]["sum_received"]["bits_per_second"] / 1e6, 2)


def bench(n, r, t, down, two):
    a = snap()
    with cf.ThreadPoolExecutor(2) as pool:
        procs = [pool.submit(run, n, r, t, down)]
        if two:
            procs.append(pool.submit(run, 1, r, t, down, 5202, "labb"))
        vals = [f.result() for f in procs]
    b = snap()
    dt = b[0] - a[0]
    cp = [v - u for u, v in zip(a[1], b[1])]
    print(
        "down" if down else "up",
        n,
        r,
        vals,
        "cpu",
        round(100 * (1 - (cp[3] + cp[4] + cp[7]) / sum(cp)), 2),
        "soft",
        round(100 * cp[6] / sum(cp), 2),
        "txdrop",
        b[2][11] - a[2][11],
        "ctl,proxy",
        [
            (round((v[0] - u[0]) / dt / 10000, 2), round(v[1] / 1048576, 2))
            for u, v in zip(a[3], b[3])
        ],
        flush=True,
    )
    return vals


def rpc(op, **kw):
    return json.loads(
        sp.check_output(
            ["shlii-exit", "rpc"], text=True, input=json.dumps(dict(op=op, **kw))
        )
    )


def wait_rate(expected):
    for _ in range(15):
        line = rpc("load")["sample"]["lines"].get("lab", {})
        if not line.get("error") and line.get("budget") == expected:
            return
        time.sleep(1)
    raise RuntimeError("budget not applied", line.get("error"))


def invariant(s):
    return {k: s[k] for k in ("access", "bindings", "allowed", "holds", "pairs")}


def exercise():
    start = rpc("status")
    assert len(start["exits"]) == 1 and start["exits"][0]["name"] == "lab"
    assert {b["name"] for b in start["bindings"].values() if b["target"] == "lab"} >= {
        "laba",
        "labb",
    }
    old = (start["protection"].get("exits") or {}).get("lab", {"mode": "inherit"})
    try:
        rpc("protection", name="lab", settings=dict(mode="fair", up=40, down=40))
        wait_rate([40, 40])
        for down in (True, False):
            a, b = bench(8, "45M", 15, down, True)
            assert 0.75 < a / b < 1.33 and 33 < a + b < 43, (a, b)
        with cf.ThreadPoolExecutor(1) as pool:
            speed = pool.submit(run, 8, "45M", 35, True)
            time.sleep(4)
            for i in range(10):
                url = "http://guest%d-%s.example.test:8070/" % (i, time.time_ns())
                a = sp.check_output(
                    [
                        "incus",
                        "exec",
                        "labb",
                        "--",
                        "curl",
                        "-4fsS",
                        "--max-time",
                        "4",
                        "-w",
                        " %{time_namelookup} %{time_total}",
                        url,
                    ],
                    text=True,
                )
                assert a.split()[0] == "192.0.2.9", a
                print("DNS and HTTP", a, flush=True)
                time.sleep(1)
            assert speed.result() > 30
            data = rpc("load")["sample"]["lines"]["lab"]
            print("dominant", data["dominant"], data["concentrated"], flush=True)
            assert data["dominant"] == "laba" and data["concentrated"] >= 20
        assert invariant(rpc("status")) == invariant(start)
    finally:
        rpc("protection", name="lab", settings=old)
    print("PASS fairness, borrowing, concentration, DNS, HTTP and invariants")


if __name__ == "__main__":
    exercise()
