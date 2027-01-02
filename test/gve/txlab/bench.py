"""Run on the HTTP client, or summarize the serial log from one fresh boot."""
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import math
import re
import time

SHA = "22f8ee665812708352f0e5c1f7a8204cbb5c052545902c253b991683fade83f3"


def percentile(values, p):
    return sorted(values)[math.ceil(len(values) * p / 100) - 1]


def report(lines):
    last = {}
    memory = []
    for line in lines:
        mem = re.search(r'GVE-MEM ms=(\d+) used=(\d+)', line)
        if mem:
            memory.append(int(mem[2]))
        if 'GVE-TX v=' not in line:
            continue
        row = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', line.split('GVE-TX ')[1])}
        q = row['q']
        if q in last and (row['v'] != last[q]['v'] or row['ms'] < last[q]['ms']
                          or row['samples'] < last[q]['samples']):
            raise ValueError('use a chronological serial log from one boot')
        last[q] = row
    if not last or len({r['v'] for r in last.values()}) != 1:
        raise ValueError('missing or mixed variants')
    for row in last.values():
        row['mean_depth'] = row['sum'] / row['samples'] if row['samples'] else None
        row['busy_pct'] = 100 * row['busy'] / row['tries'] if row['tries'] else None
    return dict(queues=last, physical_bytes=dict(first=memory[0], peak=max(memory),
                                                last=memory[-1]) if memory else None)


def worker(host, end, probe):
    conn = http.client.HTTPConnection(host, timeout=5)
    elapsed, errors, skipped, count = [], 0, 0, 0
    due = time.monotonic()
    try:
        while time.monotonic() < end:
            start = time.monotonic()
            try:
                conn.request('GET', '/healthz' if probe else '/payload')
                response = conn.getresponse()
                if response.status != 200:
                    raise ValueError('bad HTTP status')
                if probe:
                    if response.read(3) != b'ok':
                        raise ValueError('bad probe')
                    elapsed.append((time.monotonic() - start) * 1000)
                else:
                    digest = hashlib.sha256()
                    size = 0
                    while data := response.read(128 * 1024):
                        size += len(data)
                        digest.update(data)
                    if size != 8388608 or digest.hexdigest() != SHA:
                        raise ValueError('payload mismatch')
                count += 1
            except (OSError, http.client.HTTPException):
                errors += 1
                conn.close()
                time.sleep(.01)
            if probe:
                due += .02
                while due < time.monotonic():
                    skipped += 1
                    due += .02
                time.sleep(max(0, due - time.monotonic()))
    finally:
        conn.close()
    return count, errors, elapsed, skipped


def run(host, seconds, clients):
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients + 1) as pool:
        probe = pool.submit(worker, host, start + seconds, True)
        jobs = [pool.submit(worker, host, start + seconds, False) for _ in range(clients)]
        results = [job.result() for job in jobs]
        n, errors, times, skipped = probe.result()
    duration = time.monotonic() - start
    transfers = sum(r[0] for r in results)
    errors += sum(r[1] for r in results)
    print(json.dumps(dict(seconds=duration, clients=clients, transfers=transfers,
                          MBps=transfers * 8388608 / duration / 1e6,
                          errors=errors, probes=n, missed_slots=skipped,
                          **{f'p{p}_ms': percentile(times, p) if times else None
                             for p in (50, 95, 99)})))
    if errors or n < 100 or not transfers:
        raise SystemExit('invalid run')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--serial')
    mode.add_argument('--host', help='guest IP:8080')
    mode.add_argument('--self-test', action='store_true')
    parser.add_argument('--seconds', type=int, default=120)
    parser.add_argument('--clients', type=int, default=32)
    args = parser.parse_args()
    if args.self_test:
        assert percentile(range(1, 101), 99) == 99
        line = 'GVE-TX v=3 ms=10 q=0 samples=4 sum=6 peak=3 tries=4 busy=1 direct=2 fail=0 stops=1 wakes=1 us=3'
        sample = report(['GVE-MEM ms=10 used=1234', line])
        assert sample['physical_bytes']['peak'] == 1234
        r = sample['queues'][0]
        assert r['mean_depth'] == 1.5 and r['busy_pct'] == 25
    elif args.serial:
        with open(args.serial) as src:
            print(json.dumps(report(src), indent=2))
    else:
        run(args.host, args.seconds, args.clients)
