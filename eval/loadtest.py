"""Throughput / latency of the HTTP API on one machine. Usage: python eval/loadtest.py http://127.0.0.1:8000 [N] [clients]"""
import sys, time, json, statistics, concurrent.futures as cf
import httpx
base = sys.argv[1]; n = int(sys.argv[2]) if len(sys.argv) > 2 else 2000; cl = int(sys.argv[3]) if len(sys.argv) > 3 else 16
samples = ["http://sbi-kyc-update.verify-secure.top/login", "https://www.google.com/", "upi://pay?pa=refund.helpdesk@okaxis&am=4999",
           "This is CBI. Digital arrest warrant issued. Join video call now and pay Rs 50000 to clear the case.",
           "Your OTP is 481516. Do not share it with anyone. -HDFC Bank"]
def one(i):
    t = time.perf_counter(); r = httpx.post(base + "/v1/check", json={"text": samples[i % len(samples)]}, timeout=30)
    return r.status_code, (time.perf_counter() - t) * 1000
t0 = time.perf_counter()
with cf.ThreadPoolExecutor(cl) as ex: res = list(ex.map(one, range(n)))
dt = time.perf_counter() - t0
lat = sorted(x[1] for x in res); ok = sum(1 for c, _ in res if c == 200)
print(json.dumps({"requests": n, "clients": cl, "ok": ok, "seconds": round(dt, 2), "req_per_sec": round(n / dt, 1),
                  "p50_ms": round(statistics.median(lat), 1), "p95_ms": round(lat[int(.95 * n) - 1], 1), "p99_ms": round(lat[int(.99 * n) - 1], 1)}, indent=2))
