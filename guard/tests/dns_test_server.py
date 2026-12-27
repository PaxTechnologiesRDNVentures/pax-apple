"""v0.8.44: start and stop a real DNSServer in a test without leaking its UDP thread.

DNSServer.stop() closes the UDP socket while the loop thread is still blocked in
recvfrom. When the process is stopped and resumed (a CPU quota, a debugger, the
burst-stall harness), the kernel restarts that recvfrom on the same descriptor
number, which by then can belong to the next test's socket: the old thread then
takes the next test's datagram, its pool is shut down, and the answer never comes.
Pax itself starts its DNS server once and never stops it, so this only bites tests.
Here the loop is told to stop, woken with one datagram, and joined before the socket
closes, so no thread is left waiting on a descriptor number that will be reused.
"""
import socket
import threading
import time

import dns_forwarder as d


def start_dns_server(fwd) -> d.DNSServer:
    before = set(threading.enumerate())
    srv = d.DNSServer(fwd, host="127.0.0.1", port=0, log=lambda m: None)
    srv.start()
    srv._test_udp_threads = [t for t in threading.enumerate()
                             if t.name == "pax-dns-udp" and t not in before]
    return srv


def stop_dns_server(srv: d.DNSServer, secs: float = 30.0) -> None:
    srv._stop.set()
    threads = getattr(srv, "_test_udp_threads", [])
    end = time.monotonic() + secs
    w = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        while any(t.is_alive() for t in threads) and time.monotonic() < end:
            try:
                w.sendto(b"\x00" * 12, ("127.0.0.1", srv.port))   # wakes recvfrom; the loop then sees _stop
            except OSError:
                pass
            for t in threads:
                t.join(0.2)
    finally:
        w.close()
        srv.stop()
    assert not any(t.is_alive() for t in threads), "the test DNS server's UDP thread did not stop"
