import pstats
import threading

import warcprox
from warcprox.mitmproxy import PooledMitmProxy


def test_concurrent_profiling(tmp_path):
    """Proxy requests and postfetch work can be profiled at the same time."""
    started = threading.Event()
    finish = threading.Event()

    class Processor(warcprox.BasePostfetchProcessor):
        def _run(self):
            started.set()
            finish.wait(15)
            self.process()

        def process(self):
            pass

    requests = []

    def handle_request(request, address):
        requests.append(request)

    options = warcprox.Options(profile=True)
    proxy = PooledMitmProxy(options)
    proxy._process_request_thread = handle_request
    processor = Processor(options)
    processor.start()
    try:
        assert started.wait(5)
        proxy.process_request_thread(1, None)
        # The controller periodically dumps profiles while work continues.
        processor.profiler.dump_stats(str(tmp_path / 'active.prof'))
        proxy.process_request_thread(2, None)
    finally:
        finish.set()
        processor.join(5)

    assert not processor.is_alive()
    assert requests == [1, 2]
    for profiler, name, count in [
            (processor.profiler, 'process', 1),
            (proxy.profilers[threading.get_ident()], 'handle_request', 2)]:
        path = str(tmp_path / (name + '.prof'))
        profiler.dump_stats(path)
        stats = pstats.Stats(path).stats
        assert sum(stats[key][0] for key in stats if key[2] == name) == count
