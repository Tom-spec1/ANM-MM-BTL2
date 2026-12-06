"""Local-only TCP forwarding for a WSL2 Docker Kibana dashboard.

If Docker's published 127.0.0.1:5601 port cannot be reached inside WSL,
this bridges *WSL loopback only* to the verified private Docker bridge IP.
No external interface is bound and no host firewall is modified.

Usage:
  sudo python3 siem/loopback_proxy.py
Stop with Ctrl+C. Windows can normally browse http://localhost:5601 while
WSL localhost-forwarding is enabled.
"""
import asyncio
from kibana_endpoint import resolve_kibana


async def _copy(src, dst):
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except (OSError, ConnectionError):
        pass
    finally:
        try:
            dst.write_eof()
        except (OSError, AttributeError, RuntimeError):
            pass


async def main():
    base = resolve_kibana(max_wait_seconds=30)
    ip = base.split('://',1)[1].rsplit(':',1)[0]
    if ip == '127.0.0.1':
        print('Kibana already accessible on localhost; proxy not needed.', flush=True)
        return
    async def handle(reader, writer):
        try:
            backend_reader, backend_writer = await asyncio.open_connection(ip, 5601)
            await asyncio.gather(_copy(reader, backend_writer),
                                 _copy(backend_reader, writer))
            backend_writer.close()
            await backend_writer.wait_closed()
        except (OSError, ConnectionError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
    server = await asyncio.start_server(handle, host='127.0.0.1', port=5601)
    print('Kibana loopback proxy ready: 127.0.0.1:5601 -> '+ip+':5601',
          flush=True)
    async with server:
        await server.serve_forever()


if __name__=='__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
